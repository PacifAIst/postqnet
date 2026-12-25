// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The client's end of a session.

use std::future::pending;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use pqn_epoch::{Act, Client, Timing};
use pqn_proto::{Code, Dialed, Failure, Hello, Identity, Interception, Padding, PublicKeys, Root, initiate, zero_root};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::engine::{HEADER, fresh_index};
use crate::link::SendFuture;
use crate::{
    Closed, EpochKeys, INNER_MTU, Link, ROOM_FOR_EXCHANGE, Sent, Stream, StreamOptions, Streams, boot_now, read_message, receiver_index,
    write_message,
};

#[derive(Clone)]
pub struct SessionConfig {
    pub timing: Timing,
    pub padding: Padding,
    /// `host:port`
    pub origin: String,
    pub peer: PublicKeys,
    pub me: Arc<Identity>,
    pub streams: StreamOptions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// New keys are in use. `took` is the time from starting the exchange.
    Epoch {
        epoch: u64,
        took: Duration,
    },
    Stalled,
    /// The edge saw another outer connection than ours and said so, sealed.
    /// The session closes with E103 right after this.
    /// E103. What the edge saw (sealed by it, so authentic) and what this
    /// end had been told to connect to. The edge has been sent the second.
    Intercepted {
        edge: Option<Interception>,
        dialed: Option<Dialed>,
    },
    Closed(Option<Code>),
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub epoch: u64,
    /// Boot time at which the current epoch began.
    pub epoch_since: Duration,
    pub rtt: Duration,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Datagrams that could not be opened: replays, damage, erased keys.
    pub dropped: u64,
}

/// A running tunnel. Dropping it closes the connection and erases the keys.
pub struct Session {
    streams: Arc<Streams>,
    stats: Arc<Mutex<Stats>>,
    stop: watch::Sender<bool>,
}

impl Session {
    /// Runs the first key exchange over `link` and returns once data can flow.
    pub async fn connect<L: Link>(link: L, config: SessionConfig, events: impl Fn(Event) + Send + Sync + 'static) -> Result<Self, Code> {
        let streams = Streams::client(config.streams);
        let stats = Arc::new(Mutex::new(Stats::default()));
        let (stop, stopped) = watch::channel(false);
        let (ready, started) = oneshot::channel();
        let (engine, acts) = Client::start(config.timing, u64::from_le_bytes(crate::random()), boot_now());
        let driver = Driver {
            link,
            config: Arc::new(config),
            session: crate::random(),
            engine,
            keys: vec![],
            root: zero_root(),
            streams: streams.clone(),
            stats: stats.clone(),
            events: Box::new(events),
            ready: Some(ready),
            exchange: None,
            waiting: None,
            buf: vec![0; 2048],
        };
        tokio::spawn(driver.run(acts, stopped));
        started.await.unwrap_or(Err(Code::Unreachable))?;
        Ok(Self { streams, stats, stop })
    }

    /// Opens a connection to the site. This costs no round trip; a site that
    /// is down shows when the first answer is read.
    pub fn open(&self) -> io::Result<Stream> {
        self.streams.open()
    }

    pub fn stats(&self) -> Stats {
        *self.stats.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn close(&self) {
        let _ = self.stop.send(true);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

struct Running {
    epoch: u64,
    attempt: u8,
    since: Duration,
    task: JoinHandle<Result<(EpochKeys, Root), Failure>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Driver<L: Link> {
    link: L,
    config: Arc<SessionConfig>,
    session: [u8; 16],
    engine: Client,
    keys: Vec<EpochKeys>,
    root: Root,
    streams: Arc<Streams>,
    stats: Arc<Mutex<Stats>>,
    events: Box<dyn Fn(Event) + Send + Sync>,
    ready: Option<oneshot::Sender<Result<(), Code>>>,
    exchange: Option<Running>,
    waiting: Option<SendFuture>,
    buf: Vec<u8>,
}

/// Why the driver stopped.
struct End(Option<Code>);

impl From<Closed> for End {
    fn from(c: Closed) -> Self {
        End(Some(c.0.unwrap_or(Code::Unreachable)))
    }
}

/// One exchange on its own stream, with a new ephemeral key.
async fn exchange<L: Link>(
    link: L,
    config: Arc<SessionConfig>,
    session: [u8; 16],
    epoch: u64,
    attempt: u8,
    root: Root,
    index: u32,
) -> Result<(EpochKeys, Root), Failure> {
    // The edge gives no reason when it cannot read our message: it just ends
    // the stream.
    let refused = |_: io::Error| Code::ExchangeAuth;
    let mut s = link.open().await.map_err(|c| c.0.unwrap_or(Code::Unreachable))?;
    let exporter = link.exporter();
    let hello = Hello { session: &session, epoch, attempt, origin: &config.origin, padding: config.padding, exporter: &exporter };
    let (initiator, init) = initiate(&config.peer, &config.me, &hello)?;
    write_message(&mut s, &init).await.map_err(refused)?;
    let answer = read_message(&mut s).await.map_err(refused)?;
    let secrets = match initiator.finish(&config.me, &root, &answer) {
        Ok(s) => s,
        Err(f) => {
            // Tell the site's operator where its visitors were sent. Sealed
            // under the exchange, so the interceptor relays it unread or not
            // at all.
            // Wait until the edge has it (it then ends the stream), or the
            // session's close would discard it on the way.
            if let (Some(key), Some(dialed)) = (&f.answer, dialed(&link)) {
                let tell = async {
                    write_message(&mut s, &key.seal(&dialed)).await?;
                    s.shutdown().await?;
                    s.read_u8().await
                };
                let _ = tokio::time::timeout(Duration::from_secs(2), tell).await;
            }
            return Err(f);
        }
    };
    let (mut keys, hello) = EpochKeys::start(config.me.tunnel_secret(), &config.peer.tunnel, &secrets.psk, epoch, index)?;
    write_message(&mut s, &hello).await.map_err(|_| Code::TunnelAuth)?;
    keys.finish(&read_message(&mut s).await.map_err(|_| Code::TunnelAuth)?)?;
    Ok((keys, secrets.root))
}

fn dialed(link: &impl Link) -> Option<Dialed> {
    Some(Dialed { certificate: link.pinned()?, address: link.peer()? })
}

impl<L: Link> Driver<L> {
    async fn run(mut self, acts: Vec<Act>, stopped: watch::Receiver<bool>) {
        let End(code) = match self.perform(acts) {
            Err(e) => e,
            Ok(()) => self.drive(stopped).await,
        };
        self.exchange = None;
        self.waiting = None;
        self.keys.clear();
        self.streams.shut_down();
        self.link.close(code);
        if let Some(r) = self.ready.take() {
            let _ = r.send(Err(code.unwrap_or(Code::Unreachable)));
        }
        (self.events)(Event::Closed(code));
    }

    async fn drive(&mut self, mut stopped: watch::Receiver<bool>) -> End {
        loop {
            let acts = self.engine.tick(boot_now());
            if let Err(e) = self.perform(acts) {
                return e;
            }
            let delay = loop {
                let d = self.streams.poll();
                match self.pump() {
                    Ok(true) => {}
                    Ok(false) => break d,
                    Err(c) => return c.into(),
                }
            };
            self.stats.lock().unwrap_or_else(|e| e.into_inner()).rtt = self.link.rtt();
            // Never sleep long: after a suspend the ages have to be checked.
            let wait = self.engine.deadline().saturating_sub(boot_now()).min(delay.unwrap_or(Duration::MAX)).min(Duration::from_secs(5));

            tokio::select! {
                biased;
                _ = stopped.changed() => return End(None),
                r = async { match self.waiting.as_mut() { Some(f) => f.await, None => pending().await } } => {
                    self.waiting = None;
                    if let Err(c) = r {
                        return c.into();
                    }
                }
                r = self.link.recv() => {
                    let mut next = Some(r);
                    let mut budget = 64;
                    while let Some(r) = next {
                        match r {
                            Ok(d) => self.receive(&d),
                            Err(c) => return c.into(),
                        }
                        budget -= 1;
                        next = if budget > 0 { self.link.recv().now_or_never() } else { None };
                    }
                }
                r = async { match self.exchange.as_mut() { Some(e) => (&mut e.task).await, None => pending().await } } => {
                    if let Err(e) = self.exchanged(r.unwrap_or(Err(Code::ExchangeAuth.into()))) {
                        return e;
                    }
                }
                _ = self.streams.kicked() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    fn perform(&mut self, acts: Vec<Act>) -> Result<(), End> {
        for a in acts {
            match a {
                Act::Exchange { epoch, attempt } => {
                    let index = fresh_index(|i| self.keys.iter().any(|k| k.index() == i));
                    let task = tokio::spawn(exchange(
                        self.link.clone(),
                        self.config.clone(),
                        self.session,
                        epoch,
                        attempt,
                        self.root.clone(),
                        index,
                    ));
                    self.exchange = Some(Running { epoch, attempt, since: boot_now(), task });
                }
                Act::Confirm(epoch) => {
                    if self.waiting.is_none() {
                        self.send(epoch, vec![], false)?;
                    }
                }
                Act::Erase(epoch) => self.keys.retain(|k| k.epoch != epoch),
                Act::Stalled => (self.events)(Event::Stalled),
                Act::Close(code) => return Err(End(code)),
            }
        }
        Ok(())
    }

    fn exchanged(&mut self, r: Result<(EpochKeys, Root), Failure>) -> Result<(), End> {
        let Some(e) = self.exchange.take() else { return Ok(()) };
        let now = boot_now();
        match r {
            Err(f) => {
                if f.code == Code::OuterIntercepted {
                    (self.events)(Event::Intercepted { edge: f.report, dialed: dialed(&self.link) });
                }
                let acts = self.engine.exchange_failed(now, e.epoch, e.attempt, f.code);
                self.perform(acts)
            }
            Ok((keys, root)) => {
                let Some(acts) = self.engine.exchange_done(now, e.epoch, e.attempt) else { return Ok(()) };
                self.keys.push(keys);
                self.root = root;
                {
                    let mut s = self.stats.lock().unwrap_or_else(|e| e.into_inner());
                    s.epoch = e.epoch;
                    s.epoch_since = now;
                }
                (self.events)(Event::Epoch { epoch: e.epoch, took: now - e.since });
                self.perform(acts)?;
                if let Some(r) = self.ready.take() {
                    let _ = r.send(Ok(()));
                }
                Ok(())
            }
        }
    }

    fn receive(&mut self, d: &Bytes) {
        let opened = receiver_index(d).and_then(|i| self.keys.iter_mut().find(|k| k.index() == i)).and_then(|k| {
            let epoch = k.epoch;
            k.open(d, &mut self.buf).ok().map(|p| (epoch, p.map(<[u8]>::to_vec)))
        });
        let mut stats = self.stats.lock().unwrap_or_else(|e| e.into_inner());
        let Some((epoch, packet)) = opened else {
            stats.dropped += 1;
            return;
        };
        self.engine.received(boot_now(), epoch, packet.is_some());
        if let Some(p) = packet {
            stats.bytes_in += p.len() as u64;
            self.streams.push(&p);
        }
    }

    /// Encrypts and sends waiting packets until there are none, the carrier is
    /// full or no key may send. `true` if anything moved.
    fn pump(&mut self) -> Result<bool, Closed> {
        let mut moved = false;
        while self.waiting.is_none() {
            let Some(epoch) = self.engine.can_send(boot_now()) else { break };
            let spare = if self.exchange.is_some() { ROOM_FOR_EXCHANGE } else { 0 };
            let Some(p) = self.streams.pop(HEADER, spare) else { break };
            self.stats.lock().unwrap_or_else(|e| e.into_inner()).bytes_out += p.len() as u64;
            self.send(epoch, p, true)?;
            moved = true;
        }
        Ok(moved)
    }

    fn send(&mut self, epoch: u64, mut packet: Vec<u8>, data: bool) -> Result<(), Closed> {
        let Some(k) = self.keys.iter_mut().find(|k| k.epoch == epoch) else { return Ok(()) };
        let size = self.config.padding.padded(packet.len(), INNER_MTU);
        let Some(d) = k.seal(&mut packet, size, &mut self.buf) else { return Ok(()) };
        self.engine.sent(boot_now(), data);
        match self.link.send(Bytes::copy_from_slice(d)) {
            Sent::Done => Ok(()),
            Sent::Wait(f) => {
                self.waiting = Some(f);
                Ok(())
            }
            Sent::Closed(c) => Err(c),
        }
    }
}
