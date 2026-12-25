// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The edge's end of a session.

use std::collections::HashSet;
use std::future::{Future, pending};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use pqn_epoch::{EdgeAct, Key, Offer, Server, Timing};
use pqn_proto::{Code, Diagnosis, Dialed, Fingerprint, Identity, Interception, Padding, PublicKeys, Root, receive, zero_root};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;

use crate::engine::{HEADER, fresh_index};
use crate::link::SendFuture;
use crate::{
    Closed, EpochKeys, INNER_MTU, Link, ROOM_FOR_EXCHANGE, Sent, Stream, StreamOptions, Streams, boot_now, read_message, receiver_index,
    wall_offset, write_message,
};

/// Connections one session may hold open to the site.
const MAX_STREAMS: usize = 16;
/// Exchanges one session may have running.
const MAX_EXCHANGES: usize = 3;
/// Exchanges one session may start at once. After that it gets one more per
/// second, so a client that keeps asking cannot use up the processor.
const BURST: f64 = 8.0;

#[derive(Clone)]
pub struct EdgeConfig {
    pub timing: Timing,
    pub ids: Arc<Vec<Identity>>,
    /// `host:port` of the site this edge serves.
    pub origin: String,
    pub streams: StreamOptions,
    /// Fingerprints of the clients to accept. `None` accepts everyone; each
    /// session still reaches only the one site.
    pub allow: Option<Arc<HashSet<Fingerprint>>>,
    /// Limits how many exchanges compute at once across all sessions.
    pub compute: Arc<Semaphore>,
    /// SHA-256 of the certificate this edge presents. An intercepted client
    /// learns it, sealed, so that it can tell where the attack happened.
    pub certificate: [u8; 32],
    /// Called once for each intercepted exchange, with what this edge saw and
    /// what the client reported back, when it did. Nothing reaches the site.
    pub intercepted: Option<Arc<Operator>>,
}

/// Who a session belongs to: the client's keys, its session ID, its padding.
type Peer = (PublicKeys, [u8; 16], Padding);

/// What exchange tasks need to know about their session.
struct Shared {
    expects: u64,
    root: Root,
    /// Fixed by the first committed epoch.
    peer: Option<Peer>,
}

struct Candidate {
    epoch: u64,
    attempt: u8,
    keys: EpochKeys,
    root: Root,
    peer: Peer,
    /// Tells the task that packets under the new keys can be read from now on.
    installed: oneshot::Sender<()>,
}

struct Slot {
    key: Key,
    keys: EpochKeys,
}

/// Serves one client until it leaves. `site` handles each connection.
/// Tells the site's operator about an intercepted exchange.
pub type Operator = dyn Fn(&Intercepted) + Send + Sync;

/// One intercepted exchange, as the site's operator should learn of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intercepted {
    /// Where the outer connection came from: the interceptor's address.
    pub seen_from: Option<SocketAddr>,
    /// This edge's own certificate hash.
    pub edge_certificate: [u8; 32],
    /// What the visitor had been told to connect to, sealed by it.
    pub dialed: Option<Dialed>,
}

impl Intercepted {
    pub fn diagnosis(&self) -> Diagnosis {
        Diagnosis::of(self.dialed.as_ref(), Some(&self.edge_certificate))
    }
}

pub async fn serve_link<L, F, Fut>(link: L, config: EdgeConfig, site: F) -> Option<Code>
where
    L: Link,
    F: Fn(Stream) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let streams = Streams::edge(config.streams);
    let (found, mut candidates) = mpsc::channel(MAX_EXCHANGES);
    let mut d = Driver {
        engine: Server::new(config.timing, boot_now()),
        shared: Arc::new(Mutex::new(Shared { expects: 0, root: zero_root(), peer: None })),
        slots: vec![],
        pending: None,
        next_id: 0,
        padding: Padding::Off,
        waiting: None,
        buf: vec![0; 2048],
        streams: streams.clone(),
        link: link.clone(),
    };
    let mut exchanges = JoinSet::new();
    let mut connections = JoinSet::new();
    let offset = wall_offset();
    let (mut credit, mut counted) = (BURST, boot_now());

    let code = loop {
        // After a restored memory snapshot, counters could repeat. The clock
        // jump that comes with it ends every session.
        if wall_offset().abs_diff(offset) > Duration::from_secs(10) {
            break Some(Code::RekeyDeadline);
        }
        let acts = d.engine.tick(boot_now());
        if let Err(code) = d.perform(acts) {
            break code;
        }
        let delay = loop {
            let delay = streams.poll();
            match d.pump(if exchanges.is_empty() { 0 } else { ROOM_FOR_EXCHANGE }) {
                Ok(true) => {}
                Ok(false) => break Ok(delay),
                Err(c) => break Err(c),
            }
        };
        let delay = match delay {
            Ok(delay) => delay.unwrap_or(Duration::MAX),
            Err(c) => break c.0,
        };
        let mut wait = d.engine.deadline().saturating_sub(boot_now()).min(delay).min(Duration::from_secs(5));
        let now = boot_now();
        // One second, or less when a test runs the whole schedule faster.
        let step = (config.timing.rekey.0 / 95).as_secs_f64();
        credit = BURST.min(credit + (now - counted).as_secs_f64() / step);
        counted = now;
        if credit < 1.0 {
            wait = wait.min(Duration::from_secs_f64((1.0 - credit) * step));
        }

        tokio::select! {
            biased;
            r = async { match d.waiting.as_mut() { Some(f) => f.await, None => pending().await } } => {
                d.waiting = None;
                if let Err(c) = r {
                    break c.0;
                }
            }
            r = link.recv() => {
                let mut next = Some(r);
                let mut budget = 64;
                let mut end = None;
                while let Some(r) = next {
                    match r.map(|p| d.receive(&p)) {
                        Ok(Ok(())) => {}
                        Ok(Err(code)) => end = Some(code),
                        Err(c) => end = Some(c.0),
                    }
                    budget -= 1;
                    next = if budget > 0 && end.is_none() { link.recv().now_or_never() } else { None };
                }
                if let Some(code) = end {
                    break code;
                }
            }
            Some(c) = candidates.recv() => d.install(c),
            r = link.accept(), if exchanges.len() < MAX_EXCHANGES && credit >= 1.0 => match r {
                Ok(s) => {
                    credit -= 1.0;
                    let used: Vec<u32> = d.slots.iter().map(|s| s.keys.index()).collect();
                    let index = fresh_index(|i| used.contains(&i));
                    exchanges.spawn(answer(s, config.clone(), d.shared.clone(), link.exporter(), link.peer(), index, found.clone()));
                }
                Err(c) => break c.0,
            },
            Some(_) = exchanges.join_next() => {}
            s = streams.accept(), if connections.len() < MAX_STREAMS => {
                connections.spawn(site(s));
            }
            Some(_) = connections.join_next() => {}
            _ = streams.kicked() => {}
            _ = tokio::time::sleep(wait) => {}
        }
    };
    d.slots.clear();
    streams.shut_down();
    link.close(code);
    code
}

/// Handles one exchange stream. Any error simply ends the stream: whoever
/// cannot even form a valid message learns nothing.
async fn answer<S>(
    mut s: S,
    config: EdgeConfig,
    shared: Arc<Mutex<Shared>>,
    exporter: [u8; 32],
    peer_addr: Option<SocketAddr>,
    index: u32,
    found: mpsc::Sender<Candidate>,
) -> Option<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let limit = Duration::from_secs(10);
    let msg = tokio::time::timeout(limit, read_message(&mut s)).await.ok()?.ok()?;
    let permit = config.compute.acquire().await.ok()?;
    let (r, me) = receive(&config.ids, &msg).ok()?;
    let peer = (r.client.clone(), r.session, r.padding());
    let (epoch, attempt) = (r.epoch, r.attempt);
    let (refuse, previous) = {
        let g = shared.lock().unwrap_or_else(|e| e.into_inner());
        let refuse = if r.exporter != exporter {
            Some(Code::OuterIntercepted)
        } else if r.origin != config.origin {
            Some(Code::OriginUnknown)
        } else if config.allow.as_ref().is_some_and(|a| !a.contains(&r.client.fingerprint())) {
            Some(Code::ClientNotAllowed)
        } else if epoch != g.expects {
            Some(Code::EpochMismatch)
        } else if g.peer.as_ref().is_some_and(|p| *p != peer) {
            // One session belongs to one client from beginning to end.
            Some(Code::ClientNotAllowed)
        } else {
            None
        };
        (refuse, g.root.clone())
    };
    // Interception: tell the client, sealed, what this end saw. Nothing
    // reaches the site.
    let seen = (refuse == Some(Code::OuterIntercepted))
        .then_some(peer_addr)
        .flatten()
        .map(|seen_from| Interception { edge_certificate: config.certificate, seen_from });
    let (msg, secrets, report_key) = r.respond(refuse, &exporter, &previous, seen.as_ref()).ok()?;
    drop(permit);
    let sent = write_message(&mut s, &msg).await;
    let Some(secrets) = secrets else {
        // Keep the stream until the client has read the reason. After E103 the
        // client answers with what it had been told to connect to.
        let answer = match sent {
            Ok(()) => tokio::time::timeout(limit, read_message(&mut s)).await.ok().and_then(Result::ok),
            Err(_) => None,
        };
        if let (Some(key), Some(f)) = (report_key, &config.intercepted) {
            let dialed = answer.and_then(|m| key.open(&m));
            f(&Intercepted { seen_from: peer_addr, edge_certificate: config.certificate, dialed });
        }
        return None;
    };
    sent.ok()?;
    let hello = tokio::time::timeout(limit, read_message(&mut s)).await.ok()?.ok()?;
    let (keys, reply) = EpochKeys::accept(me.tunnel_secret(), &peer.0.tunnel, &secrets.psk, epoch, index, &hello).ok()?;
    let (installed, ready) = oneshot::channel();
    found.send(Candidate { epoch, attempt, keys, root: secrets.root, peer, installed }).await.ok()?;
    ready.await.ok()?;
    write_message(&mut s, &reply).await.ok()?;
    // Leave closing to the client, so that the reply is not cut off.
    let _ = tokio::time::timeout(limit, read_message(&mut s)).await;
    Some(())
}

struct Driver<L: Link> {
    link: L,
    engine: Server,
    shared: Arc<Mutex<Shared>>,
    slots: Vec<Slot>,
    /// Root and client of the unconfirmed candidate.
    pending: Option<(u64, Root, Peer)>,
    next_id: u64,
    padding: Padding,
    waiting: Option<SendFuture>,
    buf: Vec<u8>,
    streams: Arc<Streams>,
}

impl<L: Link> Driver<L> {
    fn install(&mut self, c: Candidate) {
        let id = self.next_id;
        if let Offer::Accepted(acts) = self.engine.offer(boot_now(), c.epoch, c.attempt, id) {
            let _ = self.perform(acts);
            self.next_id += 1;
            self.slots.push(Slot { key: Key::Candidate(id), keys: c.keys });
            self.pending = Some((id, c.root, c.peer));
            let _ = c.installed.send(());
        }
        // Otherwise `installed` is dropped and the task ends its stream.
    }

    fn perform(&mut self, acts: Vec<EdgeAct>) -> Result<(), Option<Code>> {
        for a in acts {
            match a {
                EdgeAct::Commit { epoch, id } => {
                    for s in self.slots.iter_mut().filter(|s| s.key == Key::Candidate(id)) {
                        s.key = Key::Epoch(epoch);
                    }
                    if let Some((_, root, peer)) = self.pending.take_if(|p| p.0 == id) {
                        let mut g = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                        g.root = root;
                        g.expects = epoch + 1;
                        self.padding = peer.2;
                        g.peer.get_or_insert(peer);
                    }
                }
                EdgeAct::Answer(epoch) => {
                    if self.waiting.is_none() {
                        self.send(epoch, vec![], false).map_err(|c| c.0)?;
                    }
                }
                EdgeAct::EraseCandidate(id) => {
                    self.slots.retain(|s| s.key != Key::Candidate(id));
                    self.pending.take_if(|p| p.0 == id);
                }
                EdgeAct::Erase(epoch) => self.slots.retain(|s| s.key != Key::Epoch(epoch)),
                EdgeAct::Close(code) => return Err(code),
            }
        }
        Ok(())
    }

    fn receive(&mut self, d: &Bytes) -> Result<(), Option<Code>> {
        let Some(slot) = receiver_index(d).and_then(|i| self.slots.iter_mut().find(|s| s.keys.index() == i)) else { return Ok(()) };
        let key = slot.key;
        let Ok(packet) = slot.keys.open(d, &mut self.buf) else { return Ok(()) };
        let packet = packet.map(<[u8]>::to_vec);
        let acts = self.engine.received(boot_now(), key, packet.is_some());
        self.perform(acts)?;
        if let Some(p) = packet {
            self.streams.push(&p);
        }
        Ok(())
    }

    fn pump(&mut self, spare: usize) -> Result<bool, Closed> {
        let mut moved = false;
        while self.waiting.is_none() {
            let Some(epoch) = self.engine.can_send(boot_now()) else { break };
            let Some(p) = self.streams.pop(HEADER, spare) else { break };
            self.send(epoch, p, true)?;
            moved = true;
        }
        Ok(moved)
    }

    fn send(&mut self, epoch: u64, mut packet: Vec<u8>, data: bool) -> Result<(), Closed> {
        let Some(s) = self.slots.iter_mut().find(|s| s.key == Key::Epoch(epoch)) else { return Ok(()) };
        let size = self.padding.padded(packet.len(), INNER_MTU);
        let Some(d) = s.keys.seal(&mut packet, size, &mut self.buf) else { return Ok(()) };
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
