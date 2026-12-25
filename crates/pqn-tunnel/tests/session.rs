// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Client and edge over an in-memory carrier: rotation under load, refusals,
//! and packets an attacker injects, repeats or changes.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use pqn_epoch::Timing;
use pqn_proto::{Code, Identity, Padding, Suite};
use pqn_tunnel::{Closed, EdgeConfig, Event, Link, Sent, Session, SessionConfig, StreamOptions, serve_link};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch};

/// Network conditions both directions share.
#[derive(Default)]
struct Net {
    /// Loses one datagram in this many.
    lose_one_in: AtomicU64,
    /// Also delivers every datagram twice, and a damaged copy.
    hostile: AtomicBool,
    no_datagrams: AtomicBool,
    no_streams: AtomicBool,
    count: AtomicU64,
}

#[derive(Clone)]
struct Mem {
    tx: mpsc::Sender<Bytes>,
    rx: Arc<AsyncMutex<mpsc::Receiver<Bytes>>>,
    dial: mpsc::Sender<DuplexStream>,
    dialled: Arc<AsyncMutex<mpsc::Receiver<DuplexStream>>>,
    closed: Arc<watch::Sender<Option<Closed>>>,
    exporter: [u8; 32],
    net: Arc<Net>,
}

fn pair(net: Arc<Net>, exporters: ([u8; 32], [u8; 32])) -> (Mem, Mem) {
    let (atx, arx) = mpsc::channel(256);
    let (btx, brx) = mpsc::channel(256);
    let (ad, adr) = mpsc::channel(4);
    let (bd, bdr) = mpsc::channel(4);
    let closed = Arc::new(watch::channel(None).0);
    let make = |tx, rx, dial, dialled, exporter| Mem {
        tx,
        rx: Arc::new(AsyncMutex::new(rx)),
        dial,
        dialled: Arc::new(AsyncMutex::new(dialled)),
        closed: closed.clone(),
        exporter,
        net: net.clone(),
    };
    (make(atx, brx, ad, bdr, exporters.0), make(btx, arx, bd, adr, exporters.1))
}

impl Mem {
    async fn gone(&self) -> Closed {
        self.closed.subscribe().wait_for(Option::is_some).await.unwrap().unwrap()
    }
}

impl Link for Mem {
    type Stream = DuplexStream;

    fn send(&self, d: Bytes) -> Sent {
        if let Some(c) = *self.closed.borrow() {
            return Sent::Closed(c);
        }
        let n = self.net.count.fetch_add(1, Relaxed) + 1;
        let one_in = self.net.lose_one_in.load(Relaxed);
        if self.net.no_datagrams.load(Relaxed) || (one_in > 0 && n.is_multiple_of(one_in)) {
            return Sent::Done;
        }
        if self.net.hostile.load(Relaxed) {
            let mut bad = d.to_vec();
            let i = (n as usize * 7) % bad.len();
            bad[i] ^= 0x10;
            let _ = self.tx.try_send(bad.into());
            let _ = self.tx.try_send(d.clone());
        }
        match self.tx.try_send(d) {
            Ok(()) => Sent::Done,
            Err(mpsc::error::TrySendError::Full(d)) => {
                let tx = self.tx.clone();
                Sent::Wait(Box::pin(async move { tx.send(d).await.map_err(|_| Closed(None)) }))
            }
            Err(_) => Sent::Closed(Closed(None)),
        }
    }

    async fn recv(&self) -> Result<Bytes, Closed> {
        let mut rx = self.rx.lock().await;
        tokio::select! { Some(d) = rx.recv() => Ok(d), c = self.gone() => Err(c) }
    }

    async fn open(&self) -> Result<DuplexStream, Closed> {
        if self.net.no_streams.load(Relaxed) {
            std::future::pending::<()>().await;
        }
        let (a, b) = tokio::io::duplex(16384);
        self.dial.send(b).await.map_err(|_| Closed(None))?;
        Ok(a)
    }

    async fn accept(&self) -> Result<DuplexStream, Closed> {
        let mut rx = self.dialled.lock().await;
        tokio::select! { Some(s) = rx.recv() => Ok(s), c = self.gone() => Err(c) }
    }

    fn exporter(&self) -> [u8; 32] {
        self.exporter
    }

    fn close(&self, code: Option<Code>) {
        self.closed.send_if_modified(|c| {
            c.is_none() && {
                *c = Some(Closed(code));
                true
            }
        });
    }

    fn rtt(&self) -> Duration {
        Duration::from_millis(1)
    }
}

struct Setup {
    net: Arc<Net>,
    suite: Suite,
    timing: Timing,
    padding: Padding,
    exporters: ([u8; 32], [u8; 32]),
    origin: &'static str,
    wrong_pin: bool,
    allow_only_others: bool,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            net: Arc::default(),
            suite: Suite::XWing,
            timing: Timing::default(),
            padding: Padding::Off,
            exporters: ([1; 32], [1; 32]),
            origin: "postqnet.pages.dev:443",
            wrong_pin: false,
            allow_only_others: false,
        }
    }
}

type Events = Arc<Mutex<Vec<Event>>>;

async fn start(s: Setup) -> (Result<Session, Code>, Events, tokio::task::JoinHandle<Option<Code>>) {
    let (a, b) = pair(s.net, s.exporters);
    let ids = Arc::new(vec![Identity::generate(Suite::XWing), Identity::generate(Suite::Xp1024)]);
    let peer = if s.wrong_pin {
        Identity::generate(s.suite).public
    } else {
        ids.iter().find(|i| i.public.suite == s.suite).unwrap().public.clone()
    };
    let config = EdgeConfig {
        timing: s.timing,
        ids,
        origin: "postqnet.pages.dev:443".into(),
        streams: StreamOptions::EDGE,
        allow: s.allow_only_others.then(|| Arc::new(HashSet::new())),
        compute: Arc::new(Semaphore::new(2)),
        certificate: [0; 32],
        intercepted: None,
    };
    let edge = tokio::spawn(serve_link(b, config, |c| async move {
        let (mut r, mut w) = tokio::io::split(c);
        let _ = tokio::io::copy(&mut r, &mut w).await;
        let _ = w.shutdown().await;
    }));
    let events = Events::default();
    let log = events.clone();
    let config = SessionConfig {
        timing: s.timing,
        padding: s.padding,
        origin: s.origin.into(),
        peer,
        me: Arc::new(Identity::generate(s.suite)),
        streams: StreamOptions::CLIENT,
    };
    let session = Session::connect(a, config, move |e| log.lock().unwrap().push(e)).await;
    (session, events, edge)
}

async fn echo(s: &Session, size: usize) {
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let (mut r, mut w) = tokio::io::split(s.open().unwrap());
    let copy = data.clone();
    let t = tokio::spawn(async move {
        w.write_all(&copy).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut back = vec![];
    r.read_to_end(&mut back).await.unwrap();
    t.await.unwrap();
    assert!(back == data, "{} of {} bytes came back", back.len(), data.len());
}

fn epochs(e: &Events) -> Vec<u64> {
    e.lock().unwrap().iter().filter_map(|e| if let Event::Epoch { epoch, .. } = e { Some(*epoch) } else { None }).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_flows_with_every_suite_and_padding() {
    for suite in Suite::ALL {
        for padding in [Padding::Off, Padding::Bucket, Padding::Full] {
            let (s, ..) = start(Setup { suite, padding, ..Setup::default() }).await;
            echo(&s.unwrap(), 200_000).await;
        }
    }
}

/// Epochs last 0.8 to 0.9 s here instead of 95 to 110 s. A transfer runs
/// across several switches, on a network that loses, repeats and damages
/// packets. Every byte has to arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_rotate_under_load_without_losing_a_byte() {
    for (lose_one_in, hostile) in [(0, false), (100, true)] {
        let net = Arc::new(Net::default());
        net.lose_one_in.store(lose_one_in, Relaxed);
        net.hostile.store(hostile, Relaxed);
        let (s, events, _) = start(Setup { net, timing: Timing::faster(120), ..Setup::default() }).await;
        let s = s.unwrap();
        let began = std::time::Instant::now();
        while began.elapsed() < Duration::from_secs(5) {
            echo(&s, 100_000).await;
        }
        let e = epochs(&events);
        assert!(e.len() >= 5, "only {e:?}");
        assert!(e.windows(2).all(|w| w[1] == w[0] + 1), "{e:?}");
        assert!(!events.lock().unwrap().iter().any(|e| matches!(e, Event::Closed(_) | Event::Stalled)));
        if hostile {
            assert!(s.stats().dropped > 100, "repeated and damaged packets must be refused");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_new_keys_the_session_stalls_and_ends() {
    let net = Arc::new(Net::default());
    let (s, events, edge) = start(Setup { net: net.clone(), timing: Timing::faster(60), ..Setup::default() }).await;
    let s = s.unwrap();
    echo(&s, 1000).await;
    net.no_streams.store(true, Relaxed);
    tokio::time::sleep(Duration::from_millis(2700)).await;
    let log = events.lock().unwrap().clone();
    assert!(log.contains(&Event::Stalled), "{log:?}");
    assert_eq!(log.last(), Some(&Event::Closed(Some(Code::RekeyDeadline))));
    assert!(s.open().is_err());
    assert_eq!(edge.await.unwrap(), Some(Code::RekeyDeadline));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_name_the_reason() {
    let intercepted = Setup { exporters: ([1; 32], [2; 32]), ..Setup::default() };
    assert_eq!(start(intercepted).await.0.err(), Some(Code::OuterIntercepted));
    assert_eq!(start(Setup { origin: "other.example:443", ..Setup::default() }).await.0.err(), Some(Code::OriginUnknown));
    assert_eq!(start(Setup { allow_only_others: true, ..Setup::default() }).await.0.err(), Some(Code::ClientNotAllowed));
    let t = std::time::Instant::now();
    assert_eq!(start(Setup { wrong_pin: true, ..Setup::default() }).await.0.err(), Some(Code::ExchangeAuth));
    assert!(t.elapsed() < Duration::from_secs(4), "a server without the key must not take long to notice");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_datagrams_are_reported() {
    let net = Arc::new(Net::default());
    net.no_datagrams.store(true, Relaxed);
    let (s, events, _) = start(Setup { net, ..Setup::default() }).await;
    let _s = s.unwrap();
    tokio::time::sleep(Duration::from_millis(3300)).await;
    assert_eq!(events.lock().unwrap().last(), Some(&Event::Closed(Some(Code::DatagramsLost))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_client_ends_the_edge() {
    let (s, _, edge) = start(Setup::default()).await;
    let s = s.unwrap();
    echo(&s, 10).await;
    drop(s);
    assert_eq!(tokio::time::timeout(Duration::from_secs(1), edge).await.unwrap().unwrap(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_cannot_flood_the_edge_with_exchanges() {
    let (a, b) = pair(Arc::default(), ([1; 32], [1; 32]));
    let config = EdgeConfig {
        timing: Timing::default(),
        ids: Arc::new(vec![Identity::generate(Suite::XWing)]),
        origin: "postqnet.pages.dev:443".into(),
        streams: StreamOptions::EDGE,
        allow: None,
        compute: Arc::new(Semaphore::new(2)),
        certificate: [0; 32],
        intercepted: None,
    };
    let _edge = tokio::spawn(serve_link(b, config, |_| async {}));
    let handled = Arc::new(AtomicU64::new(0));
    let count = handled.clone();
    let flood = tokio::spawn(async move {
        loop {
            let mut s = a.open().await.unwrap();
            pqn_tunnel::write_message(&mut s, &[0; 3000]).await.unwrap();
            let mut rest = vec![];
            let _ = s.read_to_end(&mut rest).await;
            count.fetch_add(1, Relaxed);
        }
    });
    tokio::time::sleep(Duration::from_millis(2500)).await;
    flood.abort();
    let n = handled.load(Relaxed);
    assert!((8..=11).contains(&n), "{n} exchanges in 2.5 seconds");
}
