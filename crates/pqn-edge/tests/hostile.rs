// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The real server under fire: garbage packets, clients that vanish at any
//! moment, and clients that say nothing or nonsense. It must neither panic nor
//! lose its places, and still serve an honest client afterwards.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use bytes::Bytes;
use pqn_carrier::connect;
use pqn_edge::{Config, Keys, Limits, serve};
use pqn_epoch::Timing;
use pqn_proto::{EDGE_PATH, Identity, Padding};
use pqn_tunnel::{Link, Session, SessionConfig, StreamOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static PANICS: AtomicUsize = AtomicUsize::new(0);

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, n: u64) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Random packets, half of them with the start of a real QUIC packet.
fn garbage(to: SocketAddr, count: u32) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut r = Rng(7);
    for i in 0..count {
        let n = r.below(1400);
        let mut p = r.bytes(n);
        if i % 2 == 0 && p.len() > 30 {
            p[0] |= 0xc0;
            p[1..5].copy_from_slice(&[0, 0, 0, (i % 3 != 0).into()]);
            p[5] %= 21;
            let second = 6 + usize::from(p[5]);
            p[second] %= 21;
            p.resize(1200, 0);
        }
        let _ = s.send_to(&p, to);
        if i % 64 == 0 {
            std::thread::sleep(Duration::from_micros(300));
        }
    }
}

/// What a bad client does once it is connected. The caller cuts it off.
async fn misbehave(kind: u64, link: impl Link, data: Vec<u8>) {
    match kind {
        // Nonsense instead of a first message, or half of one.
        1 | 2 => {
            let Ok(mut s) = link.open().await else { return };
            if kind == 1 {
                let _ = s.write_u16(data.len() as u16).await;
            }
            let _ = s.write_all(&data).await;
            let mut b = vec![];
            let _ = s.read_to_end(&mut b).await;
            assert!(b.is_empty(), "nonsense gets no answer");
        }
        // Datagrams before there is any key.
        3 => {
            for part in data.chunks(1100) {
                let _ = link.send(Bytes::copy_from_slice(part));
            }
            std::future::pending::<()>().await;
        }
        // Many streams that never say anything.
        _ => {
            let mut held = vec![];
            while held.len() < 12 {
                match tokio::time::timeout(Duration::from_millis(20), link.open()).await {
                    Ok(Ok(s)) => held.push(s),
                    _ => break,
                }
            }
            std::future::pending::<()>().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_survives_hostile_clients() {
    let standard = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |i| {
        PANICS.fetch_add(1, Relaxed);
        standard(i);
    }));
    // With few places most of them are turned away. With many they all get in.
    attack(40).await;
    attack(4000).await;
    assert_eq!(PANICS.load(Relaxed), 0, "something panicked; see above");
}

async fn attack(sessions: usize) {
    let site = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("tcp:{}", site.local_addr().unwrap()).parse().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = site.accept().await {
            tokio::spawn(async move {
                let mut b = [0; 4];
                if s.read_exact(&mut b).await.is_ok() {
                    let _ = s.write_all(&b).await;
                }
            });
        }
    });
    let keys = Keys::generate(false);
    let (cert, peer) = (keys.certificate.hash(), keys.identities[0].public.clone());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let config = Config { origin: "a.example".into(), addrs: vec![addr], source: None, private: false, allow: vec![] };
    let limits = Limits { sessions, per_source: u32::MAX, per_minute: u32::MAX, ..Limits::default() };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let stopped = async { drop(stopped.await) };
        serve(socket, keys, &config, upstream, limits, stopped).await.unwrap();
    });

    // Clients that go away in the middle of whatever they are doing.
    let noise = std::thread::spawn(move || garbage(addr, 60_000));
    let mut all = tokio::task::JoinSet::new();
    let mut r = Rng(99);
    let began = Instant::now();
    for i in 0..2000 {
        while all.len() >= 24 {
            all.join_next().await.unwrap().unwrap();
        }
        let (kind, wait, size) = (i % 5, r.below(60), r.below(9000));
        let data = r.bytes(size);
        all.spawn(async move {
            let path = if kind == 0 { "/elsewhere" } else { EDGE_PATH };
            let talk = async {
                if let Ok(link) = connect(addr, cert, path, Duration::from_secs(5)).await {
                    misbehave(kind, link, data).await;
                }
            };
            let _ = tokio::time::timeout(Duration::from_millis(5 + wait), talk).await;
        });
    }
    while let Some(r) = all.join_next().await {
        r.unwrap();
    }
    noise.join().unwrap();
    eprintln!("{sessions} places: 2,000 bad clients and 60,000 bad packets in {:?}", began.elapsed());

    // Vanished clients hold their places until the outer connection times out,
    // but an honest one still gets in and gets its answer.
    let until = Instant::now() + Duration::from_secs(45);
    let link = loop {
        match connect(addr, cert, EDGE_PATH, Duration::from_secs(5)).await {
            Ok(l) => break l,
            Err(e) => assert!(Instant::now() < until, "{e}"),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let me = Arc::new(Identity::generate(peer.suite));
    let (timing, padding, streams) = (Timing::default(), Padding::Off, StreamOptions::CLIENT);
    let config = SessionConfig { timing, padding, origin: "a.example:443".into(), peer, me, streams };
    let session = Session::connect(link, config, |_| {}).await.unwrap();
    let mut s = session.open().unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut b = [0; 4];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
    drop((s, session));

    let _ = stop.send(());
    server.await.unwrap();
}
