// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The real WebTransport carrier on loopback, including every way a middlebox
//! can interfere with it. Each case has to end in its own code, and the site
//! must never see a byte.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pqn_carrier::{EdgeCertificate, Listener, WtLink, connect, establish, post_quantum_provider, quic_answers};
use pqn_epoch::Timing;
use pqn_proto::{Code, Diagnosis, EDGE_PATH, Identity, Padding, PublicKeys, Suite};
use pqn_tunnel::{EdgeConfig, Event, Intercepted, Link, Sent, Session, SessionConfig, StreamOptions, serve_link};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

const LIMIT: Duration = Duration::from_secs(4);

struct Edge {
    addr: SocketAddr,
    hash: [u8; 32],
    peer: PublicKeys,
    site_connections: Arc<AtomicUsize>,
    /// What the edge told its operator about intercepted visitors.
    reports: Arc<Mutex<Vec<Intercepted>>>,
}

fn socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

fn start_edge(timing: Timing) -> Edge {
    let cert = EdgeCertificate::generate();
    let hash = cert.hash();
    let listener = Listener::new(socket(), &cert).unwrap();
    let addr = listener.local_addr().unwrap();
    let ids = Arc::new(vec![Identity::generate(Suite::XWing)]);
    let peer = ids[0].public.clone();
    let site_connections = Arc::new(AtomicUsize::new(0));
    let count = site_connections.clone();
    let reports = Arc::new(Mutex::new(vec![]));
    let told = reports.clone();
    tokio::spawn(async move {
        loop {
            let incoming = listener.accept().await;
            let config = EdgeConfig {
                timing,
                ids: ids.clone(),
                origin: "a.example:443".into(),
                streams: StreamOptions::EDGE,
                allow: None,
                compute: Arc::new(Semaphore::new(2)),
                certificate: hash,
                intercepted: Some({
                    let told = told.clone();
                    Arc::new(move |i: &Intercepted| told.lock().unwrap().push(*i))
                }),
            };
            let count = count.clone();
            tokio::spawn(async move {
                let Some(link) = establish(incoming).await else { return };
                serve_link(link, config, move |c| {
                    count.fetch_add(1, Relaxed);
                    async move {
                        let (mut r, mut w) = tokio::io::split(c);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    }
                })
                .await;
            });
        }
    });
    Edge { addr, hash, peer, site_connections, reports }
}

async fn session(link: WtLink, peer: PublicKeys, timing: Timing, events: impl Fn(Event) + Send + Sync + 'static) -> Result<Session, Code> {
    let me = Arc::new(Identity::generate(peer.suite));
    Session::connect(
        link,
        SessionConfig { timing, padding: Padding::Off, origin: "a.example:443".into(), peer, me, streams: StreamOptions::CLIENT },
        events,
    )
    .await
}

async fn echo(s: &Session, size: usize) {
    let data: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
    let (mut r, mut w) = tokio::io::split(s.open().unwrap());
    let copy = data.clone();
    tokio::spawn(async move {
        w.write_all(&copy).await.unwrap();
        w.shutdown().await.unwrap();
    });
    let mut back = vec![];
    r.read_to_end(&mut back).await.unwrap();
    assert!(back == data);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_works_and_rotates() {
    let t = Timing::faster(120);
    let edge = start_edge(t);
    let link = connect(edge.addr, edge.hash, EDGE_PATH, LIMIT).await.unwrap();
    let epochs = Arc::new(AtomicUsize::new(0));
    let e = epochs.clone();
    let s = session(link, edge.peer, t, move |ev| {
        if matches!(ev, Event::Epoch { .. }) {
            e.fetch_add(1, Relaxed);
        }
    })
    .await
    .unwrap();
    let began = std::time::Instant::now();
    while began.elapsed() < Duration::from_secs(4) {
        echo(&s, 2_000_000).await;
    }
    assert!(epochs.load(Relaxed) >= 4, "{} epochs", epochs.load(Relaxed));
}

/// E101: something answers with a certificate of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_different_certificate_is_refused() {
    let edge = start_edge(Timing::default());
    assert_eq!(connect(edge.addr, [0; 32], EDGE_PATH, LIMIT).await.err(), Some(Code::OuterCertUntrusted));
}

/// E102: the other end insists on a classical key exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_classical_only_server_is_refused() {
    let cert = EdgeCertificate::generate();
    let classical = Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],
        ..aws_lc_rs::default_provider()
    });
    let listener = Listener::with_provider(socket(), &cert, classical).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let i = listener.accept().await;
            tokio::spawn(establish(i));
        }
    });
    assert_eq!(connect(addr, cert.hash(), EDGE_PATH, LIMIT).await.err(), Some(Code::OuterPqRefused));
}

/// Only the client starts streams. The edge has no credit for one, so an edge
/// that tried, for example to start an exchange, would wait forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_edge_cannot_open_a_stream() {
    let cert = EdgeCertificate::generate();
    let listener = Listener::new(socket(), &cert).unwrap();
    let addr = listener.local_addr().unwrap();
    let edge = tokio::spawn(async move { establish(listener.accept().await).await.unwrap() });
    let client = connect(addr, cert.hash(), EDGE_PATH, LIMIT).await.unwrap();
    let edge = edge.await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(800), edge.open()).await.is_err(), "the edge opened a stream");
    // The other way works.
    let send = async {
        let mut s = client.open().await.unwrap();
        s.write_all(&[7]).await.unwrap();
        s
    };
    let receive = tokio::time::timeout(LIMIT, async {
        let mut s = edge.accept().await.unwrap();
        s.read_u8().await.unwrap()
    });
    let (_kept, got) = tokio::join!(send, receive);
    assert_eq!(got.unwrap(), 7);
}

/// E103: a middlebox whose certificate the client does accept. It decrypts the
/// outer connection and forwards every stream and datagram unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trusted_interceptor_is_detected() {
    let edge = start_edge(Timing::default());
    let cert = EdgeCertificate::generate();
    let mitm = Listener::new(socket(), &cert).unwrap();
    let addr = mitm.local_addr().unwrap();
    let forwarded = Arc::new(AtomicUsize::new(0));
    let count = forwarded.clone();
    tokio::spawn(async move {
        let a = establish(mitm.accept().await).await.unwrap();
        let b = connect(edge.addr, edge.hash, EDGE_PATH, LIMIT).await.unwrap();
        let (a2, b2) = (a.clone(), b.clone());
        tokio::spawn(async move {
            while let Ok(d) = b2.recv().await {
                if let Sent::Wait(f) = a2.send(d) {
                    let _ = f.await;
                }
            }
        });
        loop {
            tokio::select! {
                Ok(mut s) = a.accept() => {
                    count.fetch_add(1, Relaxed);
                    let mut up = b.open().await.unwrap();
                    tokio::spawn(async move { let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await; });
                }
                Ok(d) = a.recv() => { let _ = b.send(d); }
                else => break,
            }
        }
    });
    // The attacker also controls the key file, so the hash matches its own.
    let link = connect(addr, cert.hash(), EDGE_PATH, LIMIT).await.unwrap();
    let seen = Arc::new(Mutex::new(vec![]));
    let s = seen.clone();
    let r = session(link, edge.peer, Timing::default(), move |e| {
        if let Event::Intercepted { edge, dialed } = e {
            s.lock().unwrap().push((edge, dialed));
        }
    })
    .await;
    assert_eq!(r.err(), Some(Code::OuterIntercepted));
    assert!(forwarded.load(Relaxed) > 0, "the interceptor did forward the exchange");
    assert_eq!(edge.site_connections.load(Relaxed), 0, "the site must not see anything");
    // The visitor learns, authentically, which certificate the real edge has
    // and from where the edge saw the connection come: the interceptor.
    let (told, dialed) = seen.lock().unwrap()[0];
    let told = told.expect("the edge's sealed report");
    assert_eq!(told.edge_certificate, edge.hash);
    assert_ne!(told.edge_certificate, cert.hash());
    assert_eq!(told.seen_from.ip(), addr.ip(), "the interceptor's address");
    let dialed = dialed.expect("what the visitor dialled");
    assert_eq!((dialed.certificate, dialed.address), (cert.hash(), addr));
    // The operator learns where its visitors were sent, from their sealed
    // answer, which the interceptor relayed without being able to read it.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while edge.reports.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let report = edge.reports.lock().unwrap()[0];
    assert_eq!(report.dialed, Some(dialed));
    assert_eq!(report.seen_from.map(|a| a.ip()), Some(addr.ip()));
    assert_eq!(report.diagnosis(), Diagnosis::KeyFileAltered);
    assert_eq!(edge.reports.lock().unwrap().len(), 1, "one report for one exchange");
}

/// E105: HTTP/3 works but there is no WebTransport endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_webtransport_is_reported() {
    let edge = start_edge(Timing::default());
    assert_eq!(connect(edge.addr, edge.hash, "/other", LIMIT).await.err(), Some(Code::WebTransportStripped));
}

/// E104 or E107: silence. The version probe tells the two apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silence_and_the_probe() {
    let silent = socket();
    let addr = silent.local_addr().unwrap();
    let limit = Duration::from_millis(1200);
    assert_eq!(connect(addr, [0; 32], EDGE_PATH, limit).await.err(), Some(Code::Unreachable));
    assert!(!quic_answers(addr).await);
    let edge = start_edge(Timing::default());
    assert!(quic_answers(edge.addr).await);
}

/// The edge closes with a code and the client reports that code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_codes_reach_the_other_end() {
    let cert = EdgeCertificate::generate();
    let listener = Listener::new(socket(), &cert).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let l = establish(listener.accept().await).await.unwrap();
        l.close(Some(Code::EdgeBusy));
        listener.wait_idle().await;
    });
    // The close may already arrive while the session is being set up.
    let code = match connect(addr, cert.hash(), EDGE_PATH, LIMIT).await {
        Ok(link) => link.recv().await.err().and_then(|c| c.0),
        Err(code) => Some(code),
    };
    assert_eq!(code, Some(Code::EdgeBusy));
    let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
}

#[test]
fn only_one_group_is_offered() {
    let names: Vec<_> = post_quantum_provider().kx_groups.iter().map(|g| u16::from(g.name())).collect();
    assert_eq!(names, [0x11ec]);
}
