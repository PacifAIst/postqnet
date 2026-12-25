// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The candidates. All of them carry the same exchange: the client asks for a
//! number of bytes, the server sends them.
//!
//!   b1  TLS 1.3 over the system's TCP, as in HTTPS
//!   b2  QUIC streams, as in HTTP/3
//!   b2s the same with packets as small as those of pqn://
//!   b3  BoringTun over UDP with a TUN device and the system's TCP, as in a VPN
//!   b4  pqn:// with X-Wing
//!   b5  pqn:// with the experimental X-Wing-1024
//!
//! b1, b2, b4 and b5 use the same TLS library with X25519MLKEM768 only. For a
//! comparison, PQN_BENCH_GROUP gives b1 and b2 another group (see groups.rs).

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::process::Command;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use pqn_carrier::{EdgeCertificate, Listener, WtLink, connect, establish};
use pqn_epoch::Timing;
use pqn_proto::{EDGE_PATH, Identity, Padding, PublicKeys, Suite};
use pqn_tunnel::{EdgeConfig, Event, Session, SessionConfig, StreamOptions, serve_link};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::groups::{self, Group};
use crate::tun;

const ORIGIN: &str = "bench.example:443";
const INNER_CLIENT: &str = "10.77.0.1";
const INNER_SERVER: &str = "10.77.0.2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    Tls,
    Quic,
    QuicSmall,
    Vpn,
    Pqn(Suite),
}

impl FromStr for Path {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s {
            "b1" => Path::Tls,
            "b2" => Path::Quic,
            "b2s" => Path::QuicSmall,
            "b3" => Path::Vpn,
            "b4" => Path::Pqn(Suite::XWing),
            "b5" => Path::Pqn(Suite::Xp1024),
            _ => return Err(format!("unknown path {s}")),
        })
    }
}

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
pub type AnyStream = Box<dyn Stream>;

/// How many times faster than normal keys rotate. 1 unless a test says so.
fn timing() -> Timing {
    std::env::var("PQN_BENCH_SPEED").ok().and_then(|s| s.parse().ok()).map_or_else(Timing::default, Timing::faster)
}

/// One thread, as in the real programs.
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

/// CUBIC is what Windows, macOS and most Linux systems use, and the QUIC
/// library too. If this system does not allow the choice, the report says so.
fn tune(s: &TcpStream) -> io::Result<()> {
    let _ = rustix::net::sockopt::set_tcp_congestion(s, "cubic");
    s.set_nodelay(true)
}

/// Asks for 250 bytes every 4 ms without end, which is 0.5 Mbit/s.
pub const PACED: u64 = u64::MAX;
/// Added to a request: another one follows on the same stream.
pub const KEEP: u64 = 1 << 62;

/// Sends as many bytes as the first eight ask for. Zero means without end.
async fn answer(mut s: impl Stream) {
    let block = vec![0x5a; 64 * 1024];
    while let Ok(n) = s.read_u64().await {
        if n == PACED {
            let mut tick = tokio::time::interval(Duration::from_millis(4));
            while s.write_all(&[0x5a; 250]).await.is_ok() {
                tick.tick().await;
            }
            return;
        }
        let mut left = if n == 0 { u64::MAX } else { n & !KEEP };
        while left > 0 {
            let k = left.min(block.len() as u64) as usize;
            if s.write_all(&block[..k]).await.is_err() {
                return;
            }
            left -= k as u64;
        }
        if n & KEEP == 0 {
            let _ = s.shutdown().await;
            return;
        }
        if s.flush().await.is_err() {
            return;
        }
    }
}

fn quic_transport(path: Path) -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    if path == Path::QuicSmall {
        t.mtu_discovery_config(None);
    }
    Arc::new(t)
}

// --- server ----------------------------------------------------------------------

/// Prints what the client has to know and serves until it is stopped.
pub fn serve(path: Path, at: SocketAddr) {
    let cert = EdgeCertificate::generate();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let hash = hex(&cert.hash());
    runtime().block_on(async move {
        match path {
            Path::Tls => {
                let tls = tokio_rustls::TlsAcceptor::from(Arc::new(groups::server(&cert, Group::from_env())));
                let l = TcpListener::bind(at).await.unwrap();
                println!("{}", json!({ "cert": hash }));
                loop {
                    let (s, _) = l.accept().await.unwrap();
                    let _ = tune(&s);
                    let tls = tls.clone();
                    tokio::spawn(async move {
                        if let Ok(s) = tls.accept(s).await {
                            answer(s).await;
                        }
                    });
                }
            }
            Path::Quic | Path::QuicSmall => {
                let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(groups::server(&cert, Group::from_env())).unwrap();
                let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
                config.transport_config(quic_transport(path));
                let e = quinn::Endpoint::server(config, at).unwrap();
                println!("{}", json!({ "cert": hash }));
                while let Some(c) = e.accept().await {
                    tokio::spawn(async move {
                        let Ok(c) = c.await else { return };
                        while let Ok((w, r)) = c.accept_bi().await {
                            tokio::spawn(answer(tokio::io::join(r, w)));
                        }
                    });
                }
            }
            Path::Vpn => {
                let vpn = Vpn::start(false, UdpSocket::bind(at).unwrap());
                let l = TcpListener::bind((INNER_SERVER, 80)).await.unwrap();
                println!("{}", json!({ "cert": hash }));
                loop {
                    let (s, _) = l.accept().await.unwrap();
                    let _ = tune(&s);
                    tokio::spawn(answer(s));
                    let _ = &vpn;
                }
            }
            Path::Pqn(suite) => {
                let id = Identity::generate(suite);
                let info = json!({ "cert": hash, "kem": hex(&id.public.kem), "tunnel": hex(&id.public.tunnel) });
                let l = Listener::new(UdpSocket::bind(at).unwrap(), &cert).unwrap();
                println!("{info}");
                let config = EdgeConfig {
                    timing: timing(),
                    ids: Arc::new(vec![id]),
                    origin: ORIGIN.into(),
                    streams: StreamOptions::EDGE,
                    allow: None,
                    compute: Arc::new(Semaphore::new(2)),
                    certificate: [0; 32],
                    intercepted: None,
                };
                loop {
                    let (i, config) = (l.accept().await, config.clone());
                    tokio::spawn(async move {
                        if let Some(link) = establish(i).await {
                            serve_link(link, config, answer).await;
                        }
                    });
                }
            }
        }
    });
}

// --- client ----------------------------------------------------------------------

pub struct Client {
    path: Path,
    server: SocketAddr,
    cert: [u8; 32],
    peer: Option<PublicKeys>,
    vpn: Option<Vpn>,
}

/// Keeps a connection alive for as long as its stream is used.
pub enum Held {
    Nothing,
    Quic(#[allow(dead_code)] quinn::Connection, #[allow(dead_code)] quinn::Endpoint),
    Pqn(#[allow(dead_code)] Session),
}

impl Client {
    pub fn new(path: Path, server: SocketAddr, info: &str) -> Self {
        let info: Value = serde_json::from_str(info).unwrap();
        let bytes = |k: &str| -> Vec<u8> {
            let s = info[k].as_str().unwrap();
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        };
        let peer = if let Path::Pqn(suite) = path {
            Some(PublicKeys { suite, kem: bytes("kem"), tunnel: bytes("tunnel").try_into().unwrap() })
        } else {
            None
        };
        let vpn = (path == Path::Vpn).then(|| {
            let s = UdpSocket::bind("0.0.0.0:0").unwrap();
            s.connect(server).unwrap();
            Vpn::start(true, s)
        });
        Self { path, server, cert: bytes("cert").try_into().unwrap(), peer, vpn }
    }

    /// From nothing to a stream on which the first request can leave.
    pub async fn open(&self, events: impl Fn(Event) + Send + Sync + 'static) -> io::Result<(AnyStream, Held)> {
        self.open_marked(events, || {}).await
    }

    /// The same. Calls `outer` once the outermost connection is up.
    pub async fn open_marked(&self, events: impl Fn(Event) + Send + Sync + 'static, outer: impl FnOnce()) -> io::Result<(AnyStream, Held)> {
        let e = io::Error::other::<String>;
        match self.path {
            Path::Tls => {
                let s = TcpStream::connect(self.server).await?;
                tune(&s)?;
                outer();
                let tls = tokio_rustls::TlsConnector::from(Arc::new(groups::client(self.cert, Group::from_env())));
                Ok((Box::new(tls.connect(self.server.ip().into(), s).await?), Held::Nothing))
            }
            Path::Quic | Path::QuicSmall => {
                let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(groups::client(self.cert, Group::from_env()))
                    .map_err(io::Error::other)?;
                let mut end = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap())?;
                let mut config = quinn::ClientConfig::new(Arc::new(crypto));
                config.transport_config(quic_transport(self.path));
                end.set_default_client_config(config);
                let c = end.connect(self.server, "bench").map_err(io::Error::other)?.await?;
                outer();
                let (w, r) = c.open_bi().await?;
                Ok((Box::new(tokio::io::join(r, w)), Held::Quic(c, end)))
            }
            Path::Vpn => {
                self.vpn.as_ref().unwrap().forget();
                let s = TcpStream::connect((INNER_SERVER, 80)).await?;
                tune(&s)?;
                outer();
                Ok((Box::new(s), Held::Nothing))
            }
            Path::Pqn(suite) => {
                let link: WtLink =
                    connect(self.server, self.cert, EDGE_PATH, Duration::from_secs(20)).await.map_err(|c| e(c.to_string()))?;
                outer();
                let config = SessionConfig {
                    timing: timing(),
                    padding: Padding::Off,
                    origin: ORIGIN.into(),
                    peer: self.peer.clone().unwrap(),
                    me: Arc::new(Identity::generate(suite)),
                    streams: StreamOptions::CLIENT,
                };
                let s = Session::connect(link, config, events).await.map_err(|c| e(c.to_string()))?;
                Ok((Box::new(s.open()?), Held::Pqn(s)))
            }
        }
    }
}

// --- b3 ----------------------------------------------------------------------------

/// A classical userspace VPN: a TUN device on one side, UDP on the other.
pub struct Vpn {
    tunn: Arc<Mutex<Tunn>>,
    client: bool,
}

fn vpn_keys(client: bool) -> Tunn {
    let (a, b) = (StaticSecret::from([1; 32]), StaticSecret::from([2; 32]));
    let (me, peer) = if client { (a, b) } else { (b, a) };
    Tunn::new(me, PublicKey::from(&peer), None, None, 1, None)
}

impl Vpn {
    fn start(client: bool, socket: UdpSocket) -> Self {
        let dev = tun::open(None, "vpn0").expect("TUN for the VPN");
        let addr = if client { INNER_CLIENT } else { INNER_SERVER };
        for args in [&["addr", "add", &format!("{addr}/24"), "dev", "vpn0"][..], &["link", "set", "vpn0", "mtu", "1420", "up"]] {
            assert!(Command::new("ip").args(args).status().unwrap().success());
        }
        let tunn = Arc::new(Mutex::new(vpn_keys(client)));
        let peer = Arc::new(Mutex::new(socket.peer_addr().ok()));
        let send = move |s: &UdpSocket, p: &Mutex<Option<SocketAddr>>, d: &[u8]| {
            if let Some(a) = *p.lock().unwrap() {
                let _ = if client { s.send(d) } else { s.send_to(d, a) };
            }
        };
        let (t, s, p, mut d) = (tunn.clone(), socket.try_clone().unwrap(), peer.clone(), dev.try_clone().unwrap());
        std::thread::spawn(move || {
            let (mut buf, mut out) = ([0u8; 2048], [0u8; 2200]);
            while let Ok(n) = d.read(&mut buf) {
                if let TunnResult::WriteToNetwork(m) = t.lock().unwrap().encapsulate(&buf[..n], &mut out) {
                    send(&s, &p, m);
                }
            }
        });
        // Every device based on BoringTun runs its timers like this.
        let (t, s, p) = (tunn.clone(), socket.try_clone().unwrap(), peer.clone());
        std::thread::spawn(move || {
            let mut out = [0u8; 2200];
            loop {
                std::thread::sleep(Duration::from_millis(250));
                if let TunnResult::WriteToNetwork(m) = t.lock().unwrap().update_timers(&mut out) {
                    send(&s, &p, m);
                }
            }
        });
        let t = tunn.clone();
        std::thread::spawn(move || {
            let mut dev: File = dev;
            let (mut buf, mut out) = ([0u8; 2048], [0u8; 2200]);
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
                *peer.lock().unwrap() = Some(from);
                let mut g = t.lock().unwrap();
                let mut r = g.decapsulate(None, &buf[..n], &mut out);
                while let TunnResult::WriteToNetwork(m) = r {
                    send(&socket, &peer, m);
                    r = g.decapsulate(None, &[], &mut out);
                }
                if let TunnResult::WriteToTunnelV4(m, _) = r {
                    let _ = dev.write(m);
                }
            }
        });
        Self { tunn, client }
    }

    /// Starts over, so that the next packet needs a new handshake.
    fn forget(&self) {
        *self.tunn.lock().unwrap() = vpn_keys(self.client);
    }
}
