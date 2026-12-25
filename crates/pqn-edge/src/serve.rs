// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
#[cfg(unix)]
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use pqn_carrier::{Listener, establish};
use pqn_epoch::Timing;
use pqn_proto::Fingerprint;
use pqn_tunnel::{EdgeConfig, Stream, StreamOptions, serve_link};
use tokio::io::copy_bidirectional;
use tokio::sync::Semaphore;

use crate::{Config, Keys};

/// The one site behind this edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Upstream {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl FromStr for Upstream {
    type Err = String;

    /// `tcp:127.0.0.1:8080` or `unix:/run/pqn/site.sock`. Only this machine is
    /// allowed: beyond the tunnel, nothing protects the traffic.
    fn from_str(s: &str) -> Result<Self, String> {
        if let Some(a) = s.strip_prefix("tcp:") {
            let a: SocketAddr = a.parse().map_err(|_| format!("not an address: {a}"))?;
            return if a.ip().is_loopback() {
                Ok(Upstream::Tcp(a))
            } else {
                Err("the site must be on this machine (127.0.0.1 or ::1)".into())
            };
        }
        #[cfg(unix)]
        if let Some(p) = s.strip_prefix("unix:/") {
            return Ok(Upstream::Unix(format!("/{p}").into()));
        }
        Err(format!("use tcp:127.0.0.1:PORT or unix:/PATH, not {s}"))
    }
}

impl Upstream {
    async fn forward(self, mut c: Stream) {
        let limit = Duration::from_secs(5);
        match self {
            Upstream::Tcp(a) => {
                if let Ok(Ok(mut s)) = tokio::time::timeout(limit, tokio::net::TcpStream::connect(a)).await {
                    let _ = s.set_nodelay(true);
                    let _ = copy_bidirectional(&mut c, &mut s).await;
                }
            }
            #[cfg(unix)]
            Upstream::Unix(p) => {
                if let Ok(Ok(mut s)) = tokio::time::timeout(limit, tokio::net::UnixStream::connect(p)).await {
                    let _ = copy_bidirectional(&mut c, &mut s).await;
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub sessions: usize,
    /// Key exchanges computed at the same time.
    pub exchanges: usize,
    /// Sessions one source may have open. A source is an IPv4 address or an
    /// IPv6 /64.
    pub per_source: u32,
    /// New connections per minute from one source.
    pub per_minute: u32,
    pub streams: StreamOptions,
    pub timing: Timing,
}

impl Default for Limits {
    fn default() -> Self {
        Self { sessions: 64, exchanges: 2, per_source: 16, per_minute: 60, streams: StreamOptions::EDGE, timing: Timing::default() }
    }
}

struct Source {
    /// Start of the minute that `recent` counts.
    since: Instant,
    recent: u32,
    open: u32,
}

/// Who is connected and who came lately. Addresses are forgotten after a
/// minute without a connection and never logged.
#[derive(Default)]
struct Sources {
    by_key: HashMap<u64, Source>,
    open: usize,
}

impl Sources {
    fn enter(&mut self, key: u64, limits: &Limits) -> bool {
        let (now, minute) = (Instant::now(), Duration::from_secs(60));
        if self.by_key.len() > 10_000 {
            self.by_key.retain(|_, s| s.open > 0 || now - s.since < minute);
        }
        let s = self.by_key.entry(key).or_insert(Source { since: now, recent: 0, open: 0 });
        if now - s.since >= minute {
            (s.since, s.recent) = (now, 0);
        }
        s.recent += 1;
        let ok = s.recent <= limits.per_minute && s.open < limits.per_source && self.open < limits.sessions;
        if ok {
            s.open += 1;
            self.open += 1;
        }
        ok
    }

    fn leave(&mut self, key: u64) {
        self.open -= 1;
        if let Some(s) = self.by_key.get_mut(&key) {
            s.open -= 1;
        }
    }
}

fn source(ip: IpAddr) -> u64 {
    match ip.to_canonical() {
        IpAddr::V4(a) => u64::from(u32::from(a)),
        IpAddr::V6(a) => (u128::from(a) >> 64) as u64 | 1 << 63,
    }
}

/// One of the edge's places. Dropping it makes the place free again.
struct Place {
    all: Arc<Mutex<Sources>>,
    key: u64,
}

fn lock(all: &Mutex<Sources>) -> MutexGuard<'_, Sources> {
    all.lock().unwrap_or_else(|e| e.into_inner())
}

impl Place {
    fn take(all: &Arc<Mutex<Sources>>, ip: IpAddr, limits: &Limits) -> Option<Self> {
        let key = source(ip);
        lock(all).enter(key, limits).then(|| Self { all: all.clone(), key })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        lock(&self.all).leave(self.key);
    }
}

/// Runs the edge until `stop` completes.
pub async fn serve(
    socket: UdpSocket,
    keys: Keys,
    config: &Config,
    upstream: Upstream,
    limits: Limits,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    let listener = Listener::new(socket, &keys.certificate)?;
    let list: Result<HashSet<Fingerprint>, _> = config.allow.iter().map(|f| f.parse()).collect();
    let list = Arc::new(list.map_err(io::Error::other)?);
    let edge = EdgeConfig {
        timing: limits.timing,
        ids: Arc::new(keys.identities),
        origin: config.origin()?.wire(),
        streams: limits.streams,
        allow: config.private.then_some(list),
        compute: Arc::new(Semaphore::new(limits.exchanges)),
        certificate: keys.certificate.hash(),
        intercepted: Some(Arc::new(|i| eprintln!("{}", crate::report::interception(i, crate::report::now())))),
    };
    let sources = Arc::new(Mutex::new(Sources::default()));
    let mut number = 0u64;
    let mut stop = std::pin::pin!(stop);
    eprintln!("pqn-edge {} serves pqn://{}/ on {}", env!("CARGO_PKG_VERSION"), config.origin, listener.local_addr()?);
    loop {
        let incoming = tokio::select! {
            _ = &mut stop => break,
            i = listener.accept() => i,
        };
        // Half full: make sources prove their address before spending work.
        if lock(&sources).open * 2 >= limits.sessions && !incoming.remote_address_validated() {
            incoming.retry();
            continue;
        }
        let Some(place) = Place::take(&sources, incoming.remote_address().ip(), &limits) else {
            incoming.refuse();
            continue;
        };
        let (edge, upstream, id) = (edge.clone(), upstream.clone(), number);
        number += 1;
        tokio::spawn(async move {
            if let Some(link) = establish(incoming).await {
                eprintln!("session {id}: open");
                let end = serve_link(link, edge, move |c| upstream.clone().forward(c)).await;
                eprintln!("session {id}: closed{}", end.map_or(String::new(), |c| format!(" with {c}")));
            }
            drop(place);
        });
    }
    listener.close();
    let _ = tokio::time::timeout(Duration::from_secs(2), listener.wait_idle()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstreams_must_be_local() {
        assert!("tcp:127.0.0.1:8080".parse::<Upstream>().is_ok());
        assert!("tcp:[::1]:8080".parse::<Upstream>().is_ok());
        for s in ["tcp:10.0.0.1:80", "tcp:198.51.100.1:80", "tcp:localhost:80", "http://a.example", ""] {
            assert!(s.parse::<Upstream>().is_err(), "{s}");
        }
    }

    #[test]
    fn every_source_has_its_own_limits() {
        let limits = Limits { sessions: 7, per_source: 3, per_minute: 5, ..Limits::default() };
        let all = Arc::new(Mutex::new(Sources::default()));
        let take = |ip: &str| Place::take(&all, ip.parse().unwrap(), &limits);

        let a: Vec<_> = (0..3).map(|_| take("198.51.100.1").unwrap()).collect();
        assert!(take("198.51.100.1").is_none(), "three open sessions are the limit");
        assert!(take("::ffff:198.51.100.1").is_none(), "the mapped form is the same source");
        drop(a);
        assert!(take("198.51.100.1").is_none(), "and five attempts per minute");

        let b: Vec<_> = (0..3).map(|_| take("2001:db8::1").unwrap()).collect();
        assert!(take("2001:db8::ffff").is_none(), "one /64 is one source");
        let c: Vec<_> = (0..3).map(|_| take("2001:db8:0:1::1").unwrap()).collect();
        let d = take("192.0.2.9").unwrap();
        assert!(take("192.0.2.10").is_none(), "all seven places are taken");
        drop(d);
        assert!(take("192.0.2.10").is_some());
        drop((b, c));
        assert_eq!(lock(&all).open, 0);
    }
}
