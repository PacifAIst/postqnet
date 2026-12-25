// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! A grant: the user's consent for one site, in one tab, until a fixed time.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use pqn_carrier::{FetchOptions, WtLink, connect, look_up, quic_answers};
use pqn_proto::{Code, Descriptor, Origin};
use pqn_tunnel::{Event, Session, SessionConfig, boot_now};
use subtle::ConstantTimeEq;

use crate::lock;

const MAX_IDLE_CONNECTIONS: usize = 6;

pub type Notify = Arc<dyn Fn(Event) + Send + Sync>;

pub struct Grant {
    pub id: u32,
    pub tab_id: u32,
    pub origin: Origin,
    /// `host.label.localhost:port`, the only Host header this grant answers to.
    pub host: String,
    pub capability: String,
    /// Boot time at which the grant ends.
    pub expires: Duration,
    /// Whether the entry page has been used.
    entered: AtomicBool,
    ended: AtomicBool,
    descriptor: Descriptor,
    config: SessionConfig,
    fetch: FetchOptions,
    notify: Notify,
    live: tokio::sync::Mutex<Option<Arc<Live>>>,
}

/// A connected session with its idle HTTP connections.
struct Live {
    session: Session,
    open: Arc<AtomicBool>,
    idle: Mutex<Vec<SendRequest<Incoming>>>,
}

pub struct NewGrant {
    pub id: u32,
    pub tab_id: u32,
    pub origin: Origin,
    pub host: String,
    pub capability: String,
    pub ttl: Duration,
    pub descriptor: Descriptor,
    pub config: SessionConfig,
    pub fetch: FetchOptions,
    pub notify: Notify,
}

impl Grant {
    /// Connects first. There is no grant without a proven peer.
    pub async fn open(n: NewGrant) -> Result<Arc<Self>, Code> {
        let g = Self {
            id: n.id,
            tab_id: n.tab_id,
            origin: n.origin,
            host: n.host,
            capability: n.capability,
            expires: boot_now() + n.ttl,
            entered: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            descriptor: n.descriptor,
            config: n.config,
            fetch: n.fetch,
            notify: n.notify,
            live: tokio::sync::Mutex::new(None),
        };
        *g.live.lock().await = Some(g.dial().await?);
        Ok(Arc::new(g))
    }

    pub fn is_live(&self) -> bool {
        !self.ended.load(Relaxed) && boot_now() < self.expires
    }

    pub fn matches(&self, capability: &[u8]) -> bool {
        self.is_live() && self.capability.as_bytes().ct_eq(capability).into()
    }

    /// True exactly once.
    pub fn enter(&self) -> bool {
        !self.entered.swap(true, Relaxed)
    }

    /// Ends the grant and erases the keys.
    pub async fn end(&self) {
        self.ended.store(true, Relaxed);
        if let Some(l) = self.live.lock().await.take() {
            l.session.close();
        }
    }

    pub async fn stats(&self) -> Option<pqn_tunnel::Stats> {
        self.live.lock().await.as_ref().filter(|l| l.open.load(Relaxed)).map(|l| l.session.stats())
    }

    pub fn suite(&self) -> pqn_proto::Suite {
        self.config.peer.suite
    }

    async fn dial(&self) -> Result<Arc<Live>, Code> {
        let link = reach(&self.descriptor, &self.origin, &self.fetch).await?;
        let open = Arc::new(AtomicBool::new(true));
        let (flag, notify) = (open.clone(), self.notify.clone());
        let session = Session::connect(link, self.config.clone(), move |e| {
            if matches!(e, Event::Closed(_)) {
                flag.store(false, Relaxed);
            }
            notify(e);
        })
        .await?;
        Ok(Arc::new(Live { session, open, idle: Mutex::new(vec![]) }))
    }

    /// The running session, or a new one if it was closed for being idle or
    /// lost its network.
    async fn session(&self) -> Result<Arc<Live>, Code> {
        let mut g = self.live.lock().await;
        if !self.is_live() {
            return Err(Code::CapabilityInvalid);
        }
        if let Some(l) = g.as_ref().filter(|l| l.open.load(Relaxed)) {
            return Ok(l.clone());
        }
        let l = self.dial().await?;
        *g = Some(l.clone());
        Ok(l)
    }

    /// Sends one request through the tunnel.
    pub async fn send(&self, mut request: Request<Incoming>) -> Result<Response<Incoming>, Code> {
        let live = self.session().await?;
        loop {
            let idle = lock(&live.idle).pop();
            let (mut sender, reused) = match idle {
                Some(s) => (s, true),
                None => (live.connection().await?, false),
            };
            match sender.try_send_request(request).await {
                Ok(response) => {
                    let live = live.clone();
                    // The connection is free again once the body has been read.
                    tokio::spawn(async move {
                        if sender.ready().await.is_ok() && live.open.load(Relaxed) {
                            let mut idle = lock(&live.idle);
                            if idle.len() < MAX_IDLE_CONNECTIONS {
                                idle.push(sender);
                            }
                        }
                    });
                    return Ok(response);
                }
                // A connection that went stale while idle: nothing was sent.
                Err(mut e) => match e.take_message().filter(|_| reused) {
                    Some(r) => request = r,
                    None => return Err(Code::SiteUnavailable),
                },
            }
        }
    }
}

/// Connects to the first address of the edge that answers.
pub async fn reach(d: &Descriptor, origin: &Origin, fetch: &FetchOptions) -> Result<WtLink, Code> {
    let hash = d.cert_hash().ok_or(Code::DescriptorInvalid)?;
    let mut addrs = d.edge.addrs.clone();
    addrs.sort_by_key(SocketAddr::is_ipv6);
    let mut asked = false;
    for a in addrs {
        match connect(a, hash, &d.edge.path, Duration::from_secs(6)).await {
            Err(Code::UdpBlocked) => {}
            Err(Code::Unreachable) => asked = true,
            other => return other,
        }
    }
    // Silence. If the site's web host answers QUIC, then this network lets UDP
    // through and the edge is down. Otherwise UDP is blocked here.
    if asked {
        for a in look_up(origin, fetch).await.into_iter().take(2) {
            if quic_answers(a).await {
                return Err(Code::Unreachable);
            }
        }
    }
    Err(Code::UdpBlocked)
}

impl Live {
    async fn connection(&self) -> Result<SendRequest<Incoming>, Code> {
        let stream = self.session.open().map_err(|_| Code::SiteUnavailable)?;
        let (sender, conn) = http1::handshake(TokioIo::new(stream)).await.map_err(|_| Code::SiteUnavailable)?;
        tokio::spawn(conn);
        Ok(sender)
    }
}
