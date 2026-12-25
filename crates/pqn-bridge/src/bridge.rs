// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Answers the extension's requests.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use pqn_carrier::{FetchOptions, fetch_descriptor};
use pqn_epoch::Timing;
use pqn_guard::exclusive_listener;
use pqn_proto::ipc::{EventKind, FromBridge, Granted, Reply, Request, Resolved, Status, SuiteInfo, TTL, ToBridge, Trust};
use pqn_proto::{Address, Code, Descriptor, Fingerprint, Identity, Origin, Padding, Suite, loopback_label};
use pqn_tunnel::{Event, SessionConfig, StreamOptions, boot_now};
use tokio::sync::mpsc::UnboundedSender;

use crate::grant::{Grant, NewGrant};
use crate::loopback::{Table, run};
use crate::{Store, lock};

/// How long a looked-up site stays valid for the consent page.
const RESOLVED_FOR: Duration = Duration::from_secs(600);
const MAX_GRANTS: usize = 16;

/// Where profiles are kept.
pub fn data_folder() -> Option<PathBuf> {
    #[cfg(feature = "test-hooks")]
    if let Some(p) = std::env::var_os("PQN_TEST_DATA") {
        return Some(p.into());
    }
    let var = |n: &str| std::env::var_os(n).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        var("LOCALAPPDATA").map(|p| p.join("PostQNet"))
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|p| p.join("Library/Application Support/PostQNet"))
    } else {
        var("XDG_DATA_HOME").or_else(|| var("HOME").map(|p| p.join(".local/share"))).map(|p| p.join("postqnet"))
    }
}

/// What the user chose on the consent page.
struct Choice {
    ttl_s: u32,
    padding: Padding,
    first_contact: bool,
}

struct Found {
    descriptor: Descriptor,
    fingerprint: Fingerprint,
    trust: Trust,
    at: Duration,
}

pub struct Bridge {
    store: Mutex<Store>,
    port: u16,
    table: Arc<Table>,
    found: Mutex<HashMap<Origin, Found>>,
    next: AtomicU32,
    fetch: FetchOptions,
    speed: u32,
    out: UnboundedSender<FromBridge>,
}

/// Binds the profile's port on both loopback addresses, or not at all. If a
/// program of another user held one of them, it would receive some of the
/// browser's requests.
fn listen(port: u16) -> Result<Vec<TcpListener>, Code> {
    let v4 = exclusive_listener((Ipv4Addr::LOCALHOST, port).into()).map_err(|_| Code::PortTaken)?;
    match exclusive_listener((Ipv6Addr::LOCALHOST, port).into()) {
        Ok(v6) => Ok(vec![v4, v6]),
        // No IPv6 on this machine, so nobody else can have it either.
        Err(e)
            if matches!(e.kind(), ErrorKind::AddrNotAvailable | ErrorKind::Unsupported)
                || matches!(e.raw_os_error(), Some(97 | 10047 | 10049)) =>
        {
            Ok(vec![v4])
        }
        Err(_) => Err(Code::PortTaken),
    }
}

fn claim_port(store: &mut Store) -> Result<(u16, Vec<TcpListener>), Code> {
    // The port is part of the pages' origin, so it never changes silently.
    if let Some(p) = store.port() {
        return Ok((p, listen(p)?));
    }
    for _ in 0..50 {
        // Below the range that systems hand out by themselves. Windows also
        // reserves blocks up there that change with every start.
        let p = 20_000 + u16::from_le_bytes(crate::random()) % 25_000;
        if let Ok(l) = listen(p) {
            store.set_port(p)?;
            return Ok((p, l));
        }
    }
    Err(Code::PortTaken)
}

/// The keys that a site gets to see: new ones for every grant, so that it
/// cannot recognise its visitors by them. A private site has to, and the
/// consent page says so.
fn shown_to(store: &mut Store, d: &Descriptor, origin: &Origin, suite: Suite) -> Result<Identity, Code> {
    if d.private { store.client(origin, suite) } else { Ok(Identity::generate(suite)) }
}

impl Bridge {
    /// Opens the profile and starts listening. Must run inside a runtime.
    pub fn start(base: &Path, profile_id: &[u8; 32], fetch: FetchOptions, out: UnboundedSender<FromBridge>) -> Result<Arc<Self>, Code> {
        let mut store = Store::open(base, profile_id)?;
        let (port, listeners) = claim_port(&mut store)?;
        let table = Arc::new(Table::default());
        for l in listeners {
            tokio::spawn(run(l, table.clone()));
        }
        // How many times faster than real time keys and grants age.
        #[cfg(feature = "test-hooks")]
        let speed = std::env::var("PQN_TEST_SPEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
        #[cfg(not(feature = "test-hooks"))]
        let speed = 1;
        let b =
            Arc::new(Self { store: Mutex::new(store), port, table, found: Mutex::default(), next: AtomicU32::new(1), fetch, speed, out });
        let sweep = b.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                for g in sweep.table.take(|g| !g.is_live()) {
                    g.end().await;
                    sweep.event(g.id, EventKind::Expired, 0, None);
                }
            }
        });
        Ok(b)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Ends every grant, so that the servers learn of it at once.
    pub async fn stop(&self) {
        for g in self.table.take(|_| true) {
            g.end().await;
        }
        // Time for the closing packets to leave.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    fn event(&self, grant_id: u32, kind: EventKind, epoch: u64, code: Option<Code>) {
        let _ = self.out.send(FromBridge::Event { grant_id, kind, epoch, code });
    }

    pub async fn answer(self: Arc<Self>, m: ToBridge) {
        let reply = match self.request(m.request).await {
            Ok(r) => r,
            Err(code) => Reply::Error { code, detail: String::new() },
        };
        let _ = self.out.send(FromBridge::Reply { id: m.id, reply });
    }

    async fn request(self: &Arc<Self>, r: Request) -> Result<Reply, Code> {
        match r {
            // The first message is handled before the bridge exists.
            Request::Hello { .. } => Err(Code::HostSchema),
            Request::Ping { pad } => Ok(Reply::Pong { pad }),
            Request::Resolve { url } => self.resolve(&url).await,
            Request::Grant { origin, fingerprint, suite, tab_id, ttl_s, padding, first_contact } => {
                let suite = Suite::from_byte(suite).ok_or(Code::HostSchema)?;
                let choice = Choice { ttl_s, padding, first_contact };
                self.grant(Origin::parse(&origin)?, fingerprint.parse()?, suite, tab_id, choice).await
            }
            Request::Revoke { grant_id } => {
                for g in self.table.take(|g| g.id == grant_id) {
                    g.end().await;
                }
                Ok(Reply::Done)
            }
            Request::Forget { origin } => {
                let origin = Origin::parse(&origin)?;
                for g in self.table.take(|g| g.origin == origin) {
                    g.end().await;
                    self.event(g.id, EventKind::Expired, 0, None);
                }
                lock(&self.found).remove(&origin);
                lock(&self.store).forget(&origin)?;
                Ok(Reply::Done)
            }
            Request::Status { grant_id } => {
                let g = self.table.by_id(grant_id).ok_or(Code::CapabilityInvalid)?;
                let s = g.stats().await;
                let now = boot_now();
                let live = s.unwrap_or_default();
                Ok(Reply::Status(Status {
                    connected: s.is_some(),
                    epoch: live.epoch,
                    age_s: if s.is_some() { now.saturating_sub(live.epoch_since).as_secs() as u32 } else { 0 },
                    suite: g.suite().label().into(),
                    rtt_ms: live.rtt.as_millis() as u32,
                    bytes_in: live.bytes_in,
                    bytes_out: live.bytes_out,
                    expires_in_s: g.expires.saturating_sub(now).as_secs() as u32,
                }))
            }
        }
    }

    async fn resolve(&self, url: &str) -> Result<Reply, Code> {
        let a = Address::parse(url)?;
        let descriptor = fetch_descriptor(&a.origin, &self.fetch).await?;
        let keys = descriptor.public_keys().ok_or(Code::DescriptorInvalid)?;
        let fingerprint = Fingerprint::of(&keys);
        if a.fingerprint.is_some_and(|f| f != fingerprint) {
            return Err(Code::PinMismatch);
        }
        let trust = match lock(&self.store).pin(&a.origin) {
            Some(p) if p == fingerprint => Trust::Pinned,
            Some(_) => return Err(Code::PinMismatch),
            None if a.fingerprint.is_some() => Trust::Link,
            None => Trust::FirstContact,
        };
        let mut suites = vec![];
        for s in keys.iter().map(|k| k.suite) {
            // A private site's owner has to know this before the first visit.
            let you =
                if descriptor.private { Some(lock(&self.store).client(&a.origin, s)?.public.fingerprint().to_string()) } else { None };
            suites.push(SuiteInfo { id: s as u8, label: s.label().into(), experimental: s.is_experimental(), you });
        }
        lock(&self.found).insert(a.origin.clone(), Found { descriptor, fingerprint, trust, at: boot_now() });
        Ok(Reply::Resolved(Resolved {
            origin: a.origin.to_string(),
            path: a.path,
            fragment: a.fragment,
            fingerprint: fingerprint.to_string(),
            suites,
            trust,
        }))
    }

    async fn grant(
        self: &Arc<Self>,
        origin: Origin,
        fingerprint: Fingerprint,
        suite: Suite,
        tab_id: u32,
        Choice { ttl_s, padding, first_contact }: Choice,
    ) -> Result<Reply, Code> {
        if !TTL.contains(&ttl_s) {
            return Err(Code::HostSchema);
        }
        // Exactly what the consent page showed, or nothing.
        let (descriptor, trust) = lock(&self.found)
            .get(&origin)
            .filter(|f| f.fingerprint == fingerprint && boot_now().saturating_sub(f.at) < RESOLVED_FOR)
            .map(|f| (f.descriptor.clone(), f.trust))
            .ok_or(Code::PinMismatch)?;
        // First contact is a weaker mode, never a silent one: only the site's
        // web server vouches for the keys, so the user has to have said so.
        if trust == Trust::FirstContact && !first_contact {
            return Err(Code::IdentityUnverified);
        }
        let peer = descriptor.public_keys().into_iter().flatten().find(|k| k.suite == suite).ok_or(Code::SuiteNotPinned)?;
        for g in self.table.take(|g| g.tab_id == tab_id) {
            g.end().await;
            self.event(g.id, EventKind::Expired, 0, None);
        }
        if self.table.len() >= MAX_GRANTS {
            return Err(Code::TooManyTabs);
        }
        let (me, label) = {
            let mut s = lock(&self.store);
            (shown_to(&mut s, &descriptor, &origin, suite)?, loopback_label(s.secret(), &fingerprint, &origin))
        };
        let id = self.next.fetch_add(1, Relaxed);
        let domain = format!("{label}.localhost");
        let host = format!("{}.{domain}:{}", origin.host(), self.port);
        let config = SessionConfig {
            timing: Timing::faster(self.speed),
            padding,
            origin: origin.wire(),
            peer,
            me: Arc::new(me),
            streams: StreamOptions::CLIENT,
        };
        let events = Arc::downgrade(self);
        let caught = Arc::new(Mutex::new(None));
        let report = caught.clone();
        let notify = Arc::new(move |e: Event| {
            if let Some(b) = events.upgrade() {
                match e {
                    Event::Epoch { epoch, .. } => b.event(id, EventKind::Epoch, epoch, None),
                    Event::Stalled => b.event(id, EventKind::Stalled, 0, None),
                    Event::Closed(code) => b.event(id, EventKind::Closed, 0, code),
                    Event::Intercepted { edge, dialed } => *lock(&report) = Some(crate::intercept::detail(edge, dialed)),
                }
            }
        });
        let capability = B64URL.encode(crate::random::<32>());
        let new = NewGrant {
            id,
            tab_id,
            origin: origin.clone(),
            host: host.clone(),
            capability: capability.clone(),
            ttl: Duration::from_secs(ttl_s.into()) / self.speed,
            descriptor,
            config,
            fetch: self.fetch.clone(),
            notify,
        };
        let g = match Grant::open(new).await {
            Ok(g) => g,
            // The browser shows this to the visitor as a critical warning,
            // with a report that they can copy.
            Err(Code::OuterIntercepted) => {
                let detail = lock(&caught).take().unwrap_or_else(|| crate::intercept::detail(None, None));
                return Ok(Reply::Error { code: Code::OuterIntercepted, detail });
            }
            Err(code) => return Err(code),
        };
        // The peer has just proven that it holds these keys. Only now is the
        // identity worth remembering.
        if let Err(code) = lock(&self.store).set_pin(&origin, &fingerprint) {
            tokio::spawn(async move { g.end().await });
            return Err(code);
        }
        self.table.insert(g);
        Ok(Reply::Granted(Granted { grant_id: id, loopback_origin: format!("http://{host}"), domain, capability, ttl_s }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_private_sites_can_recognise_a_visitor() {
        let base = std::env::temp_dir().join(format!("pqn-shown-{}", std::process::id()));
        std::fs::create_dir_all(Store::folder(&base, &[1; 32])).unwrap();
        let mut store = Store::open(&base, &[1; 32]).unwrap();
        let origin = Origin::parse("a.example").unwrap();
        let keys = [Identity::generate(Suite::XWing).public];
        let open = Descriptor::new(&origin, vec![], &[0; 32], &keys, None);
        let private = Descriptor { private: true, ..open.clone() };
        let mut seen = |d| shown_to(&mut store, d, &origin, Suite::XWing).unwrap().public;
        assert_eq!(seen(&private), seen(&private));
        assert_ne!(seen(&open), seen(&open));
        assert_ne!(seen(&open), seen(&private));
        std::fs::remove_dir_all(base).unwrap();
    }
}
