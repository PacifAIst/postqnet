// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The key exchange: pattern pqIK of "Post Quantum Noise" (CCS 2022).
//!
//! ```text
//! <- s
//! ...
//! -> skem, e, s      PQ-INIT
//! <- ekem, skem      PQ-RESP
//! ```

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use pqn_kem::{SecretKey, Suite, encapsulate};
use zeroize::Zeroizing;

use crate::sym::{Sym, TAG_LEN};
use crate::{Code, Identity, Padding, PublicKeys, tags};

/// Longest message either side will read.
pub const MAX_MESSAGE: usize = 8192;

const TYPE_INIT: u8 = 1;
const TYPE_RESP: u8 = 2;
const HEADER: usize = 28;
const INIT_PAYLOAD: usize = 32 + 32;
const RESP_PAYLOAD: usize = 2 + 32;
/// What an E103 refusal adds to the sealed status: the edge's certificate
/// hash, then the address it saw the outer connection come from.
const REPORT: usize = 32 + 16 + 2;

/// What the edge saw when it refused with E103. It travels sealed in PQ-RESP,
/// under keys that only the site's key can produce, so whoever sits in between
/// can neither read it nor change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interception {
    /// SHA-256 of the certificate the edge itself presents.
    pub edge_certificate: [u8; 32],
    /// Where the outer connection came from, as the edge saw it: the
    /// interceptor's address towards the server.
    pub seen_from: SocketAddr,
}

/// A certificate hash and an address, 50 bytes on the wire.
fn encode(certificate: &[u8; 32], address: SocketAddr) -> [u8; REPORT] {
    let mut b = [0u8; REPORT];
    b[..32].copy_from_slice(certificate);
    let ip = match address.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    b[32..48].copy_from_slice(&ip.octets());
    b[48..].copy_from_slice(&address.port().to_be_bytes());
    b
}

fn decode(b: &[u8]) -> ([u8; 32], SocketAddr) {
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&b[32..48]).expect("16 bytes"));
    let ip = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
    (b[..32].try_into().expect("32 bytes"), SocketAddr::new(ip, u16::from_be_bytes([b[48], b[49]])))
}

impl Interception {
    fn encode(&self) -> [u8; REPORT] {
        encode(&self.edge_certificate, self.seen_from)
    }

    fn decode(b: &[u8]) -> Self {
        let (edge_certificate, seen_from) = decode(b);
        Self { edge_certificate, seen_from }
    }
}

/// What an intercepted client had been told to connect to. It sends this
/// back to the edge, sealed, so that the site's operator learns where its
/// visitors were sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dialed {
    /// The certificate hash the client accepted, from the key file it got.
    pub certificate: [u8; 32],
    /// The address it connected to, from the same file.
    pub address: SocketAddr,
}

/// Seals or opens the one message that follows an E103 refusal. It is keyed
/// from the exchange (D13), so only the two ends of that exchange can read it
/// or write it.
#[derive(Clone)]
pub struct ReportKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for ReportKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReportKey")
    }
}

const REPORT_AAD: &[u8] = b"PQN/1 client report";

impl ReportKey {
    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new_from_slice(&self.0[..]).expect("32-byte key")
    }

    pub fn seal(&self, d: &Dialed) -> Vec<u8> {
        let plain = encode(&d.certificate, d.address);
        self.cipher().encrypt(&[0u8; 12].into(), Payload { msg: &plain, aad: REPORT_AAD }).expect("short message")
    }

    pub fn open(&self, m: &[u8]) -> Option<Dialed> {
        let plain = self.cipher().decrypt(&[0u8; 12].into(), Payload { msg: m, aad: REPORT_AAD }).ok()?;
        (plain.len() == REPORT).then(|| {
            let (certificate, address) = decode(&plain);
            Dialed { certificate, address }
        })
    }
}

/// What an E103 means for the site's operator, from the two certificates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diagnosis {
    /// The visitor was given another certificate than the edge's: the key file
    /// (pqn.json) was changed at the web host, on the way, or before it was
    /// published. Whoever changed it now stands between visitors and the edge.
    KeyFileAltered,
    /// The visitor accepted the edge's own certificate, yet the connection ended
    /// somewhere else: someone else holds the edge's TLS private key.
    EdgeKeyCompromised,
    /// One side's report is missing, so it cannot be told which.
    Unknown,
}

impl Diagnosis {
    pub fn of(dialed: Option<&Dialed>, edge_certificate: Option<&[u8; 32]>) -> Self {
        match (dialed, edge_certificate) {
            (Some(d), Some(c)) if d.certificate == *c => Self::EdgeKeyCompromised,
            (Some(_), Some(_)) => Self::KeyFileAltered,
            _ => Self::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::KeyFileAltered => "key-file-altered",
            Self::EdgeKeyCompromised => "edge-key-compromised",
            Self::Unknown => "unknown",
        }
    }
}

/// What the edge sends back, the keys if it accepted, and after E103 the key
/// for reading the client's report.
pub type Answer = (Vec<u8>, Option<Secrets>, Option<ReportKey>);

/// Why an exchange failed. For E103, what the edge saw, if it said so, and
/// the key for telling it what the client saw.
#[derive(Clone, Debug)]
pub struct Failure {
    pub code: Code,
    pub report: Option<Interception>,
    pub answer: Option<ReportKey>,
}

impl From<Code> for Failure {
    fn from(code: Code) -> Self {
        Self { code, report: None, answer: None }
    }
}

/// The chaining value that one epoch hands to the next (D7), mixed into the
/// next exchange (D5). Its own type, so that no other key can stand in for it.
#[derive(Clone)]
pub struct Root(Zeroizing<[u8; 64]>);

impl Root {
    pub(crate) fn new(b: Zeroizing<[u8; 64]>) -> Self {
        Self(b)
    }

    pub fn bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// The tunnel's pre-shared key for one epoch (D6). Only the tunnel engine
/// reads it; no other key has this type.
#[derive(Clone)]
pub struct TunnelPsk(Zeroizing<[u8; 32]>);

impl TunnelPsk {
    pub(crate) fn new(b: Zeroizing<[u8; 32]>) -> Self {
        Self(b)
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// For tests of the tunnel engine alone.
    #[doc(hidden)]
    pub fn for_tests(b: [u8; 32]) -> Self {
        Self(Zeroizing::new(b))
    }
}

/// The previous root of a session's first epoch.
pub fn zero_root() -> Root {
    Root(Zeroizing::new([0; 64]))
}

/// What one exchange produces.
#[derive(Clone)]
pub struct Secrets {
    /// Pre-shared key of this epoch's tunnel.
    pub psk: TunnelPsk,
    /// Feeds the next epoch's exchange.
    pub root: Root,
}

/// The client's view of the exchange it is about to start.
pub struct Hello<'a> {
    pub session: &'a [u8; 16],
    pub epoch: u64,
    /// Counts retries of the same epoch. The edge takes only newer attempts,
    /// so a delayed message cannot replace keys the client already uses.
    pub attempt: u8,
    /// `host:port`, bound into the transcript.
    pub origin: &'a str,
    pub padding: Padding,
    /// 32 bytes exported from the client's outer TLS session.
    pub exporter: &'a [u8; 32],
}

/// The client side between PQ-INIT and PQ-RESP.
pub struct Initiator {
    sym: Sym,
    suite: Suite,
    ephemeral: SecretKey,
    exporter: [u8; 32],
    header: [u8; HEADER],
}

fn header(kind: u8, suite: Suite, attempt: u8, padding: Padding, session: &[u8; 16], epoch: u64) -> [u8; HEADER] {
    let mut h = [0u8; HEADER];
    h[0] = kind;
    h[1] = suite as u8;
    h[2] = attempt;
    h[3] = padding as u8;
    h[4..20].copy_from_slice(session);
    h[20..28].copy_from_slice(&epoch.to_be_bytes());
    h
}

/// Builds PQ-INIT.
pub fn initiate(peer: &PublicKeys, me: &Identity, hello: &Hello<'_>) -> Result<(Initiator, Vec<u8>), Code> {
    let suite = peer.suite;
    if me.public.suite != suite {
        return Err(Code::SuiteNotPinned);
    }
    let origin = hello.origin.as_bytes();
    let mut msg = header(TYPE_INIT, suite, hello.attempt, hello.padding, hello.session, hello.epoch).to_vec();
    msg.extend_from_slice(&u16::try_from(origin.len()).map_err(|_| Code::AddressInvalid)?.to_be_bytes());
    msg.extend_from_slice(origin);

    let mut sym = Sym::new(suite);
    sym.mix_hash(&[tags::D1_PROLOGUE.as_bytes(), &msg]);
    sym.mix_hash(&[&peer.kem, &peer.tunnel]);

    let (ct1, ss1) = encapsulate(suite, &peer.kem).map_err(|_| Code::DescriptorInvalid)?;
    sym.mix_hash(&[&ct1]);
    sym.mix_key(tags::D2_SERVER_STATIC, &ss1[..]);
    msg.extend_from_slice(&ct1);

    let ephemeral = SecretKey::generate(suite);
    sym.mix_hash(&[ephemeral.public()]);
    msg.extend_from_slice(ephemeral.public());

    msg.extend_from_slice(&sym.seal(&me.public.kem));
    msg.extend_from_slice(&sym.seal(&[&me.public.tunnel[..], hello.exporter].concat()));

    let header = header(TYPE_RESP, suite, hello.attempt, hello.padding, hello.session, hello.epoch);
    Ok((Initiator { sym, suite, ephemeral, exporter: *hello.exporter, header }, msg))
}

impl Initiator {
    /// Reads PQ-RESP. `previous` is the root of the epoch before this one.
    pub fn finish(mut self, me: &Identity, previous: &Root, msg: &[u8]) -> Result<Secrets, Failure> {
        let ct = self.suite.ciphertext_len();
        let plain = HEADER + ct + ct + TAG_LEN + RESP_PAYLOAD + TAG_LEN;
        if msg.len() != plain && msg.len() != plain + REPORT {
            return Err(Code::ExchangeAuth.into());
        }
        if msg[1] != self.header[1] {
            return Err(Code::SuiteNotPinned.into());
        }
        if msg[..HEADER] != self.header {
            return Err(Code::EpochMismatch.into());
        }
        let (ct2, rest) = msg[HEADER..].split_at(ct);
        let (sealed_ct3, sealed_payload) = rest.split_at(ct + TAG_LEN);

        self.sym.mix_hash(&[&self.header]);
        self.sym.mix_hash(&[ct2]);
        let ss2 = self.ephemeral.decapsulate(ct2).map_err(|_| Code::ExchangeAuth)?;
        self.sym.mix_key(tags::D3_CLIENT_EPHEMERAL, &ss2[..]);
        let ct3 = self.sym.open(sealed_ct3).ok_or(Code::ExchangeAuth)?;
        let ss3 = me.kem.decapsulate(&ct3).map_err(|_| Code::ExchangeAuth)?;
        self.sym.mix_key(tags::D4_CLIENT_STATIC, &ss3[..]);
        self.sym.mix_key(tags::D5_PREVIOUS_ROOT, previous.bytes());
        // Only the previous root is new here, so a failure means the two ends
        // hold different ones.
        let payload = self.sym.open(sealed_payload).ok_or(Code::EpochMismatch)?;

        let status = u16::from_be_bytes([payload[0], payload[1]]);
        // A report comes with E103 and nothing else.
        let report = (payload.len() == RESP_PAYLOAD + REPORT).then(|| Interception::decode(&payload[RESP_PAYLOAD..]));
        if report.is_some() && status != Code::OuterIntercepted.number() {
            return Err(Code::ExchangeAuth.into());
        }
        if status != 0 {
            let code = Code::from_number(status).unwrap_or(Code::ExchangeAuth);
            let answer = (code == Code::OuterIntercepted).then(|| ReportKey(self.sym.report_key()));
            return Err(Failure { code, report, answer });
        }
        if payload[2..34] != self.exporter {
            return Err(Code::OuterIntercepted.into());
        }
        Ok(self.sym.finish())
    }
}

/// The edge side after a valid PQ-INIT.
pub struct Responder {
    sym: Sym,
    ephemeral: Vec<u8>,
    padding: Padding,
    pub suite: Suite,
    pub session: [u8; 16],
    pub epoch: u64,
    pub attempt: u8,
    pub origin: String,
    pub client: PublicKeys,
    /// What the client exported from its outer TLS session.
    pub exporter: [u8; 32],
}

/// Reads PQ-INIT with whichever of our identities matches its suite.
pub fn receive<'a>(ids: &'a [Identity], msg: &[u8]) -> Result<(Responder, &'a Identity), Code> {
    if msg.len() < HEADER + 2 || msg.len() > MAX_MESSAGE || msg[0] != TYPE_INIT {
        return Err(Code::ExchangeAuth);
    }
    let suite = Suite::from_byte(msg[1]).ok_or(Code::SuiteNotPinned)?;
    let me = ids.iter().find(|i| i.public.suite == suite).ok_or(Code::SuiteNotPinned)?;
    let padding = Padding::from_byte(msg[3]).ok_or(Code::ExchangeAuth)?;
    let origin_end = HEADER + 2 + u16::from_be_bytes([msg[HEADER], msg[HEADER + 1]]) as usize;
    let (pk, ct) = (suite.public_len(), suite.ciphertext_len());
    if msg.len() != origin_end + ct + pk + pk + TAG_LEN + INIT_PAYLOAD + TAG_LEN {
        return Err(Code::ExchangeAuth);
    }
    let origin = std::str::from_utf8(&msg[HEADER + 2..origin_end]).map_err(|_| Code::ExchangeAuth)?.to_owned();
    let (ct1, rest) = msg[origin_end..].split_at(ct);
    let (epk, rest) = rest.split_at(pk);
    let (sealed_static, sealed_payload) = rest.split_at(pk + TAG_LEN);

    let mut sym = Sym::new(suite);
    sym.mix_hash(&[tags::D1_PROLOGUE.as_bytes(), &msg[..origin_end]]);
    sym.mix_hash(&[&me.public.kem, &me.public.tunnel]);
    sym.mix_hash(&[ct1]);
    let ss1 = me.kem.decapsulate(ct1).map_err(|_| Code::ExchangeAuth)?;
    sym.mix_key(tags::D2_SERVER_STATIC, &ss1[..]);
    sym.mix_hash(&[epk]);
    let client_kem = sym.open(sealed_static).ok_or(Code::ExchangeAuth)?;
    let payload = sym.open(sealed_payload).ok_or(Code::ExchangeAuth)?;

    let mut r = Responder {
        sym,
        ephemeral: epk.to_vec(),
        padding,
        suite,
        session: [0; 16],
        epoch: u64::from_be_bytes(msg[20..28].try_into().expect("8 bytes")),
        attempt: msg[2],
        origin,
        client: PublicKeys { suite, kem: client_kem.to_vec(), tunnel: payload[..32].try_into().expect("32 bytes") },
        exporter: payload[32..].try_into().expect("32 bytes"),
    };
    r.session.copy_from_slice(&msg[4..20]);
    Ok((r, me))
}

impl Responder {
    pub fn padding(&self) -> Padding {
        self.padding
    }

    /// Builds PQ-RESP. With `refuse` set, the client learns the reason from an
    /// authenticated message and no secrets are returned. With E103, `seen`
    /// goes along: what the edge knows about the connection that reached it.
    pub fn respond(
        mut self,
        refuse: Option<Code>,
        exporter: &[u8; 32],
        previous: &Root,
        seen: Option<&Interception>,
    ) -> Result<Answer, Code> {
        let mut msg = header(TYPE_RESP, self.suite, self.attempt, self.padding, &self.session, self.epoch).to_vec();
        self.sym.mix_hash(&[&msg]);
        let (ct2, ss2) = encapsulate(self.suite, &self.ephemeral).map_err(|_| Code::ExchangeAuth)?;
        self.sym.mix_hash(&[&ct2]);
        self.sym.mix_key(tags::D3_CLIENT_EPHEMERAL, &ss2[..]);
        msg.extend_from_slice(&ct2);
        let (ct3, ss3) = encapsulate(self.suite, &self.client.kem).map_err(|_| Code::ExchangeAuth)?;
        msg.extend_from_slice(&self.sym.seal(&ct3));
        self.sym.mix_key(tags::D4_CLIENT_STATIC, &ss3[..]);
        self.sym.mix_key(tags::D5_PREVIOUS_ROOT, previous.bytes());
        let status = refuse.map_or(0, Code::number);
        let report = seen.filter(|_| refuse == Some(Code::OuterIntercepted)).map(Interception::encode);
        let report = report.as_ref().map_or(&[][..], |r| &r[..]);
        msg.extend_from_slice(&self.sym.seal(&[&status.to_be_bytes()[..], exporter, report].concat()));
        let secrets = refuse.is_none().then(|| self.sym.finish());
        let report = (refuse == Some(Code::OuterIntercepted)).then(|| ReportKey(self.sym.report_key()));
        Ok((msg, secrets, report))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Ends {
        server: Vec<Identity>,
        client: Identity,
        peer: PublicKeys,
    }

    fn ends(suite: Suite) -> Ends {
        let server = vec![Identity::generate(Suite::XWing), Identity::generate(Suite::Xp1024)];
        let peer = server.iter().find(|i| i.public.suite == suite).unwrap().public.clone();
        Ends { server, client: Identity::generate(suite), peer }
    }

    const EXP: [u8; 32] = [9; 32];

    fn hello(epoch: u64) -> Hello<'static> {
        Hello { session: &[5; 16], epoch, attempt: 3, origin: "postqnet.pages.dev:443", padding: Padding::Off, exporter: &EXP }
    }

    fn run(e: &Ends, epoch: u64, client_root: &Root, server_root: &Root) -> Result<(Secrets, Secrets, usize, usize), Code> {
        let (i, m1) = initiate(&e.peer, &e.client, &hello(epoch))?;
        let (r, _) = receive(&e.server, &m1)?;
        assert_eq!(r.client, e.client.public);
        assert_eq!((r.epoch, r.attempt, r.origin.as_str(), r.exporter), (epoch, 3, "postqnet.pages.dev:443", EXP));
        let (m2, s, _) = r.respond(None, &EXP, server_root, None)?;
        let c = i.finish(&e.client, client_root, &m2).map_err(|f| f.code)?;
        Ok((c, s.unwrap(), m1.len(), m2.len()))
    }

    #[test]
    fn both_ends_agree_and_epochs_chain() {
        for (suite, sizes) in [(Suite::XWing, (3700, 2334)), (Suite::Xp1024, (4948, 3294))] {
            let e = ends(suite);
            let (c0, s0, a, b) = run(&e, 0, &zero_root(), &zero_root()).unwrap();
            assert_eq!((a, b), sizes);
            assert_eq!((c0.psk.bytes(), c0.root.bytes()), (s0.psk.bytes(), s0.root.bytes()));
            let (c1, s1, ..) = run(&e, 1, &c0.root, &s0.root).unwrap();
            assert_eq!((c1.psk.bytes(), c1.root.bytes()), (s1.psk.bytes(), s1.root.bytes()));
            assert_ne!(c0.psk.bytes(), c1.psk.bytes());
            assert_ne!(c0.psk.bytes()[..], c0.root.bytes()[..32]);
        }
    }

    #[test]
    fn protocol_document_lists_the_same_sizes() {
        let doc = include_str!("../../../docs/PROTOCOL.md");
        assert!(doc.contains("With a 22-byte origin, X-Wing needs 3,700 and 2,334 bytes, PQN-XP1024 4,948 and 3,294."));
    }

    #[test]
    fn a_different_previous_root_is_caught() {
        let e = ends(Suite::XWing);
        let (c0, ..) = run(&e, 0, &zero_root(), &zero_root()).unwrap();
        assert_eq!(run(&e, 1, &c0.root, &zero_root()).err(), Some(Code::EpochMismatch));
    }

    #[test]
    fn every_changed_byte_of_both_messages_is_caught() {
        for suite in Suite::ALL {
            let e = ends(suite);
            let step = if cfg!(debug_assertions) { 23 } else { 1 };
            let (_, good) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
            for i in (0..good.len()).step_by(step) {
                let mut m = good.clone();
                m[i] ^= 1;
                assert!(receive(&e.server, &m).is_err(), "{suite:?} PQ-INIT byte {i}");
            }
            let (i, m1) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
            let (r, _) = receive(&e.server, &m1).unwrap();
            let (m2, ..) = r.respond(None, &EXP, &zero_root(), None).unwrap();
            drop(i);
            for at in (0..m2.len()).step_by(step * 5) {
                let (i, m1) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
                let (mut m2, ..) = receive(&e.server, &m1).unwrap().0.respond(None, &EXP, &zero_root(), None).unwrap();
                m2[at] ^= 1;
                assert!(i.finish(&e.client, &zero_root(), &m2).is_err(), "{suite:?} PQ-RESP byte {at}");
            }
        }
    }

    #[test]
    fn interception_and_refusals_arrive_authenticated() {
        let e = ends(Suite::XWing);
        let (i, m1) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
        let (r, _) = receive(&e.server, &m1).unwrap();
        // The edge sees another outer session and says so.
        let seen = Interception { edge_certificate: [7; 32], seen_from: "198.51.100.7:51022".parse().unwrap() };
        let (m2, s, edge_key) = r.respond(Some(Code::OuterIntercepted), &[1; 32], &zero_root(), Some(&seen)).unwrap();
        assert!(s.is_none());
        let f = i.finish(&e.client, &zero_root(), &m2).err().unwrap();
        assert_eq!((f.code, f.report), (Code::OuterIntercepted, Some(seen)));
        // The client answers with what it was told to connect to; only the edge can read it.
        let dialed = Dialed { certificate: [8; 32], address: "203.0.113.99:443".parse().unwrap() };
        let sealed = f.answer.unwrap().seal(&dialed);
        assert_eq!(edge_key.as_ref().unwrap().open(&sealed), Some(dialed));
        let mut bent = sealed.clone();
        bent[3] ^= 1;
        assert_eq!(edge_key.unwrap().open(&bent), None);
        // IPv6 survives the trip, and a refusal without a report is still E103.
        for (seen, with) in [(Interception { seen_from: "[2001:db8::7]:443".parse().unwrap(), ..seen }, true), (seen, false)] {
            let (i, m1) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
            let (r, _) = receive(&e.server, &m1).unwrap();
            let (m2, ..) = r.respond(Some(Code::OuterIntercepted), &[1; 32], &zero_root(), with.then_some(&seen)).unwrap();
            let f = i.finish(&e.client, &zero_root(), &m2).err().unwrap();
            assert_eq!((f.code, f.report), (Code::OuterIntercepted, with.then_some(seen)));
        }
        // Any other refusal leaves the report out, even if one is handed over.
        let (i, m1) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
        let (r, _) = receive(&e.server, &m1).unwrap();
        let (m2, _, key) = r.respond(Some(Code::OriginUnknown), &EXP, &zero_root(), Some(&seen)).unwrap();
        assert!(key.is_none());
        let f = i.finish(&e.client, &zero_root(), &m2).err().unwrap();
        assert_eq!((f.code, f.report, f.answer.is_none()), (Code::OriginUnknown, None, true));
        // Even if it did not, the client compares the values itself.
        let (i, m1) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
        let (m2, ..) = receive(&e.server, &m1).unwrap().0.respond(None, &[1; 32], &zero_root(), None).unwrap();
        assert_eq!(i.finish(&e.client, &zero_root(), &m2).err().map(|f| f.code), Some(Code::OuterIntercepted));
    }

    #[test]
    fn a_report_is_sealed_and_cannot_be_moved_to_another_status() {
        // The report changes the length of the sealed part only; the edge
        // seals it, so a party in between can neither add, remove nor change it
        // without the client noticing.
        let e = ends(Suite::XWing);
        let seen = Interception { edge_certificate: [7; 32], seen_from: "198.51.100.7:51022".parse().unwrap() };
        let (i, m1) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
        let (r, _) = receive(&e.server, &m1).unwrap();
        let (m2, ..) = r.respond(Some(Code::OuterIntercepted), &[1; 32], &zero_root(), Some(&seen)).unwrap();
        let short = &m2[..m2.len() - REPORT];
        assert_eq!(i.finish(&e.client, &zero_root(), short).err().map(|f| f.code), Some(Code::EpochMismatch));
        for at in [m2.len() - 1, m2.len() - 20, m2.len() - REPORT - 17] {
            let (i, m1) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
            let (r, _) = receive(&e.server, &m1).unwrap();
            let (mut m2, ..) = r.respond(Some(Code::OuterIntercepted), &[1; 32], &zero_root(), Some(&seen)).unwrap();
            m2[at] ^= 1;
            assert_eq!(i.finish(&e.client, &zero_root(), &m2).err().map(|f| f.report), Some(None), "byte {at}");
        }
    }

    #[test]
    fn suites_cannot_be_swapped() {
        let e = ends(Suite::XWing);
        assert_eq!(initiate(&e.peer, &Identity::generate(Suite::Xp1024), &hello(0)).err(), Some(Code::SuiteNotPinned));
        let (_, mut m) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
        m[1] = Suite::Xp1024 as u8;
        assert!(receive(&e.server, &m).is_err());
        m[1] = 0x02;
        assert_eq!(receive(&e.server, &m).err(), Some(Code::SuiteNotPinned));
        // A server that is not the pinned one cannot read the message at all.
        let (_, m) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
        assert_eq!(receive(&ends(Suite::XWing).server, &m).err(), Some(Code::ExchangeAuth));
    }

    #[test]
    fn short_and_long_messages_do_not_panic() {
        let e = ends(Suite::XWing);
        let (_, m) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
        for n in 0..m.len() {
            assert!(receive(&e.server, &m[..n]).is_err());
        }
        assert!(receive(&e.server, &[&m[..], &[0]].concat()).is_err());
        let (i, _) = initiate(&e.peer, &e.client, &hello(0)).unwrap();
        assert!(i.finish(&e.client, &zero_root(), &[]).is_err());
    }

    #[test]
    fn padding_lengths() {
        assert_eq!(Padding::Off.padded(41, 1120), 41);
        assert_eq!(Padding::Bucket.padded(41, 1120), 256);
        assert_eq!(Padding::Bucket.padded(257, 1120), 512);
        assert_eq!(Padding::Bucket.padded(513, 1120), 1120);
        assert_eq!(Padding::Full.padded(1, 1120), 1120);
    }
}
