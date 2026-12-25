// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Long-term keys, fingerprints and the site's public key file.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hkdf::Hkdf;
use pqn_kem::{SecretKey, Suite, random32};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{Code, EDGE_PATH, Origin, tags};

/// The public half of an identity: one KEM key and one tunnel key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeys {
    pub suite: Suite,
    pub kem: Vec<u8>,
    pub tunnel: [u8; 32],
}

impl PublicKeys {
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(std::slice::from_ref(self))
    }
}

/// A complete identity. Both secrets come from 32 random bytes each.
pub struct Identity {
    pub public: PublicKeys,
    pub kem: SecretKey,
    tunnel: Zeroizing<[u8; 32]>,
}

impl Identity {
    pub fn generate(suite: Suite) -> Self {
        Self::from_secrets(suite, &random32(), &random32())
    }

    pub fn from_secrets(suite: Suite, kem_seed: &[u8; 32], tunnel: &[u8; 32]) -> Self {
        let kem = SecretKey::from_seed(suite, kem_seed);
        let public = PublicKeys { suite, kem: kem.public().to_vec(), tunnel: PublicKey::from(&StaticSecret::from(*tunnel)).to_bytes() };
        Self { public, kem, tunnel: Zeroizing::new(*tunnel) }
    }

    pub fn tunnel_secret(&self) -> &[u8; 32] {
        &self.tunnel
    }
}

/// 32 bytes, written as 52 lower-case base32 characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 32]);

impl Fingerprint {
    /// First 32 bytes of SHA-512(D8 ‖ suite ‖ KEM key ‖ tunnel key ‖ …) over
    /// every key a site has, in suite order. It covers the list as a whole:
    /// nobody on the way can add a suite, remove one or swap a key.
    pub fn of(keys: &[PublicKeys]) -> Self {
        let mut sorted: Vec<_> = keys.iter().collect();
        sorted.sort_by_key(|k| k.suite);
        let mut d = Sha512::new();
        d.update(tags::D8_FINGERPRINT);
        for k in sorted {
            d.update([k.suite as u8]);
            d.update(&k.kem);
            d.update(k.tunnel);
        }
        let mut f = [0u8; 32];
        f.copy_from_slice(&d.finalize()[..32]);
        Self(f)
    }
}

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub(crate) fn base32(bytes: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0);
    for b in bytes {
        acc = (acc << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[(acc >> bits) as usize & 31] as char);
        }
    }
    if bits > 0 {
        out.push(B32[(acc << (5 - bits)) as usize & 31] as char);
    }
    out
}

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&base32(&self.0))
    }
}

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

impl FromStr for Fingerprint {
    type Err = Code;

    fn from_str(s: &str) -> Result<Self, Code> {
        if s.len() != 52 {
            return Err(Code::AddressInvalid);
        }
        let (mut out, mut at, mut acc, mut bits) = ([0u8; 32], 0, 0u32, 0);
        for c in s.bytes() {
            let v = B32.iter().position(|x| *x == c).ok_or(Code::AddressInvalid)?;
            acc = (acc << 5) | v as u32;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out[at] = (acc >> bits) as u8;
                at += 1;
            }
        }
        // The last character carries four unused bits. They must be zero, so
        // that every fingerprint has exactly one spelling.
        if acc & 0xf != 0 { Err(Code::AddressInvalid) } else { Ok(Self(out)) }
    }
}

/// `/.well-known/pqn.json`: where the edge is and which keys it has. The file
/// can be public and even tampered with: a link's fingerprint or a saved pin
/// decides which key is accepted, and the edge has to prove it holds that key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub v: u32,
    pub origin: String,
    /// Of all keys below, for people to compare. It is checked, not trusted.
    pub fingerprint: String,
    pub edge: Edge,
    pub keys: Vec<KeyEntry>,
    /// The site opens only for clients on its list. They show it the same keys
    /// on every visit. Every other site sees new ones each time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub addrs: Vec<SocketAddr>,
    pub path: String,
    /// SHA-256 of the edge's self-signed certificate, in hex.
    pub cert_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    /// Suite byte in hex: `01` or `e1`.
    pub suite: String,
    pub kem: String,
    pub tunnel: String,
}

impl KeyEntry {
    pub fn new(k: &PublicKeys) -> Self {
        Self { suite: format!("{:02x}", k.suite as u8), kem: B64.encode(&k.kem), tunnel: B64.encode(k.tunnel) }
    }

    fn decode(&self) -> Option<PublicKeys> {
        let suite = Suite::from_byte(u8::from_str_radix(&self.suite, 16).ok()?)?;
        let kem = B64.decode(&self.kem).ok()?;
        let tunnel = B64.decode(&self.tunnel).ok()?.try_into().ok()?;
        (kem.len() == suite.public_len()).then_some(PublicKeys { suite, kem, tunnel })
    }
}

impl Descriptor {
    pub fn new(origin: &Origin, addrs: Vec<SocketAddr>, cert_sha256: &[u8; 32], keys: &[PublicKeys], source: Option<String>) -> Self {
        let cert_sha256 = cert_sha256.iter().map(|b| format!("{b:02x}")).collect();
        Self {
            v: 1,
            origin: origin.to_string(),
            fingerprint: Fingerprint::of(keys).to_string(),
            edge: Edge { addrs, path: EDGE_PATH.into(), cert_sha256 },
            keys: keys.iter().map(KeyEntry::new).collect(),
            private: false,
            source,
        }
    }

    /// Parses and checks the file. `allow_local` is for tests only: a public
    /// site must not be able to point the bridge at machines on your network.
    pub fn parse(json: &[u8], expected: &Origin, allow_local: bool) -> Result<Self, Code> {
        let d: Self = serde_json::from_slice(json).map_err(|_| Code::DescriptorInvalid)?;
        let ok = d.v == 1
            && Origin::parse(&d.origin).is_ok_and(|o| o == *expected)
            && (1..=8).contains(&d.edge.addrs.len())
            && d.edge.addrs.iter().all(|a| a.port() != 0 && (allow_local || is_global(a.ip())))
            && d.edge.path.starts_with('/')
            && d.edge.path.len() <= 64
            && d.edge.path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
            && d.cert_hash().is_some()
            && d.public_keys().is_some_and(|k| Fingerprint::of(&k).to_string() == d.fingerprint);
        if ok { Ok(d) } else { Err(Code::DescriptorInvalid) }
    }

    pub fn cert_hash(&self) -> Option<[u8; 32]> {
        let s = self.edge.cert_sha256.as_bytes();
        if s.len() != 64 || !s.iter().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&self.edge.cert_sha256[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(out)
    }

    /// All keys, if every entry is valid, no suite appears twice, and X-Wing is
    /// among them.
    pub fn public_keys(&self) -> Option<Vec<PublicKeys>> {
        let mut keys = self.keys.iter().map(KeyEntry::decode).collect::<Option<Vec<_>>>()?;
        keys.sort_by_key(|k| k.suite);
        let unique = keys.windows(2).all(|w| w[0].suite != w[1].suite);
        (unique && keys.iter().any(|k| k.suite == Suite::XWing)).then_some(keys)
    }
}

/// Whether an address belongs to the public Internet, and not to this machine
/// or the network around it.
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_unspecified()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        IpAddr::V6(a) => match (a.to_ipv4_mapped(), a.segments()) {
            (Some(v4), _) => is_global(v4.into()),
            // Networks without IPv4 reach IPv4 servers this way (NAT64).
            (None, [0x64, 0xff9b, 0, 0, 0, 0, ..]) => {
                let [.., a, b, c, d] = a.octets();
                is_global(Ipv4Addr::new(a, b, c, d).into())
            }
            (None, s) => s[0] & 0xe000 == 0x2000,
        },
    }
}

fn derive<const N: usize>(ikm: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    Hkdf::<Sha512>::new(None, ikm).expand_multi_info(info, &mut out[..]).expect("short output");
    out
}

/// The part of the loopback host name that nobody can guess: 128 bits that
/// depend on the browser profile, the peer's identity and the origin. It is
/// not a credential (each grant's capability is): it keeps other pages on this
/// computer from even naming the site's loopback origin.
pub fn loopback_label(profile_secret: &[u8; 32], peer: &Fingerprint, origin: &Origin) -> String {
    let o = origin.wire();
    let len = (o.len() as u16).to_be_bytes();
    base32(&derive::<16>(profile_secret, &[tags::D9_LOOPBACK_LABEL.as_bytes(), &peer.0, &len, o.as_bytes()])[..])
}

/// Encrypts a profile's key file. The profile ID lives only in that browser
/// profile's extension storage, so one profile cannot read another's file.
pub fn store_key(profile_id: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    derive(profile_id, &[tags::D10_PROFILE_STORE.as_bytes()])
}

/// Folder name for a profile. Does not reveal the profile ID.
pub fn profile_folder(profile_id: &[u8; 32]) -> String {
    base32(&derive::<15>(profile_id, &[tags::D12_PROFILE_FOLDER.as_bytes()])[..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Origin {
        Origin::parse("postqnet.pages.dev").unwrap()
    }

    fn sample() -> (Descriptor, Vec<PublicKeys>) {
        let keys: Vec<_> = Suite::ALL.iter().map(|s| Identity::generate(*s).public).collect();
        (Descriptor::new(&origin(), vec!["198.51.100.7:443".parse().unwrap()], &[0xab; 32], &keys, None), keys)
    }

    #[test]
    fn base32_matches_rfc_4648() {
        for (i, o) in [("", ""), ("f", "my"), ("fo", "mzxq"), ("foo", "mzxw6"), ("foobar", "mzxw6ytboi")] {
            assert_eq!(base32(i.as_bytes()), o);
        }
    }

    #[test]
    fn fingerprint_text_has_one_spelling() {
        let f = Identity::generate(Suite::XWing).public.fingerprint();
        let s = f.to_string();
        assert_eq!((s.len(), s.parse::<Fingerprint>().unwrap()), (52, f));
        let mut other = s.clone().into_bytes();
        let last = B32.iter().position(|c| *c == other[51]).unwrap();
        other[51] = B32[last | 1];
        assert!(String::from_utf8(other).unwrap().parse::<Fingerprint>().is_err());
        assert!(s.to_uppercase().parse::<Fingerprint>().is_err());
        assert!(s[1..].parse::<Fingerprint>().is_err());
    }

    #[test]
    fn fingerprint_covers_suite_and_both_keys() {
        let k = Identity::generate(Suite::XWing).public;
        let f = k.fingerprint();
        assert_ne!(f, PublicKeys { suite: Suite::Xp1024, ..k.clone() }.fingerprint());
        assert_ne!(f, PublicKeys { tunnel: [0; 32], ..k.clone() }.fingerprint());
        let mut kem = k.kem.clone();
        kem[9] ^= 1;
        assert_ne!(f, PublicKeys { kem, ..k.clone() }.fingerprint());
        let l = Identity::generate(Suite::Xp1024).public;
        assert_eq!(Fingerprint::of(&[k.clone(), l.clone()]), Fingerprint::of(&[l.clone(), k.clone()]), "order does not matter");
        assert_ne!(Fingerprint::of(&[k, l]), f);
    }

    #[test]
    fn descriptor_round_trip() {
        let (d, keys) = sample();
        let d = Descriptor::parse(&serde_json::to_vec(&d).unwrap(), &origin(), false).unwrap();
        assert_eq!(d.cert_hash(), Some([0xab; 32]));
        assert_eq!(d.public_keys().unwrap(), keys);
        assert_eq!(d.fingerprint, Fingerprint::of(&keys).to_string());
    }

    #[test]
    fn descriptor_rejects_nonsense() {
        let bad = |change: &dyn Fn(&mut Descriptor)| {
            let mut d = sample().0;
            change(&mut d);
            Descriptor::parse(&serde_json::to_vec(&d).unwrap(), &origin(), false).is_err()
        };
        assert!(!bad(&|_| {}));
        assert!(bad(&|d| d.v = 2));
        assert!(bad(&|d| d.origin = "evil.example".into()));
        assert!(bad(&|d| d.edge.addrs.clear()));
        assert!(bad(&|d| d.edge.cert_sha256.truncate(10)));
        assert!(bad(&|d| d.edge.path = "/a?b".into()));
        assert!(bad(&|d| d.keys[0].kem = d.keys[1].kem.clone()));
        assert!(bad(&|d| d.keys[0].tunnel = d.keys[1].tunnel.clone()));
        assert!(bad(&|d| d.fingerprint = Fingerprint([1; 32]).to_string()));
        assert!(bad(&|d| d.keys.truncate(1)), "a suite cannot be removed");
        assert!(
            bad(&|d| {
                d.keys.remove(0);
            }),
            "X-Wing is always there"
        );
        assert!(bad(&|d| d.keys.push(d.keys[0].clone())));
        for a in [
            "127.0.0.1:443",
            "192.168.1.1:443",
            "10.0.0.1:443",
            "100.64.0.1:443",
            "[::1]:443",
            "[fe80::1]:443",
            "[fd00::1]:443",
            "[::ffff:10.0.0.1]:443",
            "[64:ff9b::a00:1]:443",
            "0.0.0.0:443",
            "198.51.100.7:0",
        ] {
            assert!(bad(&|d| d.edge.addrs = vec![a.parse().unwrap()]), "{a}");
        }
        for a in ["198.51.100.7:443", "[2606:4700::1]:443", "[64:ff9b::c633:6407]:443"] {
            assert!(!bad(&|d| d.edge.addrs = vec![a.parse().unwrap()]), "{a}");
        }
        let mut v = serde_json::to_value(sample().0).unwrap();
        v["surprise"] = 1.into();
        assert!(Descriptor::parse(v.to_string().as_bytes(), &origin(), false).is_err());
    }

    #[test]
    fn labels_differ_per_profile_peer_and_origin() {
        let (p, f) = ([1u8; 32], Fingerprint([2; 32]));
        let base = loopback_label(&p, &f, &origin());
        assert_eq!(base.len(), 26);
        assert_ne!(base, loopback_label(&[3; 32], &f, &origin()));
        assert_ne!(base, loopback_label(&p, &Fingerprint([4; 32]), &origin()));
        assert_ne!(base, loopback_label(&p, &f, &Origin::parse("postqnet.pages.dev:8443").unwrap()));
        assert_ne!(profile_folder(&p), profile_folder(&[3; 32]));
    }
}
