// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! `pqn://[fingerprint@]host[:port]/path?query#fragment`

use crate::{Code, Fingerprint};

/// Host and port. Always lower-case ASCII with at least two labels.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Origin {
    host: String,
    port: u16,
}

impl Origin {
    pub fn parse(s: &str) -> Result<Self, Code> {
        let (host, port) = match s.split_once(':') {
            Some((h, p)) if !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()) => {
                (h, p.parse().map_err(|_| Code::AddressInvalid)?)
            }
            Some(_) => return Err(Code::AddressInvalid),
            None => (s, 443),
        };
        let host = host.to_ascii_lowercase();
        let labels: Vec<&str> = host.split('.').collect();
        let ok = port != 0
            && host.len() <= 200
            && labels.len() >= 2
            && labels.iter().all(|l| {
                (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            // An all-digit last label would be an IP address.
            && !labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit());
        if ok { Ok(Self { host, port }) } else { Err(Code::AddressInvalid) }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// `host:port`, the form that is bound into the key exchange.
    pub fn wire(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Leaves out the default port.
impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.port == 443 { f.write_str(&self.host) } else { write!(f, "{}:{}", self.host, self.port) }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub fingerprint: Option<Fingerprint>,
    pub origin: Origin,
    /// Path with query, starting with `/`.
    pub path: String,
    pub fragment: Option<String>,
}

impl Address {
    pub fn parse(s: &str) -> Result<Self, Code> {
        const E: Code = Code::AddressInvalid;
        if s.len() > 2000 || !s.bytes().all(|b| (0x21..0x7f).contains(&b) && !b"\\\"<>^`{|}".contains(&b)) {
            return Err(E);
        }
        let rest = s.split_at_checked(6).filter(|(p, _)| p.eq_ignore_ascii_case("pqn://")).ok_or(E)?.1;
        let (rest, fragment) = match rest.split_once('#') {
            Some((r, f)) => (r, Some(f.to_owned()).filter(|f| !f.is_empty())),
            None => (rest, None),
        };
        let cut = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(cut);
        // Only a fingerprint may stand before the @. Anything else, such as
        // pqn://bank.example@evil.example, is a trick.
        let (fingerprint, origin) = match authority.rsplit_once('@') {
            Some((f, o)) => (Some(f.parse()?), o),
            None => (None, authority),
        };
        let path = match tail.as_bytes().first() {
            None => "/".to_owned(),
            Some(b'?') => format!("/{tail}"),
            _ => tail.to_owned(),
        };
        Ok(Self { fingerprint, origin: Origin::parse(origin)?, path, fragment })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn good_addresses() {
        let f = Fingerprint([7; 32]);
        let a = Address::parse(&format!("pqn://{f}@PostQNet.pages.dev/a/b?x=1#top")).unwrap();
        assert_eq!(
            (a.fingerprint, a.origin.to_string().as_str(), a.path.as_str(), a.fragment.as_deref()),
            (Some(f), "postqnet.pages.dev", "/a/b?x=1", Some("top"))
        );
        let a = Address::parse("pqn://postqnet.pages.dev").unwrap();
        assert_eq!((a.path.as_str(), a.origin.wire().as_str()), ("/", "postqnet.pages.dev:443"));
        let a = Address::parse("PQN://a.example:8443?q").unwrap();
        assert_eq!((a.path.as_str(), a.origin.to_string().as_str()), ("/?q", "a.example:8443"));
    }

    #[test]
    fn bad_addresses() {
        for s in [
            "",
            "pqn://",
            "pqn:/a.example/",
            "https://a.example/",
            "pqn://localhost/",
            "pqn://127.0.0.1/",
            "pqn://[::1]/",
            "pqn://a.example:0/",
            "pqn://a.example:99999/",
            "pqn://a.example:/",
            "pqn://a.example:44a/",
            "pqn://bank.example@evil.example/",
            "pqn://user:pw@a.example/",
            "pqn://@a.example/",
            "pqn://a..example/",
            "pqn://-a.example/",
            "pqn://a_b.example/",
            "pqn://a.example/ x",
            "pqn://a.example\\@b.example/",
            "pqn://ä.example/",
            "pqn://%61.example/",
            "pqn://a.example/\n",
            "pqn://.example/",
            "pqn://a.example./",
        ] {
            assert_eq!(Address::parse(s).err(), Some(Code::AddressInvalid), "{s:?}");
        }
        assert!(Address::parse(&format!("pqn://a.example/{}", "x".repeat(2000))).is_err());
        let f = Fingerprint([7; 32]);
        assert!(Address::parse(&format!("pqn://{f}@{f}@a.example/")).is_err());
    }
}
