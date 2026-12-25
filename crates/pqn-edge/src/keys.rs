// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The edge's two files: `identity.json` with every secret, and `edge.json`
//! with what may be public.

use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqn_carrier::EdgeCertificate;
use pqn_proto::{Descriptor, Identity, Origin, Suite};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityFile {
    v: u32,
    keys: Vec<SecretEntry>,
    certificate: String,
    certificate_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretEntry {
    suite: String,
    kem_seed: String,
    tunnel: String,
}

/// Where this edge is and which site it serves.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub origin: String,
    pub addrs: Vec<SocketAddr>,
    #[serde(default)]
    pub source: Option<String>,
    /// Accept only the clients on the list.
    #[serde(default)]
    pub private: bool,
    /// Their fingerprints.
    #[serde(default)]
    pub allow: Vec<String>,
}

impl Config {
    pub fn load(path: &Path) -> io::Result<Self> {
        serde_json::from_slice(&fs::read(path)?).map_err(invalid)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        write_file(path, serde_json::to_string_pretty(self).map_err(invalid)?.as_bytes(), false)
    }

    pub fn origin(&self) -> io::Result<Origin> {
        Origin::parse(&self.origin).map_err(invalid)
    }
}

pub struct Keys {
    pub identities: Vec<Identity>,
    pub certificate: EdgeCertificate,
}

fn invalid(e: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

fn bad(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn write_file(path: &Path, data: &[u8], secret: bool) -> io::Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(if secret { 0o600 } else { 0o644 });
    }
    let _ = secret;
    let mut f = o.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

impl Keys {
    /// New X-Wing keys and, on request, keys for the experimental suite too.
    /// The fingerprint covers both, so adding or dropping the experimental
    /// ones later gives the site a new identity.
    pub fn generate(experimental: bool) -> Self {
        let suites = Suite::ALL.into_iter().filter(|s| experimental || !s.is_experimental());
        Self { identities: suites.map(Identity::generate).collect(), certificate: EdgeCertificate::generate() }
    }

    /// A new TLS certificate, the identities unchanged. For an edge whose
    /// certificate key was taken (E103 with the same certificate).
    pub fn new_certificate(&mut self) {
        self.certificate = EdgeCertificate::generate();
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let file = IdentityFile {
            v: 1,
            keys: self
                .identities
                .iter()
                .map(|i| SecretEntry {
                    suite: format!("{:02x}", i.public.suite as u8),
                    kem_seed: B64.encode(i.kem.seed()),
                    tunnel: B64.encode(i.tunnel_secret()),
                })
                .collect(),
            certificate: B64.encode(&self.certificate.certificate),
            certificate_key: B64.encode(&self.certificate.key),
        };
        write_file(path, &Zeroizing::new(serde_json::to_vec_pretty(&file).map_err(invalid)?), true)
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let file: IdentityFile = serde_json::from_slice(&Zeroizing::new(fs::read(path)?)).map_err(invalid)?;
        if file.v != 1 || file.keys.is_empty() {
            return Err(bad("unknown identity file"));
        }
        let decode32 = |s: &str| -> io::Result<Zeroizing<[u8; 32]>> {
            let raw = Zeroizing::new(B64.decode(s).map_err(invalid)?);
            Ok(Zeroizing::new(raw.as_slice().try_into().map_err(|_| bad("key has the wrong length"))?))
        };
        let identities = file
            .keys
            .iter()
            .map(|k| {
                let suite = u8::from_str_radix(&k.suite, 16).ok().and_then(Suite::from_byte).ok_or_else(|| bad("unknown suite"))?;
                Ok(Identity::from_secrets(suite, &*decode32(&k.kem_seed)?, &*decode32(&k.tunnel)?))
            })
            .collect::<io::Result<_>>()?;
        let certificate = EdgeCertificate {
            certificate: B64.decode(&file.certificate).map_err(invalid)?,
            key: B64.decode(&file.certificate_key).map_err(invalid)?,
        };
        Ok(Self { identities, certificate })
    }

    /// The public key file for the site's web host.
    pub fn descriptor(&self, c: &Config) -> io::Result<Descriptor> {
        let public: Vec<_> = self.identities.iter().map(|i| i.public.clone()).collect();
        let d = Descriptor::new(&c.origin()?, c.addrs.clone(), &self.certificate.hash(), &public, c.source.clone());
        Ok(Descriptor { private: c.private, ..d })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_round_trip() {
        let dir = std::env::temp_dir().join(format!("pqn-edge-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (id, cfg) = (dir.join("identity.json"), dir.join("edge.json"));
        let k = Keys::generate(true);
        k.save(&id).unwrap();
        let addrs = vec!["198.51.100.7:443".parse().unwrap()];
        let c = Config { origin: "postqnet.pages.dev".into(), addrs, source: None, private: false, allow: vec![] };
        c.save(&cfg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&id).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let (k2, c2) = (Keys::load(&id).unwrap(), Config::load(&cfg).unwrap());
        let (a, b) = (k.descriptor(&c).unwrap(), k2.descriptor(&c2).unwrap());
        assert_eq!(serde_json::to_string(&a).unwrap(), serde_json::to_string(&b).unwrap());
        let json = serde_json::to_vec(&a).unwrap();
        assert!(Descriptor::parse(&json, &c.origin().unwrap(), false).is_ok());
        assert!(!String::from_utf8_lossy(&json).contains("private"));
        assert!(k.descriptor(&Config { private: true, ..c.clone() }).unwrap().private);
        // No secret may ever end up in the public file.
        let text = String::from_utf8(json).unwrap();
        for i in &k.identities {
            assert!(!text.contains(&B64.encode(i.kem.seed())) && !text.contains(&B64.encode(i.tunnel_secret())));
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
