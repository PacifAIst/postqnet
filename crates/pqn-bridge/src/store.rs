// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! One encrypted file per browser profile: known sites, the keys this profile
//! uses with private ones, and the profile's loopback port.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pqn_proto::{Code, Fingerprint, Identity, Origin, Suite, profile_folder, store_key};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"PQNSTOR1";
const NONCE: usize = 24;

#[derive(Default, Serialize, Deserialize)]
#[allow(clippy::field_reassign_with_default)]
struct Data {
    /// Input for the loopback names.
    secret: [u8; 32],
    /// 0 until the profile has its port.
    port: u16,
    pins: Vec<Pin>,
    clients: Vec<ClientKeys>,
}

#[derive(Serialize, Deserialize)]
struct Pin {
    origin: String,
    fingerprint: [u8; 32],
}

/// The keys this profile shows to one private site. Each sees different ones.
#[derive(Serialize, Deserialize)]
struct ClientKeys {
    origin: String,
    suite: u8,
    kem_seed: [u8; 32],
    tunnel: [u8; 32],
}

impl Drop for Data {
    fn drop(&mut self) {
        self.secret.zeroize();
        for c in &mut self.clients {
            c.kem_seed.zeroize();
            c.tunnel.zeroize();
        }
    }
}

pub struct Store {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    data: Data,
}

impl Store {
    /// The folder of a profile below `base`.
    pub fn folder(base: &Path, profile_id: &[u8; 32]) -> PathBuf {
        base.join("profiles").join(profile_folder(profile_id))
    }

    pub fn open(base: &Path, profile_id: &[u8; 32]) -> Result<Self, Code> {
        let path = Self::folder(base, profile_id).join("keys");
        let key = store_key(profile_id);
        let data = match fs::read(&path) {
            Ok(raw) => decrypt(&key, &raw).ok_or(Code::StoreFailed)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut d = Data::default();
                d.secret = crate::random();
                d
            }
            Err(_) => return Err(Code::StoreFailed),
        };
        Ok(Self { path, key, data })
    }

    /// Writes a new file and then swaps it in, so a crash cannot leave half.
    fn save(&self) -> Result<(), Code> {
        let write = || -> std::io::Result<()> {
            let tmp = self.path.with_extension("new");
            let mut o = fs::OpenOptions::new();
            o.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp)?;
            f.write_all(&encrypt(&self.key, &self.data))?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &self.path)
        };
        write().map_err(|_| Code::StoreFailed)
    }

    pub fn secret(&self) -> &[u8; 32] {
        &self.data.secret
    }

    pub fn port(&self) -> Option<u16> {
        Some(self.data.port).filter(|p| *p != 0)
    }

    pub fn set_port(&mut self, port: u16) -> Result<(), Code> {
        self.data.port = port;
        self.save()
    }

    pub fn pin(&self, origin: &Origin) -> Option<Fingerprint> {
        let o = origin.wire();
        self.data.pins.iter().find(|p| p.origin == o).map(|p| Fingerprint(p.fingerprint))
    }

    /// Remembers a site's identity. An existing pin is never replaced; only
    /// [`forget`](Self::forget) removes it.
    pub fn set_pin(&mut self, origin: &Origin, f: &Fingerprint) -> Result<(), Code> {
        match self.pin(origin) {
            Some(p) if p == *f => Ok(()),
            Some(_) => Err(Code::PinMismatch),
            None => {
                self.data.pins.push(Pin { origin: origin.wire(), fingerprint: f.0 });
                self.save()
            }
        }
    }

    /// This profile's lasting identity for a private site, created on first use.
    pub fn client(&mut self, origin: &Origin, suite: Suite) -> Result<Identity, Code> {
        let o = origin.wire();
        if let Some(c) = self.data.clients.iter().find(|c| c.origin == o && c.suite == suite as u8) {
            return Ok(Identity::from_secrets(suite, &c.kem_seed, &c.tunnel));
        }
        let keys = ClientKeys { origin: o, suite: suite as u8, kem_seed: crate::random(), tunnel: crate::random() };
        let id = Identity::from_secrets(suite, &keys.kem_seed, &keys.tunnel);
        self.data.clients.push(keys);
        self.save()?;
        Ok(id)
    }

    /// Deletes a site's pin and the keys used with it.
    pub fn forget(&mut self, origin: &Origin) -> Result<(), Code> {
        let o = origin.wire();
        self.data.pins.retain(|p| p.origin != o);
        self.data.clients.retain_mut(|c| {
            let keep = c.origin != o;
            if !keep {
                c.kem_seed.zeroize();
                c.tunnel.zeroize();
            }
            keep
        });
        self.save()
    }
}

fn encrypt(key: &[u8; 32], data: &Data) -> Vec<u8> {
    let plain = Zeroizing::new(pqn_proto::ipc::encode(data));
    let nonce: [u8; NONCE] = crate::random();
    let c = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let sealed = c.encrypt(&XNonce::from(nonce), Payload { msg: &plain, aad: MAGIC }).expect("file is small");
    [&MAGIC[..], &nonce, &sealed].concat()
}

fn decrypt(key: &[u8; 32], raw: &[u8]) -> Option<Data> {
    let (nonce, sealed) = raw.strip_prefix(MAGIC)?.split_at_checked(NONCE)?;
    let nonce: [u8; NONCE] = nonce.try_into().ok()?;
    let c = XChaCha20Poly1305::new_from_slice(key).ok()?;
    let plain = Zeroizing::new(c.decrypt(&XNonce::from(nonce), Payload { msg: sealed, aad: MAGIC }).ok()?);
    pqn_proto::ipc::decode(&plain).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_keys_and_separate_profiles() {
        let base = std::env::temp_dir().join(format!("pqn-store-{}", std::process::id()));
        let (a, b) = ([1u8; 32], [2u8; 32]);
        for p in [&a, &b] {
            fs::create_dir_all(Store::folder(&base, p)).unwrap();
        }
        let o = Origin::parse("postqnet.pages.dev").unwrap();
        let other = Origin::parse("other.example").unwrap();
        let (f, g) = (Fingerprint([3; 32]), Fingerprint([4; 32]));

        let mut s = Store::open(&base, &a).unwrap();
        s.set_port(30000).unwrap();
        s.set_pin(&o, &f).unwrap();
        s.set_pin(&o, &f).unwrap();
        assert_eq!(s.set_pin(&o, &g), Err(Code::PinMismatch), "a pin is never replaced");
        let id = s.client(&o, Suite::XWing).unwrap().public;
        let elsewhere = s.client(&other, Suite::XWing).unwrap().public;
        assert_ne!(id, elsewhere, "two sites must not see the same keys");
        let secret = *s.secret();
        drop(s);

        let mut s = Store::open(&base, &a).unwrap();
        assert_eq!((s.port(), s.pin(&o), *s.secret()), (Some(30000), Some(f), secret));
        assert_eq!(s.client(&o, Suite::XWing).unwrap().public, id);
        s.forget(&o).unwrap();
        assert_eq!(s.pin(&o), None);
        assert_ne!(s.client(&o, Suite::XWing).unwrap().public, id, "forgetting gives a new identity");

        // Another profile has its own folder and cannot read a copied file.
        let from = Store::folder(&base, &a).join("keys");
        fs::copy(&from, Store::folder(&base, &b).join("keys")).unwrap();
        assert_eq!(Store::open(&base, &b).err(), Some(Code::StoreFailed));
        // A damaged file is an error, not a fresh start.
        let mut raw = fs::read(&from).unwrap();
        *raw.last_mut().unwrap() ^= 1;
        fs::write(&from, raw).unwrap();
        assert_eq!(Store::open(&base, &a).err(), Some(Code::StoreFailed));
        fs::remove_dir_all(base).unwrap();
    }
}
