// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The running hash and chaining key of the exchange.

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use hkdf::Hkdf;
use pqn_kem::Suite;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::exchange::{Root, Secrets, TunnelPsk};
use crate::tags;

pub(crate) const TAG_LEN: usize = 16;

pub(crate) struct Sym {
    ck: Zeroizing<[u8; 64]>,
    h: [u8; 64],
    k: Zeroizing<[u8; 32]>,
    n: u64,
}

impl Sym {
    pub fn new(suite: Suite) -> Self {
        let h: [u8; 64] = Sha512::digest(tags::protocol_name(suite)).into();
        Self { ck: Zeroizing::new(h), h, k: Zeroizing::new([0; 32]), n: 0 }
    }

    pub fn mix_hash(&mut self, parts: &[&[u8]]) {
        let mut d = Sha512::new_with_prefix(self.h);
        for p in parts {
            d.update(p);
        }
        self.h = d.finalize().into();
    }

    pub fn mix_key(&mut self, tag: &str, ikm: &[u8]) {
        let mut out = Zeroizing::new([0u8; 96]);
        Hkdf::<Sha512>::new(Some(&self.ck[..]), ikm).expand(tag.as_bytes(), &mut out[..]).expect("96 bytes is a valid length");
        self.ck.copy_from_slice(&out[..64]);
        self.k.copy_from_slice(&out[64..]);
        self.n = 0;
    }

    fn cipher(&mut self) -> (ChaCha20Poly1305, [u8; 12]) {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.n.to_le_bytes());
        self.n += 1;
        (ChaCha20Poly1305::new_from_slice(&self.k[..]).expect("32-byte key"), nonce)
    }

    pub fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let (c, nonce) = self.cipher();
        let out = c.encrypt(&nonce.into(), Payload { msg: plain, aad: &self.h }).expect("message is short");
        self.mix_hash(&[&out]);
        out
    }

    pub fn open(&mut self, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (c, nonce) = self.cipher();
        let out = c.decrypt(&nonce.into(), Payload { msg: sealed, aad: &self.h }).ok()?;
        self.mix_hash(&[sealed]);
        Some(Zeroizing::new(out))
    }

    /// The key of the client's report after an E103 refusal. Both ends hold
    /// the same transcript and chaining key at this point; nothing else is
    /// derived from them afterwards.
    pub fn report_key(&self) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha512>::from_prk(&self.ck[..]).expect("64-byte key");
        let mut k = Zeroizing::new([0u8; 32]);
        hk.expand_multi_info(&[tags::D13_INTERCEPTION_REPORT.as_bytes(), &self.h], &mut k[..]).expect("valid length");
        k
    }

    pub fn finish(&self) -> Secrets {
        let hk = Hkdf::<Sha512>::from_prk(&self.ck[..]).expect("64-byte key");
        let (mut psk, mut root) = (Zeroizing::new([0; 32]), Zeroizing::new([0; 64]));
        hk.expand_multi_info(&[tags::D6_TUNNEL_PSK.as_bytes(), &self.h], &mut psk[..]).expect("valid length");
        hk.expand_multi_info(&[tags::D7_NEXT_ROOT.as_bytes(), &self.h], &mut root[..]).expect("valid length");
        Secrets { psk: TunnelPsk::new(psk), root: Root::new(root) }
    }
}
