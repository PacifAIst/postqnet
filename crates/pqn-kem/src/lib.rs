// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The two hybrid KEMs of PQN/1.
//!
//! * [`Suite::XWing`] is X-Wing (X25519 + ML-KEM-768) as published in
//!   draft-connolly-cfrg-xwing-kem, taken unchanged from the `x-wing` crate.
//! * [`Suite::Xp1024`] is **experimental and is not X-Wing**. It pairs X25519
//!   with ML-KEM-1024. Deviations from the draft: the larger parameter set, a
//!   combiner that also hashes the ML-KEM ciphertext and public key, and its
//!   own labels for the combiner and for seed expansion. No specification,
//!   code point or outside review exists for it.

use ml_kem::ml_kem_1024;
use sha3::{Digest, Sha3_256};
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};
use x_wing::kem::{Decapsulate as _, Decapsulator as _, Encapsulate as _, KeyExport as _, TryKeyInit as _};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Tag X1: separates PQN-XP1024 seeds from X-Wing seeds.
pub const TAG_XP_EXPAND: &[u8] = b"PQN-XP1024/0 expand";
/// Tag X2: ends the PQN-XP1024 combiner input.
pub const TAG_XP_COMBINE: &[u8] = b"PQN-XP1024/0 combine";

const MLKEM1024_LEN: usize = 1568;

/// A 32-byte shared secret, erased on drop.
pub type SharedSecret = Zeroizing<[u8; 32]>;

/// The fixed choice of KEM. The byte value is part of every message header,
/// key fingerprint and protocol name, so suites can never be confused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Suite {
    XWing = 0x01,
    Xp1024 = 0xE1,
}

impl Suite {
    pub const ALL: [Suite; 2] = [Suite::XWing, Suite::Xp1024];

    pub fn from_byte(b: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u8 == b)
    }

    pub const fn public_len(self) -> usize {
        match self {
            Suite::XWing => 1216,
            Suite::Xp1024 => MLKEM1024_LEN + 32,
        }
    }

    pub const fn ciphertext_len(self) -> usize {
        match self {
            Suite::XWing => 1120,
            Suite::Xp1024 => MLKEM1024_LEN + 32,
        }
    }

    pub const fn is_experimental(self) -> bool {
        matches!(self, Suite::Xp1024)
    }

    /// The name shown to people.
    pub const fn label(self) -> &'static str {
        match self {
            Suite::XWing => "X-Wing (X25519 + ML-KEM-768)",
            Suite::Xp1024 => "X-Wing-1024 (X25519 + ML-KEM-1024)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemError {
    /// The public key has the wrong length or fails ML-KEM's validity check.
    InvalidPublicKey,
    /// The ciphertext has the wrong length.
    InvalidCiphertext,
}

impl std::fmt::Display for KemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KemError::InvalidPublicKey => "invalid KEM public key",
            KemError::InvalidCiphertext => "invalid KEM ciphertext",
        })
    }
}

impl std::error::Error for KemError {}

/// A decapsulation key. Everything is derived from the 32-byte seed.
pub struct SecretKey {
    suite: Suite,
    seed: Zeroizing<[u8; 32]>,
    public: Vec<u8>,
    inner: Inner,
}

enum Inner {
    XWing(Box<x_wing::DecapsulationKey>),
    Xp1024(Box<Xp1024>),
}

struct Xp1024 {
    m: ml_kem_1024::DecapsulationKey,
    x: StaticSecret,
}

impl SecretKey {
    pub fn generate(suite: Suite) -> Self {
        Self::from_seed(suite, &random32())
    }

    pub fn from_seed(suite: Suite, seed: &[u8; 32]) -> Self {
        let (public, inner) = match suite {
            Suite::XWing => {
                let k = x_wing::DecapsulationKey::from(*seed);
                (k.encapsulation_key().to_bytes().to_vec(), Inner::XWing(Box::new(k)))
            }
            Suite::Xp1024 => {
                let k = Xp1024::expand(seed);
                (k.public(), Inner::Xp1024(Box::new(k)))
            }
        };
        Self { suite, seed: Zeroizing::new(*seed), public, inner }
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// ML-KEM rejects bad ciphertexts implicitly: the result is a random-looking
    /// secret, and the first sealed field of the exchange then fails to open.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<SharedSecret, KemError> {
        match &self.inner {
            Inner::XWing(k) => {
                let ct = ct.try_into().map_err(|_| KemError::InvalidCiphertext)?;
                Ok(Zeroizing::new(k.decapsulate(&ct).0))
            }
            Inner::Xp1024(k) => k.decapsulate(ct, &self.public),
        }
    }

    /// Decapsulation that first re-derives the key from its seed. The `x-wing`
    /// crate always works this way, so the benchmark uses this to compare both
    /// suites under the same rule.
    #[doc(hidden)]
    pub fn decapsulate_from_seed(&self, ct: &[u8]) -> Result<SharedSecret, KemError> {
        match &self.inner {
            Inner::XWing(_) => self.decapsulate(ct),
            Inner::Xp1024(_) => Xp1024::expand(&self.seed).decapsulate(ct, &self.public),
        }
    }
}

impl Xp1024 {
    fn expand(seed: &[u8; 32]) -> Self {
        let mut h = Shake256::default();
        Update::update(&mut h, seed);
        Update::update(&mut h, TAG_XP_EXPAND);
        let mut out = Zeroizing::new([0u8; 96]);
        h.finalize_xof().read(&mut out[..]);
        let mut dz = ml_kem::Seed::default();
        dz.copy_from_slice(&out[..64]);
        let mut x = Zeroizing::new([0u8; 32]);
        x.copy_from_slice(&out[64..]);
        Self { m: ml_kem_1024::DecapsulationKey::from_seed(dz), x: StaticSecret::from(*x) }
    }

    fn public(&self) -> Vec<u8> {
        let mut pk = self.m.encapsulation_key().to_bytes().to_vec();
        pk.extend_from_slice(PublicKey::from(&self.x).as_bytes());
        pk
    }

    fn decapsulate(&self, ct: &[u8], public: &[u8]) -> Result<SharedSecret, KemError> {
        if ct.len() != Suite::Xp1024.ciphertext_len() {
            return Err(KemError::InvalidCiphertext);
        }
        let (cm, cx) = ct.split_at(MLKEM1024_LEN);
        let ss_m = self.m.decapsulate(&cm.try_into().map_err(|_| KemError::InvalidCiphertext)?);
        let ss_x = self.x.diffie_hellman(&PublicKey::from(array32(cx)));
        Ok(combine(&ss_m, ss_x.as_bytes(), cm, cx, public))
    }
}

/// Encapsulates to `public`. Returns the ciphertext and the shared secret.
pub fn encapsulate(suite: Suite, public: &[u8]) -> Result<(Vec<u8>, SharedSecret), KemError> {
    if public.len() != suite.public_len() {
        return Err(KemError::InvalidPublicKey);
    }
    match suite {
        Suite::XWing => {
            let ek = x_wing::EncapsulationKey::new_from_slice(public).map_err(|_| KemError::InvalidPublicKey)?;
            let (ct, ss) = ek.encapsulate();
            Ok((ct.to_vec(), Zeroizing::new(ss.0)))
        }
        Suite::Xp1024 => {
            let (pm, px) = public.split_at(MLKEM1024_LEN);
            let ek = ml_kem_1024::EncapsulationKey::new_from_slice(pm).map_err(|_| KemError::InvalidPublicKey)?;
            let (cm, ss_m) = ek.encapsulate();
            let e = StaticSecret::from(*random32());
            let cx = PublicKey::from(&e);
            let ss_x = e.diffie_hellman(&PublicKey::from(array32(px)));
            let ss = combine(&ss_m, ss_x.as_bytes(), &cm, cx.as_bytes(), public);
            let mut ct = cm.to_vec();
            ct.extend_from_slice(cx.as_bytes());
            Ok((ct, ss))
        }
    }
}

/// SHA3-256(ss_M ‖ ss_X ‖ ct_M ‖ ct_X ‖ pk_M ‖ pk_X ‖ X2). Unlike X-Wing, every
/// public value is hashed, because X-Wing's argument for leaving the ML-KEM
/// ciphertext out covers ML-KEM-768 only.
fn combine(ss_m: &[u8], ss_x: &[u8], ct_m: &[u8], ct_x: &[u8], pk: &[u8]) -> SharedSecret {
    let mut h = Sha3_256::new();
    for part in [ss_m, ss_x, ct_m, ct_x, pk, TAG_XP_COMBINE] {
        Digest::update(&mut h, part);
    }
    Zeroizing::new(h.finalize().into())
}

fn array32(b: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(b);
    a
}

/// 32 bytes from the operating system. There is no safe way to go on without
/// randomness, so failure ends the process.
pub fn random32() -> Zeroizing<[u8; 32]> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut b[..]).expect("the operating system's random generator failed");
    b
}
