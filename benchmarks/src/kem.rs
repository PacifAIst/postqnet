// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Processor time of one complete key exchange, step by step, on one thread.

use std::time::Instant;

use pqn_kem::{SecretKey, encapsulate};
use pqn_proto::{Hello, Identity, Padding, Suite, initiate, receive, zero_root};
use serde_json::{Value, json};

const STEPS: [&str; 7] = [
    "client first message",
    "server",
    "client answer",
    "whole exchange",
    "KEM encapsulate",
    "KEM decapsulate, keys ready",
    "KEM decapsulate, keys from seed",
];

/// One suite and what has been measured of it.
struct Bench {
    suite: Suite,
    server: [Identity; 1],
    client: Identity,
    key: SecretKey,
    times: [Vec<f64>; 7],
    sizes: (usize, usize),
}

impl Bench {
    fn new(suite: Suite, n: usize) -> Self {
        Self {
            suite,
            server: [Identity::generate(suite)],
            client: Identity::generate(suite),
            key: SecretKey::generate(suite),
            times: std::array::from_fn(|_| Vec::with_capacity(n)),
            sizes: (0, 0),
        }
    }

    fn step(&mut self) {
        let (session, exporter, root) = ([1u8; 16], [2u8; 32], zero_root());
        let hello =
            Hello { session: &session, epoch: 0, attempt: 0, origin: "bench.example:443", padding: Padding::Off, exporter: &exporter };
        let a = Instant::now();
        let (i, m1) = initiate(&self.server[0].public, &self.client, &hello).unwrap();
        let b = Instant::now();
        let (r, _) = receive(&self.server, &m1).unwrap();
        let (m2, ..) = r.respond(None, &exporter, &root, None).unwrap();
        let c = Instant::now();
        i.finish(&self.client, &root, &m2).unwrap();
        let d = Instant::now();
        self.sizes = (m1.len(), m2.len());

        // The KEM alone, with keys kept ready and rebuilt from the seed.
        let e = Instant::now();
        let (ct, _) = encapsulate(self.suite, self.key.public()).unwrap();
        let f = Instant::now();
        self.key.decapsulate(&ct).unwrap();
        let g = Instant::now();
        self.key.decapsulate_from_seed(&ct).unwrap();
        let h = Instant::now();
        for (times, x) in self.times.iter_mut().zip([b - a, c - b, d - c, d - a, f - e, g - f, h - g]) {
            times.push(x.as_secs_f64() * 1e6);
        }
    }
}

/// The suites take turns, because a shared machine changes its speed over time.
/// Measured one after the other, the unlucky one would look slower.
pub fn run(n: usize) {
    let mut suites = Suite::ALL.map(|s| Bench::new(s, n));
    for _ in 0..n {
        suites.iter_mut().for_each(Bench::step);
    }
    let mut out = serde_json::Map::new();
    for b in suites {
        let mut o: serde_json::Map<_, _> = STEPS.iter().map(|s| s.to_string()).zip(b.times.into_iter().map(Value::from)).collect();
        o.insert("bytes".into(), json!([b.sizes.0, b.sizes.1]));
        out.insert(if b.suite == Suite::XWing { "b4" } else { "b5" }.into(), o.into());
    }
    println!("{}", Value::Object(out));
}

/// X25519 alone, used as a KEM in the way X-Wing uses it: a fresh key pair,
/// one Diffie-Hellman operation, and SHA3-256 over the result and both keys.
mod x25519 {
    use sha3::{Digest, Sha3_256};
    use x25519_dalek::{PublicKey, StaticSecret};

    pub fn generate() -> (StaticSecret, [u8; 32]) {
        let sk = StaticSecret::from(*pqn_kem::random32());
        let pk = PublicKey::from(&sk).to_bytes();
        (sk, pk)
    }

    fn combine(ss: &[u8], ct: &[u8], pk: &[u8]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        for part in [b"x25519".as_slice(), ss, ct, pk] {
            h.update(part);
        }
        h.finalize().into()
    }

    pub fn encapsulate(pk: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let (e, ct) = generate();
        let ss = e.diffie_hellman(&PublicKey::from(*pk));
        (ct, combine(ss.as_bytes(), &ct, pk))
    }

    pub fn decapsulate(sk: &StaticSecret, pk: &[u8; 32], ct: &[u8; 32]) -> [u8; 32] {
        let ss = sk.diffie_hellman(&PublicKey::from(*ct));
        combine(ss.as_bytes(), ct, pk)
    }
}

/// What one key exchange costs with X25519 alone, ML-KEM-768 alone and X-Wing.
///
/// The exchange in pqn-proto supports only the shipped suites, and the
/// programs must not contain a classical one. So this measures the three KEMs'
/// operations in one loop, together with the complete exchange with X-Wing:
/// one exchange performs one key generation, three encapsulations and three
/// decapsulations, and the difference between the whole exchange and these is
/// the work that does not depend on the KEM (hashing, key derivation, sealing).
/// All three take turns in every round, like the suites in `run`.
pub fn compare(n: usize) {
    use ml_kem::ml_kem_768;
    use x_wing::kem::{Decapsulate as _, Encapsulate as _, KeyExport as _, TryKeyInit as _};

    let us = |a: Instant, b: Instant| (b - a).as_secs_f64() * 1e6;
    let mut exchange = Bench::new(Suite::XWing, n);
    let names = ["keygen", "encapsulate", "decapsulate", "decapsulate, keys from seed"];
    let mut times: [[Vec<f64>; 4]; 3] = std::array::from_fn(|_| std::array::from_fn(|_| Vec::with_capacity(n)));
    let mut sizes = [(0usize, 0usize); 3];
    for _ in 0..n {
        // X25519 alone. Its key is ready to use, so both decapsulations are one.
        let a = Instant::now();
        let (sk, pk) = x25519::generate();
        let b = Instant::now();
        let (ct, ss) = x25519::encapsulate(&pk);
        let c = Instant::now();
        let ss2 = x25519::decapsulate(&sk, &pk, &ct);
        let d = Instant::now();
        assert_eq!(ss, ss2);
        for (t, x) in times[0].iter_mut().zip([us(a, b), us(b, c), us(c, d), us(c, d)]) {
            t.push(x);
        }
        sizes[0] = (pk.len(), ct.len());

        // ML-KEM-768 alone, with the key kept ready and rebuilt from its seed.
        let a = Instant::now();
        let mut seed = ml_kem::Seed::default();
        seed[..32].copy_from_slice(&*pqn_kem::random32());
        seed[32..].copy_from_slice(&*pqn_kem::random32());
        let dk = ml_kem_768::DecapsulationKey::from_seed(seed);
        let pk = dk.encapsulation_key().to_bytes();
        let b = Instant::now();
        let ek = ml_kem_768::EncapsulationKey::new_from_slice(&pk).expect("a valid key");
        let (ct, ss) = ek.encapsulate();
        let c = Instant::now();
        let ss2 = dk.decapsulate(&ct);
        let d = Instant::now();
        let ss3 = ml_kem_768::DecapsulationKey::from_seed(seed).decapsulate(&ct);
        let e = Instant::now();
        assert!(ss[..] == ss2[..] && ss[..] == ss3[..]);
        for (t, x) in times[1].iter_mut().zip([us(a, b), us(b, c), us(c, d), us(d, e)]) {
            t.push(x);
        }
        sizes[1] = (pk.len(), ct.len());

        // X-Wing as the programs use it. The x-wing crate rebuilds the key from
        // its seed at every decapsulation, so both decapsulations are one.
        let a = Instant::now();
        let key = SecretKey::generate(Suite::XWing);
        let b = Instant::now();
        let (ct, ss) = encapsulate(Suite::XWing, key.public()).unwrap();
        let c = Instant::now();
        let ss2 = key.decapsulate(&ct).unwrap();
        let d = Instant::now();
        assert_eq!(ss[..], ss2[..]);
        for (t, x) in times[2].iter_mut().zip([us(a, b), us(b, c), us(c, d), us(c, d)]) {
            t.push(x);
        }
        sizes[2] = (key.public().len(), ct.len());

        exchange.step();
    }
    let mut out = serde_json::Map::new();
    for ((name, t), (pk, ct)) in ["x25519", "mlkem768", "xwing"].into_iter().zip(times).zip(sizes) {
        let mut o: serde_json::Map<_, _> = names.iter().map(|s| s.to_string()).zip(t.into_iter().map(Value::from)).collect();
        o.insert("sizes".into(), json!([pk, ct]));
        out.insert(name.into(), o.into());
    }
    let [.., whole, _, _, _] = exchange.times;
    out["xwing"].as_object_mut().unwrap().insert("whole exchange".into(), Value::from(whole));
    println!("{}", Value::Object(out));
}
