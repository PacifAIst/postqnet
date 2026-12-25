// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Known answers, plus agreement between separate ML-KEM implementations.

use aws_lc_rs::kem as aws;
use pqn_kem::{KemError, SecretKey, Suite, encapsulate};
use serde::Deserialize;
use x_wing::kem::TryKeyInit as _;

#[derive(Deserialize)]
struct Vector {
    seed: String,
    #[serde(default)]
    eseed: String,
    pk: String,
    ct: String,
    ss: String,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Our own file is an object, because it also carries the license.
#[derive(Deserialize)]
struct Ours {
    vectors: Vec<Vector>,
}

/// draft-connolly-cfrg-xwing-kem-11, appendix with test vectors.
#[test]
fn xwing_draft_11() {
    let all: Vec<Vector> = serde_json::from_str(include_str!("xwing-draft-11.json")).unwrap();
    assert_eq!(all.len(), 3);
    for v in all {
        let sk = SecretKey::from_seed(Suite::XWing, &hex(&v.seed).try_into().unwrap());
        assert_eq!(sk.public(), hex(&v.pk));
        assert_eq!(sk.decapsulate(&hex(&v.ct)).unwrap()[..], hex(&v.ss));
        let ek = x_wing::EncapsulationKey::new_from_slice(&hex(&v.pk)).unwrap();
        let (ct, ss) = ek.encapsulate_deterministic(&hex(&v.eseed).as_slice().try_into().unwrap());
        assert_eq!(ct.to_vec(), hex(&v.ct));
        assert_eq!(ss.to_vec(), hex(&v.ss));
    }
}

/// Answers from the separate Python implementation in make_xp1024_vectors.py.
#[test]
fn xp1024_matches_python() {
    let all = serde_json::from_str::<Ours>(include_str!("xp1024.json")).unwrap().vectors;
    assert_eq!(all.len(), 3);
    for v in all {
        let sk = SecretKey::from_seed(Suite::Xp1024, &hex(&v.seed).try_into().unwrap());
        assert_eq!(sk.public(), hex(&v.pk));
        assert_eq!(sk.decapsulate(&hex(&v.ct)).unwrap()[..], hex(&v.ss));
        assert_eq!(sk.decapsulate_from_seed(&hex(&v.ct)).unwrap()[..], hex(&v.ss));
    }
}

/// RustCrypto and AWS-LC must agree on ML-KEM in both directions.
#[test]
fn ml_kem_agrees_with_aws_lc() {
    use ml_kem::kem::{Decapsulate as _, Encapsulate as _, Kem as _, KeyExport as _};
    for _ in 0..50 {
        let (dk, ek) = ml_kem::MlKem768::generate_keypair();
        let (ct, ss) = aws::EncapsulationKey::new(&aws::ML_KEM_768, &ek.to_bytes()).unwrap().encapsulate().unwrap();
        assert_eq!(dk.decapsulate(&ct.as_ref().try_into().unwrap()).as_slice(), ss.as_ref());

        let (dk, ek) = ml_kem::MlKem1024::generate_keypair();
        let (ct, ss) = aws::EncapsulationKey::new(&aws::ML_KEM_1024, &ek.to_bytes()).unwrap().encapsulate().unwrap();
        assert_eq!(dk.decapsulate(&ct.as_ref().try_into().unwrap()).as_slice(), ss.as_ref());

        let theirs = aws::DecapsulationKey::generate(&aws::ML_KEM_1024).unwrap();
        let public = theirs.encapsulation_key().unwrap().key_bytes().unwrap();
        let ek = ml_kem::ml_kem_1024::EncapsulationKey::new_from_slice(public.as_ref()).unwrap();
        let (ct, ss) = ek.encapsulate();
        assert_eq!(theirs.decapsulate(ct.as_slice().into()).unwrap().as_ref(), ss.as_slice());
    }
}

#[test]
fn round_trip_and_sizes() {
    for suite in Suite::ALL {
        let sk = SecretKey::generate(suite);
        assert_eq!(sk.public().len(), suite.public_len());
        let (ct, ss) = encapsulate(suite, sk.public()).unwrap();
        assert_eq!(ct.len(), suite.ciphertext_len());
        assert_eq!(*sk.decapsulate(&ct).unwrap(), *ss);
        // Any changed byte gives a different secret, never an error message.
        for i in (0..ct.len()).step_by(37) {
            let mut bad = ct.clone();
            bad[i] ^= 0x40;
            assert_ne!(*sk.decapsulate(&bad).unwrap(), *ss, "{suite:?} byte {i}");
        }
        assert_eq!(sk.decapsulate(&ct[1..]).unwrap_err(), KemError::InvalidCiphertext);
        assert_eq!(encapsulate(suite, &sk.public()[1..]).unwrap_err(), KemError::InvalidPublicKey);
    }
}

/// One seed must never give related keys in the two suites.
#[test]
fn suites_do_not_share_keys() {
    let seed = [7u8; 32];
    let a = SecretKey::from_seed(Suite::XWing, &seed);
    let b = SecretKey::from_seed(Suite::Xp1024, &seed);
    assert_ne!(a.public()[a.public().len() - 32..], b.public()[b.public().len() - 32..]);
}

/// ML-KEM public keys with coefficients out of range must be refused.
#[test]
fn malformed_public_keys_are_refused() {
    for suite in Suite::ALL {
        let mut pk = SecretKey::generate(suite).public().to_vec();
        pk[..3].copy_from_slice(&[0xff, 0xff, 0xff]);
        assert_eq!(encapsulate(suite, &pk).unwrap_err(), KemError::InvalidPublicKey);
    }
}
