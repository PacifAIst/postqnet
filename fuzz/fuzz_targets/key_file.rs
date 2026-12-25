// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The key file from a web host, and addresses from links.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use pqn_proto::{Address, Descriptor, Identity, Origin, Suite};

static ORIGIN: LazyLock<Origin> = LazyLock::new(|| Origin::parse("a.example").unwrap());
static GOOD: LazyLock<String> = LazyLock::new(|| {
    let keys = Suite::ALL.map(|s| Identity::from_secrets(s, &[1; 32], &[2; 32]).public);
    let d = Descriptor::new(&ORIGIN, vec!["198.51.100.7:443".parse().unwrap()], &[3; 32], &keys, None);
    serde_json::to_string(&d).unwrap()
});

fuzz_target!(|data: &[u8]| {
    let _ = Descriptor::parse(data, &ORIGIN, false);
    // The real file with one part replaced.
    if let [a, b, len, new @ ..] = data {
        let at = usize::from(u16::from_le_bytes([*a, *b])) % GOOD.len();
        let end = (at + usize::from(*len)).min(GOOD.len());
        let file = [&GOOD.as_bytes()[..at], new, &GOOD.as_bytes()[end..]].concat();
        if let Ok(d) = Descriptor::parse(&file, &ORIGIN, false) {
            assert!(d.cert_hash().is_some() && d.public_keys().is_some());
            assert_eq!(d.fingerprint, serde_json::from_str::<Descriptor>(&GOOD).unwrap().fingerprint);
        }
    }
    if let Ok(s) = std::str::from_utf8(data)
        && let Ok(a) = Address::parse(s)
    {
        // Whatever is accepted has one meaning only.
        assert!(a.path.starts_with('/') && !a.origin.host().contains('@'));
        let f = a.fingerprint.map_or(String::new(), |f| format!("{f}@"));
        let part = a.fragment.as_ref().map_or(String::new(), |p| format!("#{p}"));
        let again = format!("pqn://{f}{}{}{part}", a.origin, a.path);
        assert!(again.len() > 2000 || Address::parse(&again).unwrap() == a);
    }
});
