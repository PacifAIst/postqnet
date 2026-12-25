// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! JSON from the extension, and binary messages between the local programs.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqn_proto::ipc::{FromBridge, ToBridge, decode, encode, from_extension, read_frame, to_extension};

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = from_extension(data) {
        assert_eq!(decode::<ToBridge>(&encode(&m)), Ok(m));
    }
    let _ = decode::<ToBridge>(data);
    if let Ok(m) = decode::<FromBridge>(data) {
        assert!(serde_json::from_slice::<serde_json::Value>(&to_extension(&m)).is_ok());
    }
    let mut r = data;
    while let Ok(Some(_)) = read_frame(&mut r, 1000) {}
});
