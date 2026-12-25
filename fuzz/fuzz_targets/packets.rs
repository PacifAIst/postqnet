// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Datagrams and tunnel handshakes from the network.
#![no_main]

use std::cell::RefCell;

use libfuzzer_sys::fuzz_target;
use pqn_proto::{Identity, Suite};
use pqn_tunnel::{EpochKeys, receiver_index};

fn pair() -> (EpochKeys, EpochKeys) {
    let (a, b) = (Identity::from_secrets(Suite::XWing, &[1; 32], &[2; 32]), Identity::from_secrets(Suite::XWing, &[3; 32], &[4; 32]));
    let (mut c, m) = EpochKeys::start(a.tunnel_secret(), &b.public.tunnel, &[5; 32], 0, 7).unwrap();
    let (s, m) = EpochKeys::accept(b.tunnel_secret(), &a.public.tunnel, &[5; 32], 0, 9, &m).unwrap();
    c.finish(&m).unwrap();
    (c, s)
}

thread_local! {
    static PAIR: RefCell<(EpochKeys, EpochKeys)> = RefCell::new(pair());
}

fuzz_target!(|data: &[u8]| {
    let [kind, data @ ..] = data else { return };
    let mut out = [0u8; 2048];
    match kind & 3 {
        0 => PAIR.with_borrow_mut(|(_, s)| {
            if data.len() <= 1500 {
                let _ = receiver_index(data);
                assert!(s.open(data, &mut out).is_err(), "nobody can guess a valid packet");
            }
        }),
        // What a client that knows the keys can put into a packet.
        1 => PAIR.with_borrow_mut(|(c, s)| {
            let mut p = [&[0; 20], &data[..data.len().min(1100)]].concat();
            let mut wire = [0u8; 2048];
            let d = c.seal(&mut p, usize::from(*kind) * 4, &mut wire).unwrap();
            assert_eq!(s.open(d, &mut out).unwrap().unwrap(), &data[..data.len().min(1100)]);
        }),
        k => {
            let (a, b) = (Identity::from_secrets(Suite::XWing, &[1; 32], &[2; 32]), [9; 32]);
            if data.len() > 1500 {
            } else if k == 2 {
                assert!(EpochKeys::accept(a.tunnel_secret(), &b, &[5; 32], 0, 9, data).is_err());
            } else {
                let (mut c, _) = EpochKeys::start(a.tunnel_secret(), &b, &[5; 32], 0, 7).unwrap();
                assert!(c.finish(data).is_err());
            }
        }
    }
});
