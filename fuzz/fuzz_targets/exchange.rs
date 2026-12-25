// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The two messages of the key exchange. A changed message must be refused,
//! and nothing may panic.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use pqn_proto::{Hello, Identity, Padding, Suite, initiate, receive, zero_root};

struct Ends {
    server: Vec<Identity>,
    clients: Vec<Identity>,
}

static ENDS: LazyLock<Ends> = LazyLock::new(|| Ends {
    server: Suite::ALL.map(|s| Identity::from_secrets(s, &[1; 32], &[2; 32])).into(),
    clients: Suite::ALL.map(|s| Identity::from_secrets(s, &[3; 32], &[4; 32])).into(),
});

/// Overwrites bytes at the places the input names. `true` if that changed
/// anything.
fn damage(m: &mut [u8], changes: &[u8]) -> bool {
    let before = m.to_vec();
    for c in changes.chunks_exact(3) {
        let at = u16::from_le_bytes([c[0], c[1]]) as usize % m.len();
        m[at] = c[2];
    }
    m != before
}

fuzz_target!(|data: &[u8]| {
    let [kind, data @ ..] = data else { return };
    let e = &*ENDS;
    let which = usize::from(kind >> 7);
    let hello =
        Hello { session: &[5; 16], epoch: 0, attempt: 0, origin: "a.example:443", padding: Padding::Off, exporter: &[6; 32] };
    match kind & 3 {
        // Raw input to the server.
        0 => {
            let _ = receive(&e.server, data);
        }
        // A damaged first message.
        1 => {
            let (_, mut m) = initiate(&e.server[which].public, &e.clients[which], &hello).unwrap();
            let changed = damage(&mut m, data);
            assert_eq!(receive(&e.server, &m).is_err(), changed);
        }
        // Raw input to the client, or a damaged answer.
        k => {
            let (i, m) = initiate(&e.server[which].public, &e.clients[which], &hello).unwrap();
            let mut answer = data.to_vec();
            let mut good = false;
            if k == 3 {
                answer = receive(&e.server, &m).unwrap().0.respond(None, &[6; 32], &zero_root(), None).unwrap().0;
                good = !damage(&mut answer, data);
            }
            assert_eq!(i.finish(&e.clients[which], &zero_root(), &answer).is_ok(), good);
        }
    }
});
