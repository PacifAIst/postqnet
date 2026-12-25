// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! KDF domain tags. Byte-exact ASCII without a terminator; no tag is a prefix
//! of another. Changing a tag or a message layout makes the protocol PQN/2.
//! `docs/PROTOCOL.md` lists the same table and a test compares the two.

use pqn_kem::Suite;

pub const D0_XWING: &str = "PQN/1 pqIK X-Wing ChaCha20Poly1305 SHA-512";
pub const D0_XP1024: &str = "PQN/1 pqIK PQN-XP1024 ChaCha20Poly1305 SHA-512";
pub const D1_PROLOGUE: &str = "PQN/1 prologue";
pub const D2_SERVER_STATIC: &str = "PQN/1 mix: server static";
pub const D3_CLIENT_EPHEMERAL: &str = "PQN/1 mix: client ephemeral";
pub const D4_CLIENT_STATIC: &str = "PQN/1 mix: client static";
pub const D5_PREVIOUS_ROOT: &str = "PQN/1 mix: previous root";
pub const D6_TUNNEL_PSK: &str = "PQN/1 out: tunnel psk";
pub const D7_NEXT_ROOT: &str = "PQN/1 out: next root";
pub const D8_FINGERPRINT: &str = "PQN/1 fingerprint";
pub const D9_LOOPBACK_LABEL: &str = "PQN/1 loopback label";
pub const D10_PROFILE_STORE: &str = "PQN/1 profile store";
/// TLS exporter label. The prefix is what RFC 5705 sets aside for
/// unregistered use.
pub const D11_OUTER_BINDING: &str = "EXPERIMENTAL PQN/1 outer binding";
pub const D12_PROFILE_FOLDER: &str = "PQN/1 profile folder";
pub const D13_INTERCEPTION_REPORT: &str = "PQN/1 out: interception report";

pub const fn protocol_name(suite: Suite) -> &'static str {
    match suite {
        Suite::XWing => D0_XWING,
        Suite::Xp1024 => D0_XP1024,
    }
}

/// Every tag with its table ID, including the two that live in `pqn-kem`.
pub fn all() -> Vec<(&'static str, String)> {
    let mut v: Vec<_> = [
        ("D0-01", D0_XWING),
        ("D0-E1", D0_XP1024),
        ("D1", D1_PROLOGUE),
        ("D2", D2_SERVER_STATIC),
        ("D3", D3_CLIENT_EPHEMERAL),
        ("D4", D4_CLIENT_STATIC),
        ("D5", D5_PREVIOUS_ROOT),
        ("D6", D6_TUNNEL_PSK),
        ("D7", D7_NEXT_ROOT),
        ("D8", D8_FINGERPRINT),
        ("D9", D9_LOOPBACK_LABEL),
        ("D10", D10_PROFILE_STORE),
        ("D11", D11_OUTER_BINDING),
        ("D12", D12_PROFILE_FOLDER),
        ("D13", D13_INTERCEPTION_REPORT),
    ]
    .map(|(id, t)| (id, t.to_owned()))
    .into();
    v.push(("X1", String::from_utf8_lossy(pqn_kem::TAG_XP_EXPAND).into_owned()));
    v.push(("X2", String::from_utf8_lossy(pqn_kem::TAG_XP_COMBINE).into_owned()));
    v
}

#[cfg(test)]
mod tests {
    #[test]
    fn no_tag_is_a_prefix_of_another() {
        let all = super::all();
        for (i, (_, a)) in all.iter().enumerate() {
            assert!(a.is_ascii() && !a.is_empty());
            for (j, (_, b)) in all.iter().enumerate() {
                assert!(i == j || !b.starts_with(a.as_str()), "{a:?} is a prefix of {b:?}");
            }
        }
    }

    #[test]
    fn protocol_document_lists_the_same_tags() {
        let doc = include_str!("../../../docs/PROTOCOL.md");
        for (id, tag) in super::all() {
            assert!(doc.contains(&format!("| {id} | `{tag}` |")), "docs/PROTOCOL.md lacks {id} {tag:?}");
        }
    }
}
