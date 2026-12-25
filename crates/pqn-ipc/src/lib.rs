// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! What the browser's native-messaging host needs, and nothing more: error
//! codes, the padding setting and the messages between extension, host and
//! bridge. No cryptography is linked into this crate, so the host that
//! Chrome starts cannot hold or derive a key (`cargo xtask lint` checks its
//! dependency tree).

mod codes;
pub mod ipc;
mod padding;

pub use codes::{Class, Code};
pub use padding::Padding;
