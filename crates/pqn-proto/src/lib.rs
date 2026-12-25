// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! PQN/1 without any I/O: messages, key schedule, identities, `pqn://`
//! addresses, error codes and the local control messages.

mod address;
mod exchange;
mod identity;
mod sym;
pub mod tags;

pub use address::{Address, Origin};
pub use exchange::{
    Diagnosis, Dialed, Failure, Hello, Initiator, Interception, MAX_MESSAGE, ReportKey, Responder, Root, Secrets, TunnelPsk, initiate,
    receive, zero_root,
};
pub use identity::{Descriptor, Edge, Fingerprint, Identity, KeyEntry, PublicKeys, is_global, loopback_label, profile_folder, store_key};
pub use pqn_ipc::{Class, Code, Padding, ipc};
pub use pqn_kem::Suite;

/// Path of the public key file on the site's own web host.
pub const DESCRIPTOR_PATH: &str = "/.well-known/pqn.json";
/// WebTransport path on the edge.
pub const EDGE_PATH: &str = "/pqn/1";
