// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The only crate with `unsafe` code. Everything else in the workspace denies
//! it.

mod memory;
mod process;
#[cfg(target_os = "linux")]
mod sandbox;
mod sockets;

pub use memory::ZeroOnFree;
pub use process::protect_process;
#[cfg(target_os = "linux")]
pub use sandbox::{no_exec, no_network_no_exec, only_these_files};
pub use sockets::{exclusive_listener, inherited_udp_socket};
