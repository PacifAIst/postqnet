// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The edge: accepts WebTransport sessions, runs their key epochs, and
//! forwards each inner connection to the one configured site. It is not a
//! router. A client cannot name another destination.

mod keys;
mod report;
mod serve;
mod site;

pub use keys::{Config, Keys};
pub use serve::{Limits, Upstream, serve};
pub use site::serve_site;
