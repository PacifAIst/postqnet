// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! The outer connection. One TLS version, one key agreement group, no proxy
//! support and no fallback: there is no code here that could send page data
//! any other way.

mod fetch;
mod probe;
mod tls;
mod wt;

pub use fetch::{FetchOptions, fetch_descriptor, look_up};
pub use probe::quic_answers;
pub use tls::{EdgeCertificate, post_quantum_provider};
pub use wt::{Listener, WtLink, connect, establish};

/// The same TLS settings without the tunnel, for the baselines in benchmarks/.
#[doc(hidden)]
pub mod baseline {
    pub fn client(cert_hash: [u8; 32]) -> rustls::ClientConfig {
        crate::tls::carrier_client(crate::tls::PinnedCertificate::new(cert_hash))
    }

    pub fn server(cert: &crate::EdgeCertificate) -> rustls::ServerConfig {
        crate::tls::carrier_server(cert, crate::post_quantum_provider()).expect("our own certificate")
    }
}
