// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Downloads a site's key file from its own web host.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::header::{ACCEPT, HOST, USER_AGENT};
use hyper_util::rt::TokioIo;
use pqn_proto::{Code, DESCRIPTOR_PATH, Descriptor, Origin, is_global};
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_FILE: usize = 64 * 1024;

/// Empty in every release.
#[derive(Clone, Default)]
pub struct FetchOptions {
    pub extra_roots: Vec<CertificateDer<'static>>,
    pub address: Option<SocketAddr>,
}

impl FetchOptions {
    /// Test builds read `PQN_TEST_ROOT` (a DER file) and `PQN_TEST_WEB` (an
    /// address). Other builds do not contain this code.
    pub fn from_environment() -> Self {
        #[cfg(feature = "test-hooks")]
        {
            let root = std::env::var_os("PQN_TEST_ROOT").and_then(|p| std::fs::read(p).ok()).map(CertificateDer::from);
            let address = std::env::var("PQN_TEST_WEB").ok().and_then(|a| a.parse().ok());
            Self { extra_roots: root.into_iter().collect(), address }
        }
        #[cfg(not(feature = "test-hooks"))]
        Self::default()
    }

    pub const fn allow_local(&self) -> bool {
        cfg!(feature = "test-hooks")
    }
}

/// `GET https://host/.well-known/pqn.json`, without redirects, cookies,
/// proxies or anything that identifies the user beyond their address.
pub async fn fetch_descriptor(origin: &Origin, options: &FetchOptions) -> Result<Descriptor, Code> {
    let body = tokio::time::timeout(Duration::from_secs(12), get(origin, options)).await.map_err(|_| Code::Unreachable)??;
    Descriptor::parse(&body, origin, options.allow_local())
}

/// Looks up the site's web host. Addresses in the user's own network do not
/// count: a public site must not be able to point the bridge at machines there.
pub async fn look_up(origin: &Origin, options: &FetchOptions) -> Vec<SocketAddr> {
    if let Some(a) = options.address {
        return vec![a];
    }
    let found = tokio::net::lookup_host((origin.host(), origin.port())).await;
    found.into_iter().flatten().filter(|a| is_global(a.ip())).collect()
}

async fn dial(origin: &Origin, options: &FetchOptions) -> Result<TcpStream, Code> {
    for a in look_up(origin, options).await {
        if let Ok(Ok(s)) = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(a)).await {
            let _ = s.set_nodelay(true);
            return Ok(s);
        }
    }
    Err(Code::Unreachable)
}

async fn get(origin: &Origin, options: &FetchOptions) -> Result<Bytes, Code> {
    let tcp = dial(origin, options).await?;
    let name = ServerName::try_from(origin.host().to_owned()).map_err(|_| Code::AddressInvalid)?;
    let tls = TlsConnector::from(Arc::new(crate::tls::web_client(&options.extra_roots)));
    let tls = tls.connect(name, tcp).await.map_err(|e| match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::InvalidCertificate(_)) => Code::OuterCertUntrusted,
        Some(rustls::Error::AlertReceived(_) | rustls::Error::PeerIncompatible(_) | rustls::Error::PeerMisbehaved(_)) => {
            Code::OuterPqRefused
        }
        _ => Code::Unreachable,
    })?;
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.map_err(|_| Code::Unreachable)?;
    let conn = tokio::spawn(conn);
    let request = hyper::Request::get(DESCRIPTOR_PATH)
        .header(HOST, origin.to_string())
        .header(USER_AGENT, "PostQNet")
        .header(ACCEPT, "application/json")
        .body(Empty::<Bytes>::new())
        .map_err(|_| Code::AddressInvalid)?;
    let response = send.send_request(request).await.map_err(|_| Code::Unreachable)?;
    let result = if response.status() == hyper::StatusCode::OK {
        Limited::new(response.into_body(), MAX_FILE).collect().await.map(|b| b.to_bytes()).map_err(|_| Code::DescriptorInvalid)
    } else {
        Err(Code::DescriptorInvalid)
    };
    conn.abort();
    result
}
