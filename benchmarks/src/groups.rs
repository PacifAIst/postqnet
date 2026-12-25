// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! TLS for the baselines with a key exchange group of the benchmark's choice,
//! set by PQN_BENCH_GROUP: `hybrid` (X25519MLKEM768, the default), `x25519` or
//! `mlkem768`. The programs offer X25519MLKEM768 and nothing else. The two other
//! groups exist only here, in the benchmark, to tell what post-quantum key
//! exchange costs in a handshake from what everything else costs.

use std::sync::Arc;

use pqn_carrier::{EdgeCertificate, baseline};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Hybrid,
    X25519,
    MlKem768,
}

impl Group {
    pub fn from_env() -> Self {
        match std::env::var("PQN_BENCH_GROUP").as_deref() {
            Err(_) | Ok("hybrid") => Group::Hybrid,
            Ok("x25519") => Group::X25519,
            Ok("mlkem768") => Group::MlKem768,
            Ok(other) => panic!("unknown group {other}"),
        }
    }

    fn provider(self) -> Arc<CryptoProvider> {
        let group = match self {
            Group::Hybrid => aws_lc_rs::kx_group::X25519MLKEM768,
            Group::X25519 => aws_lc_rs::kx_group::X25519,
            Group::MlKem768 => aws_lc_rs::kx_group::MLKEM768,
        };
        Arc::new(CryptoProvider { kx_groups: vec![group], ..aws_lc_rs::default_provider() })
    }
}

/// The carrier's server settings, with another group.
pub fn server(cert: &EdgeCertificate, group: Group) -> ServerConfig {
    let same = baseline::server(cert);
    if group == Group::Hybrid {
        return same;
    }
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key.clone()));
    let mut c = ServerConfig::builder_with_provider(group.provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("the provider supports TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(cert.certificate.clone())], key)
        .expect("our own certificate");
    c.alpn_protocols.clone_from(&same.alpn_protocols);
    c.send_tls13_tickets = same.send_tls13_tickets;
    c.max_early_data_size = same.max_early_data_size;
    c
}

/// The carrier's client settings, with another group.
pub fn client(cert_hash: [u8; 32], group: Group) -> ClientConfig {
    let same = baseline::client(cert_hash);
    if group == Group::Hybrid {
        return same;
    }
    let provider = group.provider();
    let mut c = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("the provider supports TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned { hash: cert_hash, provider }))
        .with_no_client_auth();
    c.alpn_protocols.clone_from(&same.alpn_protocols);
    c.resumption = rustls::client::Resumption::disabled();
    c
}

/// Accepts the one certificate with this hash, as the carrier does.
#[derive(Debug)]
struct Pinned {
    hash: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if <[u8; 32]>::from(Sha256::digest(cert)) == self.hash {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}
