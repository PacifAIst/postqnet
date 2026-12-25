// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

use pqn_proto::Code;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use wtransport::tls::WEBTRANSPORT_ALPN;

/// TLS 1.3 with X25519MLKEM768 (0x11ec) as the only group on offer. A peer or
/// middlebox that wants a classical exchange gets a failed handshake.
pub fn post_quantum_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768], ..aws_lc_rs::default_provider() })
}

/// The edge's self-signed certificate. Clients accept it by its hash.
pub struct EdgeCertificate {
    pub certificate: Vec<u8>,
    pub key: Vec<u8>,
}

impl EdgeCertificate {
    pub fn generate() -> Self {
        // The name says nothing about the site. Clients connect by address, so
        // no server name crosses the network either.
        let id = wtransport::Identity::self_signed_builder()
            .subject_alt_names(["edge.invalid"])
            .from_now_utc()
            .validity_days(3650)
            .build()
            .expect("a fixed name is valid");
        Self { certificate: id.certificate_chain().as_slice()[0].der().to_vec(), key: id.private_key().secret_der().to_vec() }
    }

    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(&self.certificate).into()
    }
}

#[derive(Debug)]
pub(crate) struct PinnedCertificate {
    hash: [u8; 32],
    provider: Arc<CryptoProvider>,
    pub mismatch: AtomicBool,
    pub proven: AtomicBool,
}

impl PinnedCertificate {
    pub fn new(hash: [u8; 32]) -> Arc<Self> {
        Arc::new(Self { hash, provider: post_quantum_provider(), mismatch: AtomicBool::new(false), proven: AtomicBool::new(false) })
    }
}

impl ServerCertVerifier for PinnedCertificate {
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
            self.mismatch.store(true, Relaxed);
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
        let r = verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)?;
        self.proven.store(true, Relaxed);
        Ok(r)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn tls13(provider: Arc<CryptoProvider>) -> rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier> {
    ClientConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).expect("the provider supports TLS 1.3")
}

pub(crate) fn carrier_client(verifier: Arc<PinnedCertificate>) -> ClientConfig {
    let mut c = tls13(post_quantum_provider()).dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth();
    c.alpn_protocols = vec![WEBTRANSPORT_ALPN.to_vec()];
    // No tickets and no early data: every connection does a full handshake.
    c.resumption = rustls::client::Resumption::disabled();
    c
}

pub(crate) fn carrier_server(cert: &EdgeCertificate, provider: Arc<CryptoProvider>) -> Result<ServerConfig, Code> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key.clone()));
    let mut c = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .and_then(|b| b.with_no_client_auth().with_single_cert(vec![CertificateDer::from(cert.certificate.clone())], key))
        .map_err(|_| Code::StoreFailed)?;
    c.alpn_protocols = vec![WEBTRANSPORT_ALPN.to_vec()];
    c.send_tls13_tickets = 0;
    c.max_early_data_size = 0;
    Ok(c)
}

/// For the key file: the bundled Mozilla roots only. The operating system's
/// store is ignored on purpose, so an installed company or antivirus root
/// causes a visible failure instead of a silent interception.
pub(crate) fn web_client(extra: &[CertificateDer<'static>]) -> ClientConfig {
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    for c in extra {
        let _ = roots.add(c.clone());
    }
    let mut c = tls13(post_quantum_provider()).with_root_certificates(roots).with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    c.resumption = rustls::client::Resumption::disabled();
    c
}
