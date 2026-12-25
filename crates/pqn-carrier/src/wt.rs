// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use pqn_proto::{Code, EDGE_PATH, tags};
use pqn_tunnel::{Closed, Link, MAX_DATAGRAM, Sent};
use quinn::{AckFrequencyConfig, IdleTimeout, TransportConfig, VarInt};
use rustls::crypto::CryptoProvider;
use wtransport::endpoint::{IncomingSession, endpoint_side};
use wtransport::error::{ConnectingError, ConnectionError};
use wtransport::stream::BiStream;
use wtransport::{ClientConfig, Connection, Endpoint, ServerConfig};

use crate::tls::{EdgeCertificate, PinnedCertificate, carrier_client, carrier_server, post_quantum_provider};

/// Datagrams that may wait for the congestion window. Small on purpose: this
/// is delay for everything queued behind it.
const SEND_BUFFER: usize = 96 * 1024;
const RECEIVE_BUFFER: usize = 4 * 1024 * 1024;

fn transport(client: bool) -> TransportConfig {
    let mut t = TransportConfig::default();
    t.max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(30_000))));
    if client {
        t.keep_alive_interval(Some(Duration::from_secs(10)));
    }
    if client {
        // Only the client opens streams: every exchange, every rotation and
        // every inner connection starts here. The edge gets no credit for a
        // stream of its own, so it cannot start one, whatever its code says.
        // Three one-way streams are what HTTP/3 itself needs (control and the
        // two QPACK streams).
        t.max_concurrent_bidi_streams(VarInt::from_u32(0));
        t.max_concurrent_uni_streams(VarInt::from_u32(3));
    } else {
        t.max_concurrent_bidi_streams(VarInt::from_u32(8));
        t.max_concurrent_uni_streams(VarInt::from_u32(8));
    }
    t.datagram_send_buffer_size(SEND_BUFFER);
    t.datagram_receive_buffer_size(Some(RECEIVE_BUFFER));
    // Every tenth packet is enough: the streams inside have their own
    // acknowledgements, and each of these costs a packet.
    let mut acks = AckFrequencyConfig::default();
    acks.ack_eliciting_threshold(VarInt::from_u32(10));
    t.ack_frequency_config(Some(acks));
    // Every packet fits QUIC's 1,200-byte minimum, so there is nothing to
    // discover, and no probe packets for an observer to recognise.
    t.mtu_discovery_config(None);
    t
}

/// A WebTransport session as a carrier for the tunnel.
#[derive(Clone)]
pub struct WtLink {
    conn: Connection,
    /// The quarter stream ID that starts every WebTransport datagram.
    prefix: Bytes,
    exporter: [u8; 32],
    /// The certificate hash this client accepted; none on the edge.
    pinned: Option<[u8; 32]>,
}

fn quarter_id(session: u64) -> Bytes {
    let mut b = BytesMut::new();
    match session / 4 {
        q @ 0..=0x3f => b.put_u8(q as u8),
        q @ 0x40..=0x3fff => b.put_u16(0x4000 | q as u16),
        q => b.put_u64(0xc000_0000_0000_0000 | q),
    }
    b.freeze()
}

impl WtLink {
    fn new(conn: Connection, pinned: Option<[u8; 32]>) -> Result<Self, Code> {
        let mut exporter = [0u8; 32];
        conn.export_keying_material(&mut exporter, tags::D11_OUTER_BINDING.as_bytes(), b"").map_err(|_| Code::OuterIntercepted)?;
        if conn.max_datagram_size().is_none_or(|m| m < MAX_DATAGRAM) {
            return Err(Code::WebTransportStripped);
        }
        Ok(Self { prefix: quarter_id(conn.session_id().into_u64()), conn, exporter, pinned })
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.conn.remote_address()
    }
}

/// The reason in a close frame. Codes travel as application error codes.
fn reason(e: &ConnectionError) -> Option<Code> {
    match e {
        ConnectionError::ApplicationClosed(c) => u16::try_from(c.code().into_inner()).ok().and_then(Code::from_number),
        _ => None,
    }
}

fn closed(e: ConnectionError) -> Closed {
    Closed(reason(&e))
}

impl Link for WtLink {
    type Stream = BiStream;

    fn send(&self, d: Bytes) -> Sent {
        let mut b = BytesMut::with_capacity(self.prefix.len() + d.len());
        b.extend_from_slice(&self.prefix);
        b.extend_from_slice(&d);
        let (b, q) = (b.freeze(), self.conn.quic_connection());
        let gone = {
            let q = q.clone();
            move || Closed(q.close_reason().and_then(|r| reason(&r.into())))
        };
        if q.datagram_send_buffer_space() >= b.len() {
            return if q.send_datagram(b).is_ok() { Sent::Done } else { Sent::Closed(gone()) };
        }
        let q = q.clone();
        Sent::Wait(Box::pin(async move { q.send_datagram_wait(b).await.map_err(|_| gone()) }))
    }

    async fn recv(&self) -> Result<Bytes, Closed> {
        self.conn.receive_datagram().await.map(|d| d.payload()).map_err(closed)
    }

    async fn open(&self) -> Result<BiStream, Closed> {
        let opening = self.conn.open_bi().await.map_err(closed)?;
        Ok(opening.await.map_err(|_| Closed(None))?.into())
    }

    async fn accept(&self) -> Result<BiStream, Closed> {
        Ok(self.conn.accept_bi().await.map_err(closed)?.into())
    }

    fn exporter(&self) -> [u8; 32] {
        self.exporter
    }

    fn peer(&self) -> Option<SocketAddr> {
        Some(self.conn.remote_address())
    }

    fn pinned(&self) -> Option<[u8; 32]> {
        self.pinned
    }

    fn close(&self, code: Option<Code>) {
        self.conn.close(wtransport::VarInt::from_u32(code.map_or(0, |c| c.number().into())), b"");
    }

    fn rtt(&self) -> Duration {
        self.conn.rtt()
    }
}

/// Connects to an edge whose certificate has this hash. `Unreachable` covers
/// every kind of silence; the caller finds out whether the network blocks UDP.
/// `UdpBlocked` means that this PC did not even open a socket for it.
pub async fn connect(addr: SocketAddr, cert_hash: [u8; 32], path: &str, limit: Duration) -> Result<WtLink, Code> {
    let verifier = PinnedCertificate::new(cert_hash);
    let local: SocketAddr = if addr.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let config = ClientConfig::builder()
        .with_bind_address(local)
        .with_custom_tls_and_transport(carrier_client(verifier.clone()), transport(true))
        .build();
    let endpoint = Endpoint::client(config).map_err(|_| Code::UdpBlocked)?;
    let attempt = endpoint.connect(format!("https://{addr}{path}"));
    let result = tokio::time::timeout(limit, attempt).await;
    let e = match result {
        Ok(Ok(conn)) => return WtLink::new(conn, Some(cert_hash)),
        Ok(Err(e)) => e,
        // TLS finished but the session never came up.
        Err(_) if verifier.proven.load(Relaxed) => return Err(Code::WebTransportStripped),
        Err(_) => return Err(Code::Unreachable),
    };
    if verifier.mismatch.load(Relaxed) {
        return Err(Code::OuterCertUntrusted);
    }
    Err(match &e {
        ConnectingError::ConnectionError(c) if reason(c).is_some() => reason(c).unwrap_or(Code::Unreachable),
        // Alert 40, handshake_failure: no common group. The crate hides the
        // number, so it is read from the text; a test covers this.
        ConnectingError::ConnectionError(ConnectionError::ConnectionClosed(c)) if c.to_string().contains("error 40") => {
            Code::OuterPqRefused
        }
        ConnectingError::ConnectionError(ConnectionError::ConnectionClosed(c)) if c.to_string().contains("refused") => Code::EdgeBusy,
        _ if verifier.proven.load(Relaxed) => Code::WebTransportStripped,
        ConnectingError::ConnectionError(ConnectionError::QuicProto(_)) => Code::OuterPqRefused,
        _ => Code::Unreachable,
    })
}

/// The edge's UDP socket.
pub struct Listener {
    endpoint: Endpoint<endpoint_side::Server>,
}

impl Listener {
    pub fn new(socket: UdpSocket, cert: &EdgeCertificate) -> io::Result<Self> {
        Self::with_provider(socket, cert, post_quantum_provider())
    }

    /// Tests use this to play a server that lacks post-quantum support.
    #[doc(hidden)]
    pub fn with_provider(socket: UdpSocket, cert: &EdgeCertificate, provider: Arc<CryptoProvider>) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let tls = carrier_server(cert, provider).map_err(io::Error::other)?;
        let config = ServerConfig::builder().with_bind_socket(socket).with_custom_tls_and_transport(tls, transport(false)).build();
        Ok(Self { endpoint: Endpoint::server(config)? })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn open_connections(&self) -> usize {
        self.endpoint.open_connections()
    }

    pub async fn accept(&self) -> IncomingSession {
        self.endpoint.accept().await
    }

    pub fn close(&self) {
        self.endpoint.close(wtransport::VarInt::from_u32(0), b"");
    }

    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }
}

/// Finishes the TLS and WebTransport handshakes of one client.
pub async fn establish(incoming: IncomingSession) -> Option<WtLink> {
    let request = tokio::time::timeout(Duration::from_secs(10), incoming).await.ok()?.ok()?;
    if request.path() != EDGE_PATH {
        request.not_found().await;
        return None;
    }
    WtLink::new(request.accept().await.ok()?, None).ok()
}
