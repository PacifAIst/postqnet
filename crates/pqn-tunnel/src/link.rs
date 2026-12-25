// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! What the session drivers need from a carrier. The shipped carrier is
//! WebTransport; the benchmarks add plain UDP for comparison.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use pqn_proto::{Code, MAX_MESSAGE};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The connection is gone. The reason is what the other end gave, if any. It
/// is authenticated by the outer connection only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed(pub Option<Code>);

/// Completes when a datagram that had to wait has left.
pub type SendFuture = Pin<Box<dyn Future<Output = Result<(), Closed>> + Send>>;

pub enum Sent {
    Done,
    /// No room yet. The datagram leaves when this completes.
    Wait(SendFuture),
    Closed(Closed),
}

pub trait Link: Clone + Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static;

    fn send(&self, d: Bytes) -> Sent;
    /// Must be safe to cancel.
    fn recv(&self) -> impl Future<Output = Result<Bytes, Closed>> + Send;
    fn open(&self) -> impl Future<Output = Result<Self::Stream, Closed>> + Send;
    /// Must be safe to cancel.
    fn accept(&self) -> impl Future<Output = Result<Self::Stream, Closed>> + Send;
    /// 32 bytes that are equal at both ends only if they share one outer
    /// connection.
    fn exporter(&self) -> [u8; 32];
    /// The other end's address, as this end sees it. The edge reports it to a
    /// client that was intercepted.
    fn peer(&self) -> Option<SocketAddr> {
        None
    }
    /// The certificate hash this end accepted, on the dialling side.
    fn pinned(&self) -> Option<[u8; 32]> {
        None
    }
    fn close(&self, code: Option<Code>);
    fn rtt(&self) -> Duration;
}

/// Writes one message with a two-byte length.
pub async fn write_message(s: &mut (impl AsyncWrite + Unpin), m: &[u8]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(2 + m.len());
    out.extend_from_slice(&(m.len() as u16).to_be_bytes());
    out.extend_from_slice(m);
    s.write_all(&out).await?;
    s.flush().await
}

pub async fn read_message(s: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let len = s.read_u16().await? as usize;
    if len > MAX_MESSAGE {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut m = vec![0u8; len];
    s.read_exact(&mut m).await?;
    Ok(m)
}
