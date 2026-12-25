// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Finds out whether this network lets QUIC through at all.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;

/// Asks a QUIC server for a version that does not exist. Every QUIC server has
/// to answer that with the list of versions it knows (RFC 9000, section 6), so
/// an answer proves that UDP 443 works here. Nothing is established.
pub async fn quic_answers(addr: SocketAddr) -> bool {
    let local: SocketAddr = if addr.is_ipv4() { (Ipv4Addr::UNSPECIFIED, 0).into() } else { (Ipv6Addr::UNSPECIFIED, 0).into() };
    let mut packet = vec![0u8; 1200];
    if getrandom::fill(&mut packet[..23]).is_err() {
        return false;
    }
    packet[0] |= 0xc0;
    packet[1..5].copy_from_slice(&[0x1a, 0x2a, 0x3a, 0x4a]);
    packet[5] = 8;
    packet[14] = 8;
    let source_id = packet[15..23].to_vec();
    let Ok(socket) = UdpSocket::bind(local).await else { return false };
    if socket.connect(addr).await.is_err() {
        return false;
    }
    for _ in 0..3 {
        let _ = socket.send(&packet).await;
        let mut buf = [0u8; 1500];
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(700), socket.recv(&mut buf)).await {
            // Version zero, addressed to the connection ID we made up.
            if n >= 14 && buf[0] & 0x80 != 0 && buf[1..5] == [0; 4] && buf[5] == 8 && buf[6..14] == source_id[..] {
                return true;
            }
        }
    }
    false
}
