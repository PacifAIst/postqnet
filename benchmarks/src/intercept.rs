// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! For the browser tests of E103 only: a middlebox whose certificate the
//! browser was made to accept (by a changed key file). It ends the outer
//! connection with its own certificate, opens another to the real edge, and
//! forwards every stream and datagram unchanged. It cannot read or change
//! what it forwards; the exchange notices it anyway.

use std::net::{SocketAddr, UdpSocket};

use pqn_carrier::{EdgeCertificate, Listener, connect, establish};
use pqn_proto::EDGE_PATH;
use pqn_tunnel::{Link, Sent};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect();
    v.try_into().expect("32 bytes")
}

pub fn run(listen: SocketAddr, to: SocketAddr, hash: &str) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async move {
        let cert = EdgeCertificate::generate();
        let listener = Listener::new(UdpSocket::bind(listen).unwrap(), &cert).unwrap();
        let hash = unhex(hash);
        println!("{{\"addr\":\"{}\",\"hash\":\"{}\"}}", listener.local_addr().unwrap(), hex(&cert.hash()));
        loop {
            let incoming = listener.accept().await;
            tokio::spawn(async move {
                let Some(a) = establish(incoming).await else { return };
                let Ok(b) = connect(to, hash, EDGE_PATH, std::time::Duration::from_secs(4)).await else { return };
                let (a2, b2) = (a.clone(), b.clone());
                tokio::spawn(async move {
                    while let Ok(d) = b2.recv().await {
                        if let Sent::Wait(f) = a2.send(d) {
                            let _ = f.await;
                        }
                    }
                });
                loop {
                    tokio::select! {
                        Ok(mut s) = a.accept() => {
                            let Ok(mut up) = b.open().await else { break };
                            tokio::spawn(async move { let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await; });
                        }
                        Ok(d) = a.recv() => { let _ = b.send(d); }
                        else => break,
                    }
                }
            });
        }
    });
}
