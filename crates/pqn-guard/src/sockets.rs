// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};

/// The UDP socket that systemd opened for this service, if there is one. It
/// lets the server use port 443 without any privileges of its own.
#[cfg(unix)]
pub fn inherited_udp_socket() -> Option<UdpSocket> {
    use std::os::fd::FromRawFd;
    let var = |n: &str| std::env::var(n).ok()?.parse::<u32>().ok();
    if var("LISTEN_PID")? != std::process::id() || var("LISTEN_FDS")? < 1 {
        return None;
    }
    // SAFETY: by the socket activation protocol, descriptor 3 was opened for
    // this very process, and this function is called once, at start-up.
    let s = unsafe { UdpSocket::from_raw_fd(3) };
    s.local_addr().is_ok().then_some(s)
}

#[cfg(not(unix))]
pub fn inherited_udp_socket() -> Option<UdpSocket> {
    None
}

/// Binds a TCP port that no other program can share.
#[cfg(not(windows))]
pub fn exclusive_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    use rustix::net::{AddressFamily, SocketType, bind, ipproto, listen, socket, sockopt};
    // The standard library sets SO_REUSEADDR, which is harmless on Unix for
    // listening sockets. IPv6 sockets are kept to IPv6 only.
    let family = if addr.is_ipv4() { AddressFamily::INET } else { AddressFamily::INET6 };
    let s = socket(family, SocketType::STREAM, Some(ipproto::TCP))?;
    if addr.is_ipv6() {
        sockopt::set_ipv6_v6only(&s, true)?;
    }
    sockopt::set_socket_reuseaddr(&s, true)?;
    bind(&s, &addr)?;
    listen(&s, 128)?;
    Ok(TcpListener::from(s))
}

/// On Windows a second program could otherwise share the port by asking for
/// SO_REUSEADDR.
#[cfg(windows)]
pub fn exclusive_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    use std::os::windows::io::FromRawSocket;
    use windows_sys::Win32::Networking::WinSock as ws;
    // Makes the standard library initialise Winsock.
    let _ = TcpListener::bind("127.0.0.1:0");
    let check = |r: i32| if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) };
    // SAFETY: plain Winsock calls on a socket created here; `TcpListener`
    // takes ownership at once, so it is closed on every path.
    unsafe {
        let family = if addr.is_ipv4() { ws::AF_INET } else { ws::AF_INET6 };
        let s = ws::socket(family.into(), ws::SOCK_STREAM, ws::IPPROTO_TCP);
        if s == ws::INVALID_SOCKET {
            return Err(io::Error::last_os_error());
        }
        let owned = TcpListener::from_raw_socket(s as _);
        let one = 1i32;
        check(ws::setsockopt(s, ws::SOL_SOCKET, ws::SO_EXCLUSIVEADDRUSE, (&raw const one).cast(), 4))?;
        match addr {
            SocketAddr::V4(a) => {
                let mut sa: ws::SOCKADDR_IN = std::mem::zeroed();
                sa.sin_family = ws::AF_INET;
                sa.sin_port = a.port().to_be();
                sa.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.ip().octets());
                check(ws::bind(s, (&raw const sa).cast(), size_of_val(&sa) as i32))?;
            }
            SocketAddr::V6(a) => {
                let mut sa: ws::SOCKADDR_IN6 = std::mem::zeroed();
                sa.sin6_family = ws::AF_INET6;
                sa.sin6_port = a.port().to_be();
                sa.sin6_addr.u.Byte = a.ip().octets();
                check(ws::bind(s, (&raw const sa).cast(), size_of_val(&sa) as i32))?;
            }
        }
        check(ws::listen(s, 128))?;
        Ok(owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_can_only_be_taken_once() {
        for ip in ["127.0.0.1", "::1"] {
            let Ok(a) = exclusive_listener((ip.parse::<std::net::IpAddr>().unwrap(), 0).into()) else { continue };
            let addr = a.local_addr().unwrap();
            assert!(exclusive_listener(addr).is_err());
            assert!(TcpListener::bind(addr).is_err());
        }
    }
}
