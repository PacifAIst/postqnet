// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

use std::fs::{File, OpenOptions};
use std::io;

use rustix::ioctl::{Setter, ioctl};
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

#[repr(C)]
struct IfReq {
    name: [u8; 16],
    flags: u16,
    rest: [u8; 22],
}

/// Creates a TUN device, in another network namespace if one is named. Each
/// read or write moves one IP packet.
pub fn open(namespace: Option<String>, name: &str) -> io::Result<File> {
    const TUNSETIFF: u32 = 0x4004_54ca;
    const IFF_TUN: u16 = 1;
    const IFF_NO_PI: u16 = 0x1000;
    let mut r = IfReq { name: [0; 16], flags: IFF_TUN | IFF_NO_PI, rest: [0; 22] };
    r.name[..name.len()].copy_from_slice(name.as_bytes());
    // Entering a namespace affects one thread only, so it gets its own.
    std::thread::spawn(move || {
        if let Some(n) = namespace {
            let ns = File::open(format!("/run/netns/{n}"))?;
            move_into_link_name_space(std::os::fd::AsFd::as_fd(&ns), Some(LinkNameSpaceType::Network))?;
        }
        let f = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
        // SAFETY: TUNSETIFF reads a `struct ifreq` of 40 bytes, which `IfReq` is.
        unsafe { ioctl(&f, Setter::<TUNSETIFF, IfReq>::new(r)) }?;
        Ok(f)
    })
    .join()
    .expect("no panic above")
}
