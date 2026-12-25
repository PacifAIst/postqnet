// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! A network link between two namespaces. Every candidate goes through the
//! same one: half of the round-trip time in each direction, random loss, a
//! rate limit, and a queue of 50 ms in front of it that drops what is too much.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::tun;

const QUEUE: Duration = Duration::from_millis(50);

struct Rng(u64);

impl Rng {
    fn unit(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }
}

fn direction(mut from: File, mut to: File, delay: Duration, loss: f64, rate_mbit: f64, seed: u64) {
    let (tx, rx) = mpsc::channel::<(Instant, Vec<u8>)>();
    std::thread::spawn(move || {
        let _ = rustix::thread::set_current_timer_slack(std::num::NonZeroU64::new(1000));
        for (at, p) in rx {
            let now = Instant::now();
            if at > now {
                std::thread::sleep(at - now);
            }
            let _ = to.write(&p);
        }
    });
    let mut rng = Rng(seed);
    let mut free = Instant::now();
    let mut buf = [0u8; 2048];
    while let Ok(n) = from.read(&mut buf) {
        let now = Instant::now();
        let start = free.max(now);
        if start - now > QUEUE {
            continue;
        }
        free = start + Duration::from_secs_f64(n as f64 * 8.0 / (rate_mbit * 1e6));
        if rng.unit() * 100.0 < loss {
            continue;
        }
        let _ = tx.send((free + delay, buf[..n].to_vec()));
    }
}

/// `seed` picks which packets are lost. Repetitions need different ones, or
/// they would all see the same network.
pub fn run(left: &str, right: &str, rtt_ms: f64, loss: f64, rate_mbit: f64, seed: u64) {
    let a = tun::open(Some(left.into()), "bench0").expect("TUN on the left");
    let b = tun::open(Some(right.into()), "bench0").expect("TUN on the right");
    let delay = Duration::from_secs_f64(rtt_ms / 2000.0);
    println!("ready");
    let (a2, b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
    std::thread::spawn(move || direction(a, b2, delay, loss, rate_mbit, 2 * seed));
    direction(b, a2, delay, loss, rate_mbit, 2 * seed + 1);
}

/// Sends every packet back. Together with `ping` this measures the link itself.
pub fn echo(at: SocketAddr) {
    let s = UdpSocket::bind(at).unwrap();
    println!("ready");
    let mut buf = [0u8; 2048];
    loop {
        if let Ok((n, from)) = s.recv_from(&mut buf) {
            let _ = s.send_to(&buf[..n], from);
        }
    }
}

/// Sends `n` numbered packets of 200 bytes and prints the round trips, in
/// milliseconds, of those that came back.
pub fn ping(to: SocketAddr, n: usize, gap: Duration) {
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect(to).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let (r, start) = (s.try_clone().unwrap(), Instant::now());
    let back = std::thread::spawn(move || {
        let (mut ms, mut buf) = (Vec::with_capacity(n), [0u8; 2048]);
        while ms.len() < n {
            let Ok(k) = r.recv(&mut buf) else { break };
            let now = start.elapsed().as_nanos() as u64;
            if k == 200 {
                ms.push((now - u64::from_le_bytes(buf[..8].try_into().unwrap())) as f64 / 1e6);
            }
        }
        ms
    });
    let mut packet = [0u8; 200];
    for i in 0..n as u32 {
        std::thread::sleep((start + gap * i).saturating_duration_since(Instant::now()));
        packet[..8].copy_from_slice(&(start.elapsed().as_nanos() as u64).to_le_bytes());
        s.send(&packet).unwrap();
    }
    println!("{}", serde_json::json!({ "ms": back.join().unwrap() }));
}
