// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Decides when tunnel keys start, overlap and end. No I/O, no clock and no
//! key material: callers pass the time in and carry out the returned actions,
//! so tests can replay any order of events.
//!
//! Only the client starts a rotation, so two rotations can never cross. The
//! edge keeps its current epoch until the first valid packet under the new one
//! arrives, so a lost message can delay a rotation but not split the two ends.

mod client;
mod server;

pub use client::{Act, Client, Phase};
pub use server::{EdgeAct, Key, Offer, Server};

use std::time::Duration;

/// Every time limit of the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// A rotation starts at a uniformly random age in this range.
    pub rekey: (Duration, Duration),
    /// Nothing is sent under a key older than this.
    pub send_max: Duration,
    /// Keys are erased at this age whatever happens.
    pub hard_stop: Duration,
    /// How long the previous epoch can still receive after a switch.
    pub grace: Duration,
    /// Pauses before exchange attempts 2, 3 and later, each ±25 %.
    pub retry: [Duration; 3],
    /// Interval of confirm packets until the edge answers under the new epoch.
    pub confirm_every: Duration,
    /// How long epoch 0 may stay unanswered before data packets count as lost.
    pub confirm_first: Duration,
    /// Time allowed from connecting to the end of the first exchange.
    pub boot: Duration,
    /// A session without data for this long is closed.
    pub idle: Duration,
    /// Most packets one key may protect in one direction.
    pub packet_cap: u64,
}

impl Default for Timing {
    fn default() -> Self {
        let s = Duration::from_secs;
        Self {
            rekey: (s(95), s(110)),
            send_max: s(120),
            hard_stop: s(150),
            grace: s(30),
            retry: [s(1), s(2), s(4)],
            confirm_every: Duration::from_millis(100),
            confirm_first: s(3),
            boot: s(10),
            idle: s(300),
            packet_cap: 1 << 32,
        }
    }
}

impl Timing {
    /// The epoch limits divided by `n`, for tests and benchmarks. Network
    /// waits (retry, confirm, boot) stay as they are, because round trips do
    /// not get shorter.
    pub fn faster(n: u32) -> Self {
        let d = Self::default();
        Self { rekey: (d.rekey.0 / n, d.rekey.1 / n), send_max: d.send_max / n, hard_stop: d.hard_stop / n, grace: d.grace / n, ..d }
    }
}

/// A key set that can still receive but no longer sends.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Old {
    pub epoch: u64,
    pub erase_at: Duration,
}

/// SplitMix64. Only spreads timing; nothing secret depends on it.
#[derive(Clone, Debug)]
pub(crate) struct Jitter(pub u64);

impl Jitter {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn between(&mut self, a: Duration, b: Duration) -> Duration {
        let span = b.saturating_sub(a).as_micros() as u64;
        a + Duration::from_micros(self.next() % (span + 1))
    }

    /// `d` ±25 %.
    pub fn around(&mut self, d: Duration) -> Duration {
        self.between(d * 3 / 4, d * 5 / 4)
    }
}
