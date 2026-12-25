// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Everything between the two loopback ends: byte streams, one tunnel instance
//! per key epoch, and the drivers that run key exchanges over the carrier's
//! reliable streams and all data over its datagrams.

mod client;
mod clock;
mod edge;
mod engine;
mod link;
mod streams;

pub use client::{Event, Session, SessionConfig, Stats};
pub use clock::{boot_now, wall_offset};
pub use edge::{EdgeConfig, Intercepted, serve_link};
pub use engine::{EpochKeys, INNER_MTU, OVERHEAD, OpenError, receiver_index};
pub use link::{Closed, Link, SendFuture, Sent, read_message, write_message};
pub use streams::{Stream, StreamOptions, Streams};

/// Largest datagram the carrier has to take.
pub const MAX_DATAGRAM: usize = INNER_MTU + OVERHEAD;

/// The carrier sends datagrams before stream data. While a key exchange runs,
/// data packets leave this much room, so that its messages travel along with
/// them and a busy tunnel gets its new keys as fast as an idle one.
pub(crate) const ROOM_FOR_EXCHANGE: usize = 300;

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the operating system's random generator failed");
    b
}
