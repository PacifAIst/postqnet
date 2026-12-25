// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Key ages must include time spent asleep. A laptop that sleeps for an hour
//! has to wake up with expired keys.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Time since boot, including suspend.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn boot_now() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// On Windows the standard clock is the performance counter, which keeps
/// running during sleep.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn boot_now() -> Duration {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    // One day of headroom, so that callers can subtract safely.
    START.get_or_init(Instant::now).elapsed() + Duration::from_secs(86_400)
}

/// Wall-clock time minus boot time. A jump means the clock was set or, on a
/// server, that a memory snapshot was restored and packet counters might
/// repeat.
pub fn wall_offset() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().saturating_sub(boot_now())
}
