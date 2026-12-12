//! The kernel's clock: milliseconds since the timer started, read from the
//! time-stamp counter. A count of timer interrupts would miss the time a CPU
//! does not run, such as while a hypervisor runs another machine, and every
//! wait measured with it would last longer than asked.

use core::sync::atomic::{AtomicU64, Ordering};

use super::timestamp;

static START: AtomicU64 = AtomicU64::new(0);
/// Milliseconds per time-stamp count, as a fraction of 2^64; zero until
/// [`start`].
static SCALE: AtomicU64 = AtomicU64::new(0);
static LATEST: AtomicU64 = AtomicU64::new(0);

/// Starts the clock at zero, with the time-stamp counter counting
/// `per_second` a second; more than 1,000 a second, as calibration checks.
pub fn start(per_second: u64) {
    let scale = (1000u128 << 64)
        .checked_div(u128::from(per_second))
        .and_then(|scale| u64::try_from(scale).ok())
        .unwrap_or(0);
    START.store(timestamp(), Ordering::Relaxed);
    SCALE.store(scale, Ordering::Release);
}

/// Milliseconds since [`start`], or zero before it. It never goes back, even
/// where the counters of two CPUs differ slightly.
pub fn milliseconds() -> u64 {
    let scale = u128::from(SCALE.load(Ordering::Acquire));
    let counted = u128::from(timestamp().saturating_sub(START.load(Ordering::Relaxed)));
    let now = u64::try_from(counted.saturating_mul(scale) >> 64).unwrap_or(u64::MAX);
    LATEST.fetch_max(now, Ordering::Relaxed).max(now)
}
