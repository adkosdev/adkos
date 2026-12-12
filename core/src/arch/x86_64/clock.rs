//! The kernel's clock: milliseconds since the timer started, read from the
//! time-stamp counter. A count of timer interrupts would miss the time a CPU
//! does not run, such as while a hypervisor runs another machine, and every
//! wait measured with it would last longer than asked.

use core::sync::atomic::{AtomicU64, Ordering};

use core::arch::x86_64::__cpuid;

use super::{HYPERVISOR, timestamp};

const EXTENDED: u32 = 0x8000_0000;
const POWER_LEAF: u32 = EXTENDED + 7;
/// CPUID `0x8000_0007` EDX: the counter keeps its rate in every power
/// state.
const INVARIANT: u32 = 1 << 8;

static START: AtomicU64 = AtomicU64::new(0);
/// Milliseconds per time-stamp count, as a fraction of 2^64; zero until
/// [`start`].
static SCALE: AtomicU64 = AtomicU64::new(0);
static LATEST: AtomicU64 = AtomicU64::new(0);

/// Starts the clock at zero, with the time-stamp counter counting
/// `per_second` a second, at least a million, as calibration checks.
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

/// Whether the time-stamp counter keeps its rate: the CPU says it is
/// invariant, or a hypervisor runs the machine and keeps the counter
/// steady itself (QEMU hides the flag from machines it may migrate). A CPU
/// without it, older than the hardware target, may slow the counter in
/// power states, and the clock with it.
pub fn steady() -> bool {
    let invariant = __cpuid(EXTENDED).eax >= POWER_LEAF && __cpuid(POWER_LEAF).edx & INVARIANT != 0;
    invariant || __cpuid(1).ecx & HYPERVISOR != 0
}
