//! The kernel's clock: milliseconds since it started, read from the time-stamp counter. A count
//! of timer interrupts misses the time a CPU does not run, such as while a hypervisor runs other
//! work, and every wait measured with it lasts longer than asked.
//!
//! Each CPU reads its own counter against the boot CPU's start: a CPU whose counter runs ahead
//! moves the clock forward by the gap (see Known debt).
//!
//! Attack: none, reads the CPU's own counter at a rate the CPU reported or the loader measured;
//! nothing outside the kernel reaches it

use core::arch::x86_64::__cpuid;
use core::sync::atomic::{AtomicU64, Ordering};

use adkos_kernel::clock::Scale;

use super::{HYPERVISOR, timestamp};

const POWER_LEAF: u32 = 0x8000_0007;
/// CPUID `0x8000_0007` EDX: the counter keeps its rate in every power state.
const INVARIANT: u32 = 1 << 8;

static START: AtomicU64 = AtomicU64::new(0);
/// [`Scale::get`]; zero until [`start`].
static SCALE: AtomicU64 = AtomicU64::new(0);
static LATEST: AtomicU64 = AtomicU64::new(0);

/// Starts the clock at zero with the counter at `per_second`, the rate the kernel chose, or
/// says why the counter cannot keep the time.
pub fn start(per_second: Option<u64>) -> Result<(), &'static str> {
    let per_second = per_second.ok_or("no counter rate")?;
    let scale = Scale::new(per_second).ok_or("the counter rate is implausible")?;
    if !steady() {
        return Err("this cpu's counter can change its rate");
    }
    START.store(timestamp(), Ordering::Relaxed);
    SCALE.store(scale.get(), Ordering::Release);
    Ok(())
}

/// Milliseconds since [`start`], or `None` before it. It never goes back: a CPU whose counter
/// is behind reads the latest time another CPU saw until its own counter passes it.
pub fn milliseconds() -> Option<u64> {
    let scale = SCALE.load(Ordering::Acquire);
    if scale == 0 {
        return None;
    }
    let counts = timestamp().saturating_sub(START.load(Ordering::Relaxed));
    let now = Scale::milliseconds(scale, counts);
    let latest = LATEST.load(Ordering::Relaxed);
    if now <= latest {
        return Some(latest);
    }
    Some(LATEST.fetch_max(now, Ordering::Relaxed).max(now))
}

/// The milliseconds from the reading `start` of the counter to `end`, or `None` before [`start`].
pub fn milliseconds_between(start: u64, end: u64) -> Option<u64> {
    let scale = SCALE.load(Ordering::Acquire);
    (scale != 0).then(|| Scale::milliseconds(scale, end.saturating_sub(start)))
}

/// The nanoseconds `counts` counts of the counter make, or `None` before [`start`]; meant for
/// short spans, as the time between two timer ticks or a rest of a minute.
pub fn nanoseconds(counts: u64) -> Option<u64> {
    let scale = SCALE.load(Ordering::Acquire);
    (scale != 0).then(|| Scale::milliseconds(scale, counts.saturating_mul(1_000_000)))
}

/// Whether the counter keeps its rate: the CPU says it is invariant, or a hypervisor runs the
/// machine and keeps the counter steady itself (QEMU hides the flag from machines it may
/// migrate).
pub fn steady() -> bool {
    let invariant =
        __cpuid(0x8000_0000).eax >= POWER_LEAF && __cpuid(POWER_LEAF).edx & INVARIANT != 0;
    invariant || __cpuid(1).ecx & HYPERVISOR != 0
}
