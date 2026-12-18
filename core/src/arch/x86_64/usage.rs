//! How long each CPU was busy and idle, counted on each timer tick by the time-stamp counter,
//! less the time KVM stole from it (see [`super::steal`]).
//!
//! Attack: none, counts the time of the CPU's own timer ticks
//!
//! Size: at most 60 code lines

use core::sync::atomic::{AtomicU64, Ordering};

use adkos_kernel::cpu_time::split;

use super::gdt::MAX_CPUS;
use super::{clock, cpu, steal, timestamp};

const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;
const NANOSECONDS_PER_MILLISECOND: u64 = 1_000_000;

/// Nanoseconds per CPU.
static BUSY: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static IDLE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static CARRIED: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// The counter and the stolen nanoseconds at the CPU's last tick.
static LAST_COUNT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static LAST_STOLEN: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// The time between two ticks, for a CPU whose counter the clock cannot read.
static TICK: AtomicU64 = AtomicU64::new(0);

/// Starts counting on the boot CPU, with the timer at `hz`.
pub fn start(hz: u32) {
    let hz = u64::from(hz);
    TICK.store(
        NANOSECONDS_PER_SECOND.checked_div(hz).unwrap_or(0),
        Ordering::Relaxed,
    );
    start_this_cpu();
}

/// Starts counting on this CPU.
#[expect(
    clippy::indexing_slicing,
    reason = "`cpu` numbers CPUs below `MAX_CPUS`"
)]
pub fn start_this_cpu() {
    let cpu = cpu();
    steal::start_this_cpu();
    LAST_COUNT[cpu].store(timestamp(), Ordering::Relaxed);
    LAST_STOLEN[cpu].store(steal::stolen(), Ordering::Relaxed);
}

/// Counts the time since this CPU's last tick as `idle` or busy, the busy time less what KVM
/// stole. Without the clock's rate a tick counts one timer period, and nothing is set
/// against it: stolen time is the host's time, which ticks missed while waiting do not count.
#[expect(
    clippy::indexing_slicing,
    reason = "`cpu` numbers CPUs below `MAX_CPUS`"
)]
pub fn tick(idle: bool) {
    let cpu = cpu();
    let now = timestamp();
    let counts = now.saturating_sub(LAST_COUNT[cpu].swap(now, Ordering::Relaxed));
    let stolen = steal::stolen();
    let since = stolen.saturating_sub(LAST_STOLEN[cpu].swap(stolen, Ordering::Relaxed));
    let (elapsed, since) = match clock::nanoseconds(counts) {
        Some(elapsed) => (elapsed, since),
        None => (TICK.load(Ordering::Relaxed), 0),
    };
    let parts = split(
        elapsed,
        CARRIED[cpu].load(Ordering::Relaxed).saturating_add(since),
        idle,
    );
    CARRIED[cpu].store(parts.carried, Ordering::Relaxed);
    let own = if idle { &IDLE[cpu] } else { &BUSY[cpu] };
    own.fetch_add(parts.own, Ordering::Relaxed);
}

/// The milliseconds all CPUs were busy and idle.
pub fn usage() -> (u64, u64) {
    let total = |times: &[AtomicU64]| {
        times.iter().fold(0u64, |sum, time| {
            sum.saturating_add(time.load(Ordering::Relaxed))
        }) / NANOSECONDS_PER_MILLISECOND
    };
    (total(&BUSY), total(&IDLE))
}
