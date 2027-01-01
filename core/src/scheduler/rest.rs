//! When an idle CPU stops its periodic tick. A CPU rests once it was idle from one tick to the
//! next, so a short wait for work costs nothing more, and ticks again as soon as it runs a thread.
//! The boot CPU ends the timed waits: it rests until the next of them, and a CPU that adds a
//! sooner one interrupts it.
//!
//! Attack: none, orders the kernel's own timers

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::{QUEUE, expire, idle, run_if_idle};
use crate::arch::{Arch, Cpu, MAX_CPUS, Timer};
use crate::pc::MILLISECONDS_PER_TICK;

/// The CPU that ends the timed waits.
pub const TIMEKEEPER: usize = 0;
/// The longest rest, in milliseconds, so that no count of the time a CPU rested overflows.
const LONGEST: u64 = 60_000;
/// The timer and the clock agree within a hundredth: a rest that ends this part of it early, and
/// goes on for what is left, never ends a wait later than a tick would.
const EARLY: u64 = 64;

static ALLOWED: AtomicBool = AtomicBool::new(false);
/// When the resting timekeeper wakes to end a wait, or zero while it ticks; set under the
/// queue's lock.
static DUE: AtomicU64 = AtomicU64::new(0);

/// What a CPU notes for itself, with interrupts disabled. Aligned so that no two CPUs write one
/// cache line.
#[repr(align(64))]
struct Notes {
    /// It ran a thread since its last tick.
    ran: AtomicBool,
    /// Its periodic tick is stopped.
    resting: AtomicBool,
    /// Its tick started again and has not come yet.
    restarted: AtomicBool,
}

static NOTES: [Notes; MAX_CPUS] = [const {
    Notes {
        ran: AtomicBool::new(false),
        resting: AtomicBool::new(false),
        restarted: AtomicBool::new(false),
    }
}; MAX_CPUS];

#[expect(
    clippy::indexing_slicing,
    reason = "`Arch::cpu` numbers CPUs below `MAX_CPUS`"
)]
fn notes() -> &'static Notes {
    &NOTES[Arch::cpu()]
}

/// Lets idle CPUs rest from now on, if the clock runs without their ticks. Boot code that counts
/// ticks runs before.
pub fn allow() {
    ALLOWED.store(Arch::milliseconds().is_some(), Ordering::Relaxed);
}

/// Called as a tick begins: whether this CPU was idle since the one before.
pub fn was_idle() -> bool {
    let notes = notes();
    notes.restarted.store(false, Ordering::Relaxed);
    !notes.ran.swap(false, Ordering::Relaxed) && idle()
}

/// Rests this CPU, or goes on resting, unless it ran a thread since [`was_idle`]. Call it on a
/// CPU that was.
pub fn rest() {
    let notes = notes();
    if !ALLOWED.load(Ordering::Relaxed) || notes.ran.load(Ordering::Relaxed) {
        return;
    }
    notes.resting.store(true, Ordering::Relaxed);
    let now = crate::clock();
    let longest = now.saturating_add(LONGEST);
    let until = if Arch::cpu() == TIMEKEEPER {
        let queue = QUEUE.lock();
        let deadlines = queue.blocked.values().map(|&(_, deadline)| deadline);
        let until = deadlines.fold(longest, u64::min);
        DUE.store(until, Ordering::Relaxed);
        until
    } else {
        longest
    };
    let ticks = until.saturating_sub(now).div_ceil(MILLISECONDS_PER_TICK);
    Arch::rest(ticks.saturating_sub(ticks / EARLY).max(1));
}

/// Called on a CPU that another interrupted, to run a ready thread if it is idle. A resting
/// timekeeper ends the waits that are due first, so that many interrupts cannot put them off.
pub fn interrupted() {
    let resting = || notes().resting.load(Ordering::Relaxed);
    if resting() && Arch::cpu() == TIMEKEEPER {
        expire(crate::clock());
    }
    run_if_idle();
    if resting() && idle() {
        rest();
    }
}

/// Called as this CPU leaves its idle thread to run another.
pub fn end() {
    let notes = notes();
    notes.ran.store(true, Ordering::Relaxed);
    if notes.resting.swap(false, Ordering::Relaxed) {
        notes.restarted.store(true, Ordering::Relaxed);
        Arch::tick_again();
        if Arch::cpu() == TIMEKEEPER {
            DUE.store(0, Ordering::Relaxed);
        }
    }
}

/// Called as this CPU goes back to its idle thread. The first tick after a rest comes a whole
/// period after the work began, so work that ends sooner is counted here.
pub fn no_work() {
    if notes().restarted.swap(false, Ordering::Relaxed) {
        Arch::count_busy();
    }
}

/// Whether the timekeeper rests past `deadline`, that of a wait just added. Call it under the
/// queue's lock.
pub fn misses(deadline: u64) -> bool {
    deadline < DUE.load(Ordering::Relaxed)
}
