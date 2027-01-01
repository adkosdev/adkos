//! When an idle CPU stops its periodic tick. A CPU rests once it was idle from one tick to the
//! next, so a short wait for work costs nothing more, and ticks again as soon as it runs a thread.
//! The boot CPU ends the timed waits: it rests until the next of them, and a CPU that adds a
//! sooner one interrupts it.
//!
//! Attack: none, orders the kernel's own timers

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::{PerCpu, QUEUE, idle, this_cpu};
use crate::arch::{Arch, Cpu, Timer};
use crate::pc::MILLISECONDS_PER_TICK;

/// The CPU that ends the timed waits.
pub const TIMEKEEPER: usize = 0;
/// The longest rest, in milliseconds, so that no count of the time a CPU rested overflows.
const LONGEST: u64 = 60_000;

static ALLOWED: AtomicBool = AtomicBool::new(false);
/// When the resting timekeeper wakes to end a wait, or zero while it ticks; set under the
/// queue's lock.
static DUE: AtomicU64 = AtomicU64::new(0);

/// Lets idle CPUs rest from now on, if the clock runs without their ticks. Boot code that counts
/// ticks runs before.
pub fn allow() {
    ALLOWED.store(Arch::milliseconds().is_some(), Ordering::Relaxed);
}

/// Called at the end of each tick: rests this CPU, or goes on resting, if it ran no thread since
/// the tick before.
pub fn after_tick() {
    if !idle() || !ALLOWED.load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: interrupts are disabled and only this CPU touches its entry.
    let cpu = unsafe { &mut *this_cpu() };
    if core::mem::take(&mut cpu.ran) {
        return;
    }
    cpu.resting = true;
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
    Arch::rest(ticks.max(1));
}

/// Called on a CPU that another interrupted: a resting one takes a sooner wait into account.
pub fn interrupted() {
    // SAFETY: interrupts are disabled and only this CPU touches its entry.
    if unsafe { (*this_cpu()).resting } {
        after_tick();
    }
}

/// Called as `cpu`, this one, leaves its idle thread to run another.
pub fn end(cpu: &mut PerCpu) {
    cpu.ran = true;
    if core::mem::take(&mut cpu.resting) {
        Arch::tick_again();
        if Arch::cpu() == TIMEKEEPER {
            DUE.store(0, Ordering::Relaxed);
        }
    }
}

/// Whether the timekeeper rests past `deadline`, that of a wait just added. Call it under the
/// queue's lock.
pub fn misses(deadline: u64) -> bool {
    deadline < DUE.load(Ordering::Relaxed)
}
