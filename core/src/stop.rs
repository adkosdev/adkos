//! What the kernel does when it cannot go on: after a panic or an exception of its own, it stops
//! the other CPUs, leaves the report on the screen for a few seconds and restarts the machine. In
//! test mode it stays stopped, so that a person can read the report. A run of boots in test mode
//! also restarts it, with nothing failed.
//!
//! Attack: none, runs once the kernel failed, on nothing a program gives

use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use adkos_kernel::say;

use crate::arch::{Arch, Cpu, Timer};
use crate::console::Serial;
use crate::fadt;
use crate::user::OUTPUT;

/// How long the report stays before the restart, in counts of the CPU's counter, which works
/// before the kernel's clock starts and after it fails: from 2 to 10 seconds at 5 to 1 GHz.
const REPORT_STAYS: u64 = 10_000_000_000;
/// How often the report tries the lock of the console's lines: longer than another CPU takes to
/// write one, unless the CPU that failed holds it.
const OUTPUT_TRIES: usize = 1 << 20;
const NO_CPU: usize = usize::MAX;

/// The CPU that stops the machine.
static STOPPING: AtomicUsize = AtomicUsize::new(NO_CPU);
static STAYS_STOPPED: AtomicBool = AtomicBool::new(false);

/// Keeps the machine stopped after a failure, instead of restarting it.
pub fn stay_stopped() {
    STAYS_STOPPED.store(true, Ordering::Relaxed);
}

pub fn stays_stopped() -> bool {
    STAYS_STOPPED.load(Ordering::Relaxed)
}

/// Writes why the kernel failed with `write` and stops the machine for good. The first CPU that
/// fails does it; when it fails again meanwhile, it writes nothing more and does not wait.
pub fn after(write: impl FnOnce()) -> ! {
    Arch::disable_interrupts();
    let taken = STOPPING.compare_exchange(NO_CPU, Arch::cpu(), Ordering::SeqCst, Ordering::SeqCst);
    halt_if_another_stops();
    if taken.is_ok() {
        stop_and_write(write);
    }
    if stays_stopped() {
        Arch::halt()
    }
    if taken.is_ok() {
        say!(Serial::console(), "adkos: restarting the machine");
        let start = Arch::timestamp();
        while Arch::timestamp().saturating_sub(start) < REPORT_STAYS {
            core::hint::spin_loop();
        }
    }
    Arch::restart(fadt::reset_register())
}

/// Restarts the machine, once the other CPUs stopped. A CPU that failed
/// before stops the machine instead.
pub fn restart() -> ! {
    Arch::disable_interrupts();
    let taken = STOPPING.compare_exchange(NO_CPU, Arch::cpu(), Ordering::SeqCst, Ordering::SeqCst);
    halt_if_another_stops();
    if taken.is_ok() {
        stop_and_write(|| say!(Serial::console(), "adkos: restarting the machine"));
    }
    Arch::restart(fadt::reset_register())
}

/// Stops the other CPUs between two lines of theirs, unless the CPU that failed was itself writing
/// one, and runs `write`.
fn stop_and_write(write: impl FnOnce()) {
    let _lines = (0..OUTPUT_TRIES).find_map(|_| {
        core::hint::spin_loop();
        OUTPUT.try_lock()
    });
    Arch::stop_others();
    write();
}

/// Halts this CPU when another one stops the machine, which interrupts every CPU that has started
/// to do so.
pub fn halt_if_another_stops() {
    let stopping = STOPPING.load(Ordering::SeqCst);
    if stopping != NO_CPU && stopping != Arch::cpu() {
        Arch::halt()
    }
}
