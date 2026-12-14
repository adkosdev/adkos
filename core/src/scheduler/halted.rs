//! Which CPUs halt waiting for work, one bit each in a word, so that a CPU
//! that makes a thread ready can wake one. A CPU marks itself before it
//! looks at the ready queue, and a waker reads the marks after it queued a
//! thread, so one of the two always sees the other. `scheduler.rs` picks
//! the atomics; the Loom crate (loom/) includes this same file with Loom's.

use super::{AtomicU64, Ordering};

pub fn mark(halted: &AtomicU64, cpu: usize) {
    halted.fetch_or(bit(cpu), Ordering::SeqCst);
}

pub fn clear(halted: &AtomicU64, cpu: usize) {
    halted.fetch_and(!bit(cpu), Ordering::SeqCst);
}

/// Takes the mark of a halted CPU other than `me`, so that only one waker
/// interrupts it, and gives that CPU.
pub fn claim_other(halted: &AtomicU64, me: usize) -> Option<usize> {
    let mut others = halted.load(Ordering::SeqCst) & !bit(me);
    while others != 0 {
        let cpu = others.trailing_zeros() as usize;
        if halted.fetch_and(!bit(cpu), Ordering::SeqCst) & bit(cpu) != 0 {
            return Some(cpu);
        }
        others &= !bit(cpu);
    }
    None
}

/// The bit of `cpu`, or none for a CPU numbered past the word.
fn bit(cpu: usize) -> u64 {
    u32::try_from(cpu)
        .ok()
        .and_then(|cpu| 1_u64.checked_shl(cpu))
        .unwrap_or(0)
}
