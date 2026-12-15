//! Randomness for address layout: the kernel's `ChaCha20` pool, fed by the
//! CPU's generators and counter jitter.
//!
//! Attack: none, feeds the kernel's layout pool from the CPU's own generators
//! and jitter
//!
//! Size: at most 22 code lines

use adkos_kernel::random::{Pool, Sources};

use crate::arch;
use crate::sync::SpinLock;

static LAYOUT: SpinLock<Pool> = SpinLock::new(Pool::new());

/// The CPU's sources, for the layout pool and for each process's own pool.
pub struct Cpu;

impl Sources for Cpu {
    fn seed(&mut self) -> Option<u64> {
        arch::hardware_seed()
    }

    fn random(&mut self) -> Option<u64> {
        arch::hardware_random()
    }

    fn jitter(&mut self) -> u64 {
        arch::jitter()
    }
}

/// A word for address layout, or `None` on a CPU with neither a hardware
/// generator nor a counter that jitters, where layouts must not be guessable.
pub fn layout_word() -> Option<u64> {
    LAYOUT.lock().word(&mut Cpu)
}

/// Mixes fresh CPU words and jitter into the layout pool.
pub fn refresh() {
    LAYOUT.lock().harvest(&mut Cpu);
}
