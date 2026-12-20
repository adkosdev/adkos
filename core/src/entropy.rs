//! Randomness for address layout: the kernel's `ChaCha20` pool, fed by the
//! CPU's generators and counter jitter.
//!
//! Attack: none, feeds the kernel's layout pool from the CPU's own generators
//! and jitter

use adkos_kernel::random::{Pool, Sources};

use crate::arch::{Arch, Entropy};
use crate::sync::SpinLock;

static LAYOUT: SpinLock<Pool> = SpinLock::new(Pool::new());

/// The CPU's sources, for the layout pool and for each process's own pool:
/// the architecture's [`Entropy`] behind the `kernel` crate's [`Sources`],
/// the seam its host tests use.
pub struct Cpu;

impl Sources for Cpu {
    fn seed(&mut self) -> Option<u64> {
        Arch::seed()
    }

    fn random(&mut self) -> Option<u64> {
        Arch::random()
    }

    fn jitter(&mut self) -> u64 {
        Arch::jitter()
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
