//! Randomness for address layout: the kernel's `ChaCha20` pool, fed by the
//! CPU's generators, counter jitter and the random bytes the loader passes.
//!
//! Attack: none, feeds the kernel's layout pool from the CPU's own generators,
//! jitter and the loader's bytes

use adkos_kernel::random::{Pool, Sources};
use zeroize::Zeroizing;

use crate::arch::{Arch, Entropy};
use crate::sync::SpinLock;

static LAYOUT: SpinLock<Pool> = SpinLock::new(Pool::new());

/// The CPU's sources, for the layout pool and for the one programs draw from:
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

/// Mixes the random bytes the loader got from the TPM and the firmware into
/// the layout pool, before it draws its first word.
pub fn start(boot: &[u8; 32]) {
    LAYOUT.lock().mix(boot);
}

/// Feeds `pool`, which hands randomness to programs, from the CPU and, once
/// it is seeded, from the layout pool, which holds what the loader passed.
pub fn feed(pool: &mut Pool) {
    let mut bytes = Zeroizing::new([0; 32]);
    if LAYOUT.lock().fill(&mut *bytes) {
        pool.mix(&bytes);
    }
    pool.harvest(&mut Cpu);
}

/// Mixes fresh CPU words and jitter into the layout pool.
pub fn refresh() {
    LAYOUT.lock().harvest(&mut Cpu);
}
