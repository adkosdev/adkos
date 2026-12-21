//! The CPU's random number generators, `RDRAND` and `RDSEED`, and the time
//! stamp counter's jitter.
//!
//! Attack: none, reads the CPU's own generators and counter

use core::arch::asm;
use core::sync::atomic::Ordering;

use super::{Arch, HAS_RDRAND, HAS_RDSEED, timestamp};
use crate::arch::Entropy;

impl Entropy for Arch {
    /// A word from `RDRAND`, retried up to 16 times.
    fn random() -> Option<u64> {
        if !HAS_RDRAND.load(Ordering::Relaxed) {
            return None;
        }
        (0..16).find_map(|_| {
            let (value, ok): (u64, u8);
            // SAFETY: RDRAND is reported by CPUID and only writes its output registers.
            unsafe {
                asm!("rdrand {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack));
            }
            (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
        })
    }

    /// A word from `RDSEED`, the CPU's entropy source, retried up to 16 times.
    fn seed() -> Option<u64> {
        if !HAS_RDSEED.load(Ordering::Relaxed) {
            return None;
        }
        (0..16).find_map(|_| {
            let (value, ok): (u64, u8);
            // SAFETY: RDSEED is reported by CPUID and only writes its output registers.
            unsafe {
                asm!("rdseed {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack));
            }
            (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
        })
    }

    /// Time stamp counter ticks taken by a short walk over a stack buffer.
    fn jitter() -> u64 {
        let mut memory = [0u64; 64];
        let start = timestamp();
        let mut index = start;
        for step in 0..64 {
            index = index.wrapping_mul(5).wrapping_add(step) % 64;
            #[expect(clippy::indexing_slicing, reason = "`index` is reduced modulo 64")]
            let slot = &mut memory[index as usize];
            *slot = core::hint::black_box(slot.wrapping_add(start));
        }
        core::hint::black_box(&memory);
        timestamp().wrapping_sub(start)
    }
}
