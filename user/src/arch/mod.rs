//! What the user runtime needs from the CPU: the system call instruction,
//! the barrier drivers put between their memory and their device's DMA, a
//! cycle counter for test mode's measurements, and the faults test
//! programs raise on purpose.
//!
//! Attack: none, declares modules and re-exports, with no logic

#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::enter;
#[cfg(target_arch = "x86_64")]
pub use x86_64::{NAME, barrier, cycles, privileged, read_counter, read_kernel, write_code};

/// No cycle counter is read on this architecture yet, so test mode leaves
/// its measurements out.
#[cfg(not(target_arch = "x86_64"))]
#[must_use]
pub const fn cycles() -> Option<u64> {
    None
}
