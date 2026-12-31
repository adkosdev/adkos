//! What the `adkos` library needs from the CPU: the system call instruction,
//! what orders a driver's memory against its device's DMA when a buffer
//! changes hands, a cycle counter for test mode's measurements, and the
//! faults test programs raise on purpose.
//!
//! Attack: none, declares modules, re-exports and the `Fault` enum, with no logic

#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{NAME, call_by_interrupt, cycles, fault};
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::{enter, hand_to_device, take_from_device};

/// A fault a test program raises on purpose, to show the kernel kills it, or
/// with [`Fault::Segments`] only if the kernel left something to find.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fault {
    /// Reads the first byte of the kernel half.
    ReadKernel,
    /// Runs a privileged instruction.
    Privileged,
    /// Reads a performance counter, which the kernel keeps out of reach of
    /// programs along with energy readings.
    ReadCounter,
    /// Writes to this process's own code.
    WriteCode,
    /// Uses the CPU's vector registers, whose state the kernel neither
    /// saves nor clears between processes, so it keeps them off.
    Vector,
    /// Uses the CPU's floating-point unit, kept off for the same reason.
    FloatingPoint,
    /// Loads every segment register, which the kernel clears between
    /// processes; faults only if one still holds what another process loaded.
    Segments,
    /// Enters the kernel by the interrupt that system calls once used.
    OldEntry,
    /// Enters the kernel with `sysenter`, which it does not open.
    Sysenter,
    /// Calls the kernel with single stepping on, which must stop this
    /// process and not the kernel.
    SteppedCall,
}

/// No cycle counter is read on this architecture yet, so test mode leaves
/// its measurements out.
#[cfg(not(target_arch = "x86_64"))]
#[must_use]
pub const fn cycles() -> Option<u64> {
    None
}
