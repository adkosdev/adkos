//! The `AArch64` layer of the kernel, so far the short start path: the entry, a vector table
//! that parks the CPU on any exception, the PL011 console, and a heap that gives nothing. The
//! traits of the architecture layer are not implemented yet (Known debt).
//!
//! Attack: none, drives the processor and the UART the Devicetree named

mod entry;
mod heap;
mod pl011;

pub use pl011::Pl011;

/// Stops this CPU for good, with its interrupts masked.
pub fn halt() -> ! {
    loop {
        // SAFETY: masks interrupts and waits; touches no memory.
        unsafe { core::arch::asm!("msr daifset, #0xf", "wfe", options(nomem, nostack)) };
    }
}
