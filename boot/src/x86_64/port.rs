//! The loader's one I/O port read: the ACPI PM timer, at the port the FADT names.
//!
//! Attack: none, reads a counter at the port the firmware's table names

use adkos_acpi::FadtPort;

/// Reads the PM timer at `port`, which the FADT named.
pub fn read_pm_timer(port: FadtPort) -> u32 {
    let value: u32;
    // SAFETY: the PM timer port from the FADT; a read changes nothing, an absent port reads ones.
    unsafe {
        core::arch::asm!("in eax, dx", in("dx") port.number(), out("eax") value, options(nomem, nostack, preserves_flags));
    }
    value
}
