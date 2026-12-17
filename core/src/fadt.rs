//! The facts the kernel takes from the firmware's FADT: its power
//! management timer and whether there is a PS/2 keyboard controller.
//!
//! Attack: none, keeps what `adkos_acpi` parsed and attacks there
//!
//! Size: at most 30 code lines

use core::sync::atomic::{AtomicBool, Ordering};

use adkos_acpi::{PhysicalMemory, PmTimer};

static KEYBOARD_CONTROLLER: AtomicBool = AtomicBool::new(true);

/// Reads the FADT once at boot and returns its timer. A table that cannot
/// be read gives no timer and keeps the keyboard controller.
pub fn keep(firmware: &impl PhysicalMemory, rsdp: u64) -> Option<PmTimer> {
    if let Ok(found) = adkos_acpi::keyboard_controller(firmware, rsdp) {
        KEYBOARD_CONTROLLER.store(found, Ordering::Relaxed);
    }
    adkos_acpi::pm_timer(firmware, rsdp).ok().flatten()
}

pub fn keyboard_controller() -> bool {
    KEYBOARD_CONTROLLER.load(Ordering::Relaxed)
}
