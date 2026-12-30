//! The facts the kernel takes from the firmware's FADT: its power
//! management timer, whether there is a PS/2 keyboard controller and the
//! register that restarts the machine.
//!
//! Attack: none, keeps what `adkos_acpi` parsed and attacks there

use core::sync::atomic::{AtomicBool, Ordering};

use adkos_acpi::{PhysicalMemory, PmTimer, ResetRegister};

use crate::sync::SpinLock;

static RESET: SpinLock<Option<ResetRegister>> = SpinLock::new(None);
static KEYBOARD_CONTROLLER: AtomicBool = AtomicBool::new(true);

/// Reads the FADT once at boot and returns its timer. A table that cannot
/// be read gives no timer and keeps the keyboard controller.
pub fn keep(firmware: &impl PhysicalMemory, rsdp: u64) -> Option<PmTimer> {
    if let Ok(found) = adkos_acpi::keyboard_controller(firmware, rsdp) {
        KEYBOARD_CONTROLLER.store(found, Ordering::Relaxed);
    }
    *RESET.lock() = adkos_acpi::reset_register(firmware, rsdp).ok().flatten();
    adkos_acpi::pm_timer(firmware, rsdp).ok().flatten()
}

pub fn keyboard_controller() -> bool {
    KEYBOARD_CONTROLLER.load(Ordering::Relaxed)
}

/// The register that restarts the machine, once [`keep`] found one. It never
/// waits for the lock, since it is read once the kernel failed.
pub fn reset_register() -> Option<ResetRegister> {
    *RESET.try_lock()?
}
