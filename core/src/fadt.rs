//! The facts the kernel takes from the firmware's FADT: its power
//! management timer, the chipset's own ports and whether there is a PS/2
//! keyboard controller.
//!
//! Attack: none, keeps what `adkos_acpi` parsed and attacks there
//!
//! Size: at most 30 code lines

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use adkos_acpi::{PhysicalMemory, PmTimer};

use crate::sync::SpinLock;

/// The chipset's power management, timer and event ports the FADT lists.
static CHIPSET_PORTS: SpinLock<[(u16, u16); 8]> = SpinLock::new([(0, 0); 8]);
static KEYBOARD_CONTROLLER: AtomicBool = AtomicBool::new(true);

/// Reads the FADT once at boot and returns its timer. A table that cannot
/// be read gives no timer, leaves no chipset ports and keeps the keyboard
/// controller.
pub fn keep(firmware: &impl PhysicalMemory, rsdp: u64) -> Option<PmTimer> {
    if let Ok(ports) = adkos_acpi::chipset_ports(firmware, rsdp) {
        *CHIPSET_PORTS.lock() = ports;
    }
    if let Ok(found) = adkos_acpi::keyboard_controller(firmware, rsdp) {
        KEYBOARD_CONTROLLER.store(found, Ordering::Relaxed);
    }
    adkos_acpi::pm_timer(firmware, rsdp).ok().flatten()
}

pub fn chipset_ports() -> Vec<(u16, u16)> {
    CHIPSET_PORTS.lock().to_vec()
}

pub fn keyboard_controller() -> bool {
    KEYBOARD_CONTROLLER.load(Ordering::Relaxed)
}
