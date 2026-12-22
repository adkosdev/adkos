//! Where the kernel lets firmware tables place the registers it drives.
//!
//! Attack: none, applies `adkos_acpi::registers`, attacked there, to the kernel's memory map

use adkos_acpi::registers::may_hold_registers;
use adkos_bootinfo::{MINIMUM_PHYSICAL_WINDOW, MemoryKind, MemoryRegion};

/// Whether `size` bytes of registers may lie at `start`: inside the physical window, above the
/// first MiB and on no [`memory`].
pub fn allowed(regions: &[MemoryRegion], start: u64, size: u64) -> bool {
    let end = start.saturating_add(size);
    may_hold_registers(start, end, MINIMUM_PHYSICAL_WINDOW, memory(regions))
}

/// The ranges of `regions` where no registers may lie, `start..end`: all but the firmware's
/// reserved space, such as RAM or the kernel's image.
pub fn memory(regions: &[MemoryRegion]) -> impl Iterator<Item = (u64, u64)> + '_ {
    regions
        .iter()
        .filter(|region| region.kind != MemoryKind::Reserved)
        .map(|region| (region.start, region.end()))
}
