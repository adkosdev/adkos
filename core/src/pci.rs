//! PCI configuration space of segment 0, reached only through the ECAM regions that the
//! MCFG table lists, in the physical window. Without such a region every function reads as
//! absent: the legacy `0xcf8`/`0xcfc` ports are never used, as on machines without them.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

use adkos_acpi::{Ecam, SegmentZero};
use adkos_bootinfo::MemoryRegion;

use crate::arch;
use crate::registers::{self, Mmio};
use crate::sync::SpinLock;

const ABSENT: u32 = u32::MAX;

static REGIONS: SpinLock<SegmentZero> = SpinLock::new(SegmentZero::EMPTY);

/// Uses an ECAM region of segment 0 from now on, if it lies in the physical window, outside
/// every range of `memory` that is not reserved, and shares no bus or address with one already
/// in use; returns whether it does.
pub fn start(region: Ecam, memory: &[MemoryRegion]) -> bool {
    let limit = adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW;
    REGIONS.lock().add(region, limit, registers::memory(memory))
}

/// The registers of the ECAM regions in use, as their start and length, so that no driver
/// claims them.
pub fn regions() -> impl Iterator<Item = (u64, u64)> {
    let regions = *REGIONS.lock();
    regions.ranges()
}

/// Reads the dword at `offset`; a function or offset the kernel cannot reach reads as all ones,
/// as an absent function does.
pub fn read(source: u16, offset: u16) -> u32 {
    let regions = REGIONS.lock();
    match regions.config_address(source, offset) {
        Some(at) => register(at).read(0),
        None => ABSENT,
    }
}

/// Writes the dword at `offset`; a function or offset the kernel cannot reach is left alone.
pub fn write(source: u16, offset: u16, value: u32) {
    let regions = REGIONS.lock();
    if let Some(at) = regions.config_address(source, offset) {
        register(at).write(0, value);
    }
}

/// The dword of a region in use at `physical`.
fn register(physical: u64) -> Mmio {
    // SAFETY: `start` checked that each region lies in the physical window and on no memory, and a region only gives the address of a dword inside it.
    unsafe { Mmio::at(arch::physical_window(physical), size_of::<u32>()) }
}
