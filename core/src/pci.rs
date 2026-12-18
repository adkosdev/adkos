//! PCI configuration space of segment 0, reached only through the ECAM regions that the
//! MCFG table lists, in the physical window. Without such a region every function reads as
//! absent: the legacy `0xcf8`/`0xcfc` ports are never used, as on machines without them.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri
//!
//! Size: at most 48 code lines

use adkos_acpi::{Ecam, SegmentZero};
use adkos_bootinfo::{MemoryKind, MemoryRegion};

use crate::arch;
use crate::sync::SpinLock;

const ABSENT: u32 = u32::MAX;

static REGIONS: SpinLock<SegmentZero> = SpinLock::new(SegmentZero::EMPTY);

/// Uses an ECAM region of segment 0 from now on, if it lies in the physical window, outside
/// every range of `memory` that is not reserved, and shares no bus or address with one already
/// in use; returns whether it does.
pub fn start(region: Ecam, memory: &[MemoryRegion]) -> bool {
    let memory = memory
        .iter()
        .filter(|range| range.kind != MemoryKind::Reserved)
        .map(|range| (range.start, range.end()));
    REGIONS
        .lock()
        .add(region, adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW, memory)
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
        // SAFETY: `start` checked that each region lies inside the physical window, and the offset is an aligned dword inside it.
        Some(at) => unsafe { register(at).read_volatile() },
        None => ABSENT,
    }
}

/// Writes the dword at `offset`; a function or offset the kernel cannot reach is left alone.
pub fn write(source: u16, offset: u16, value: u32) {
    let regions = REGIONS.lock();
    if let Some(at) = regions.config_address(source, offset) {
        // SAFETY: as in `read`.
        unsafe { register(at).write_volatile(value) }
    }
}

fn register(physical: u64) -> *mut u32 {
    core::ptr::with_exposed_provenance_mut(arch::physical_window(physical))
}
