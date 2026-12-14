//! PCI configuration space of segment 0. Once the kernel has read the MCFG table, each
//! function's whole 4 KiB space is reached through the ECAM region, in the physical window;
//! before that, or without such a region, the legacy `0xcf8`/`0xcfc` ports reach its first
//! 256 bytes. One lock serializes every access, so two CPUs never interleave the port pair.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri
//!
//! Size: at most 64 code lines

use adkos_acpi::Ecam;
use adkos_kernel::pci::ecam_address;

use crate::arch;
use crate::sync::SpinLock;

const PCI_ADDRESS: u16 = 0xcf8;
const PCI_DATA: u16 = 0xcfc;
const LEGACY_SPACE: u16 = 0x100;
const ABSENT: u32 = u32::MAX;

static REGION: SpinLock<Option<Ecam>> = SpinLock::new(None);

/// Uses the ECAM region of segment 0 from now on, if it lies in the physical window; returns
/// whether it does.
pub fn start(region: Ecam) -> bool {
    let length = (u64::from(region.last_bus) + 1) << 20;
    let usable = region.segment == 0
        && region.first_bus <= region.last_bus
        && region
            .base
            .checked_add(length)
            .is_some_and(|end| end <= adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW);
    if usable {
        *REGION.lock() = Some(region);
    }
    usable
}

/// The ECAM region in use, if any, as its base and length from bus 0, so that no driver claims it.
pub fn region() -> Option<(u64, u64)> {
    REGION
        .lock()
        .map(|region| (region.base, (u64::from(region.last_bus) + 1) << 20))
}

/// Reads the dword at `offset`; a function or offset the kernel cannot reach reads as all ones,
/// as an absent function does.
pub fn read(source: u16, offset: u16) -> u32 {
    let region = REGION.lock();
    match (*region).and_then(|region| at(&region, source, offset)) {
        // SAFETY: `start` checked that the region lies inside the physical window, and the offset is an aligned dword inside it.
        Some(at) => unsafe { register(at).read_volatile() },
        None if offset < LEGACY_SPACE => {
            select(source, offset);
            arch::port_in(PCI_DATA, 4)
        }
        None => ABSENT,
    }
}

/// Writes the dword at `offset`; a function or offset the kernel cannot reach is left alone.
pub fn write(source: u16, offset: u16, value: u32) {
    let region = REGION.lock();
    match (*region).and_then(|region| at(&region, source, offset)) {
        // SAFETY: as in `read`.
        Some(at) => unsafe { register(at).write_volatile(value) },
        None if offset < LEGACY_SPACE => {
            select(source, offset);
            arch::port_out(PCI_DATA, value, 4);
        }
        None => {}
    }
}

fn at(region: &Ecam, source: u16, offset: u16) -> Option<u64> {
    ecam_address(
        region.base,
        region.first_bus..=region.last_bus,
        source,
        offset,
    )
}

fn select(source: u16, offset: u16) {
    let address = 0x8000_0000 | u32::from(source) << 8 | u32::from(offset & 0xfc);
    arch::port_out(PCI_ADDRESS, address, 4);
}

fn register(physical: u64) -> *mut u32 {
    core::ptr::with_exposed_provenance_mut(arch::physical_window(physical))
}
