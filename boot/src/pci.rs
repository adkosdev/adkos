//! PCI configuration space of segment 0 for the loader, reached only through the ECAM regions that
//! the ACPI MCFG table lists, at their own address, which the firmware maps until the loader
//! enters the kernel. Without such a region every function reads as absent: the legacy
//! `0xcf8`/`0xcfc` ports are never used.
//!
//! Attack: none, reaches only configuration space inside the regions `adkos_acpi::SegmentZero`
//! checked, whose tests cover them; what a device answers is read by the code that drives it

#![expect(
    clippy::cast_possible_truncation,
    reason = "the loader runs on 64-bit CPUs, where addresses fit in usize"
)]

use adkos_acpi::{PhysicalMemory, SegmentZero};

use crate::arch;
use crate::uefi::{MemoryMap, MemoryType, PAGE};

const ABSENT: u32 = u32::MAX;

/// The way to segment 0's configuration space, if the firmware lists one.
#[derive(Debug, Clone, Copy, Default)]
pub struct Config {
    regions: SegmentZero,
}

impl Config {
    /// The ECAM regions of segment 0 in the MCFG table that lie below the CPU's physical limit
    /// and outside every range of `memory` that is not device registers or the firmware's
    /// reserved space; with no memory map, none.
    pub fn find(tables: &impl PhysicalMemory, rsdp: u64, memory: Option<&MemoryMap>) -> Self {
        let limit = arch::physical_limit();
        let mut regions = SegmentZero::EMPTY;
        let Some(memory) = memory else {
            return Self { regions };
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a missing or damaged table lists only the regions before the damage, and `Config::found` reports whether any is usable"
        )]
        let _ = adkos_acpi::ecam(tables, rsdp, |found| {
            regions.add(found, limit, memory_ranges(memory));
        });
        Self { regions }
    }

    /// Whether the firmware listed a usable region.
    pub fn found(&self) -> bool {
        !self.regions.is_empty()
    }

    /// Reads the dword at `offset` of function `source`; one the region does not cover reads as
    /// all ones, as an absent function does.
    pub fn read(&self, source: u16, offset: u8) -> u32 {
        match self.address(source, offset) {
            // SAFETY: the region is aligned and lies below the physical limit, the firmware's page tables, kept until the loader enters the kernel, map it at its own address, the offset is an aligned dword inside it, and one CPU runs.
            Some(at) => unsafe { register(at).read_volatile() },
            None => ABSENT,
        }
    }

    /// Writes the dword at `offset` of function `source`; one the region does not cover is left
    /// alone.
    pub fn write(&self, source: u16, offset: u8, value: u32) {
        if let Some(at) = self.address(source, offset) {
            // SAFETY: as in `read`.
            unsafe { register(at).write_volatile(value) }
        }
    }

    fn address(&self, source: u16, offset: u8) -> Option<u64> {
        self.regions.config_address(source, u16::from(offset))
    }
}

/// The ranges of `memory` where no register block may lie, `start..end`: all but device
/// registers and the firmware's reserved space, so a type the loader does not name counts as
/// memory.
pub fn memory_ranges(memory: &MemoryMap) -> impl Iterator<Item = (u64, u64)> + '_ {
    memory
        .descriptors()
        .filter(|descriptor| {
            !matches!(
                descriptor.kind,
                MemoryType::DeviceRegisters | MemoryType::Reserved
            )
        })
        .map(|descriptor| {
            let bytes = descriptor.pages.saturating_mul(PAGE);
            (descriptor.start, descriptor.start.saturating_add(bytes))
        })
}

fn register(physical: u64) -> *mut u32 {
    core::ptr::with_exposed_provenance_mut(physical as usize)
}
