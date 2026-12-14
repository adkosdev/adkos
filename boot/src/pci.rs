//! PCI configuration space of segment 0 for the loader, reached only through the ECAM region that
//! the ACPI MCFG table lists, at its own address, which the firmware maps until the kernel's
//! tables are loaded. Without such a region every function reads as absent: the legacy
//! `0xcf8`/`0xcfc` ports are never used.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

#![expect(
    clippy::cast_possible_truncation,
    reason = "the loader runs on 64-bit CPUs, where addresses fit in usize"
)]

use adkos_acpi::{Ecam, PhysicalMemory};

use crate::x86_64;

const ABSENT: u32 = u32::MAX;
const BUS_SIZE: u64 = 1 << 20;

/// The way to segment 0's configuration space, if the firmware lists one.
#[derive(Debug, Clone, Copy, Default)]
pub struct Config {
    region: Option<Ecam>,
}

impl Config {
    /// The last ECAM region of segment 0 in the MCFG table whose buses lie below the CPU's
    /// physical limit, as the kernel picks it.
    pub fn find(tables: &impl PhysicalMemory, rsdp: u64) -> Self {
        let limit = x86_64::physical_limit();
        let mut region = None;
        let _ = adkos_acpi::ecam(tables, rsdp, |found| {
            let end = (u64::from(found.last_bus) + 1)
                .checked_mul(BUS_SIZE)
                .and_then(|length| found.base.checked_add(length));
            if found.segment == 0
                && found.first_bus <= found.last_bus
                && end.is_some_and(|end| end <= limit)
            {
                region = Some(found);
            }
        });
        Self { region }
    }

    /// Whether the firmware listed a usable region.
    pub const fn found(&self) -> bool {
        self.region.is_some()
    }

    /// Reads the dword at `offset` of function `source`; one the region does not cover reads as
    /// all ones, as an absent function does.
    pub fn read(&self, source: u16, offset: u8) -> u32 {
        match self.address(source, offset) {
            // SAFETY: the region lies below the physical limit, the firmware maps it at its own address, the offset is an aligned dword inside it, and one CPU runs.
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
        self.region?.config_address(source, u16::from(offset))
    }
}

fn register(physical: u64) -> *mut u32 {
    core::ptr::with_exposed_provenance_mut(physical as usize)
}
