//! The IOMMUs of `x86_64` machines, Intel VT-d and AMD-Vi, as the engines
//! behind the kernel's common DMA isolation, and their interrupt remapping.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

use alloc::vec::Vec;
use core::ops::RangeInclusive;

use adkos_acpi::{AmdUnit, PhysicalMemory, RemappingUnit, ScopeKind};
use adkos_bootinfo::{MemoryKind, MemoryRegion, covers};
use adkos_iommu::amd::{self, AmdIommu};
use adkos_iommu::{Error, Iommu};
use adkos_kernel::process::Pci;
use adkos_kernel::topology::Scope;

use crate::arch::DeviceIsolation;
use crate::iommu::{self, Remapper, Serves, Unit, bridge};

/// QEMU's AMD IOMMU logs page faults with the address left at zero.
const QEMU_AMD_FAULT_ADDRESS: u64 = 0;

/// One IOMMU unit, the I/O APICs whose interrupts it remaps and the devices whose DMA the
/// firmware says carries another device's requester ID.
pub struct Engine {
    kind: Kind,
    io_apics: Vec<(u8, u16)>,
    aliases: Vec<(RangeInclusive<u16>, u16)>,
}

enum Kind {
    Intel(Iommu),
    Amd(AmdIommu),
}

impl DeviceIsolation for Engine {
    type Error = Error;

    fn attach(&mut self, unit: &mut Unit, source: u16) -> Result<(), Error> {
        match &mut self.kind {
            Kind::Intel(iommu) => iommu.attach(unit, source),
            Kind::Amd(iommu) => iommu.attach(unit, source),
        }
    }

    fn enable(&mut self, unit: &mut Unit) -> Result<(), Error> {
        match &mut self.kind {
            Kind::Intel(iommu) => iommu.enable(unit),
            Kind::Amd(iommu) => iommu.enable(unit),
        }
    }

    fn map(
        &mut self,
        unit: &mut Unit,
        source: u16,
        address: u64,
        physical: u64,
        pages: u64,
    ) -> Result<(), Error> {
        match &mut self.kind {
            Kind::Intel(iommu) => iommu.map(unit, source, address, physical, pages),
            Kind::Amd(iommu) => iommu.map(unit, source, address, physical, pages),
        }
    }

    /// Only the IVRS table of AMD-Vi lists aliases.
    fn firmware_aliases(&self, source: u16) -> Vec<u16> {
        self.aliases
            .iter()
            .filter(|(devices, _)| devices.contains(&source))
            .map(|&(_, alias)| alias)
            .collect()
    }

    fn alias(&mut self, unit: &mut Unit, source: u16, alias: u16) -> Result<(), Error> {
        match &mut self.kind {
            Kind::Intel(iommu) => iommu.alias(unit, source, alias),
            Kind::Amd(iommu) => iommu.alias(unit, source, alias),
        }
    }

    fn clear(&mut self, unit: &mut Unit, source: u16) -> Result<(), Error> {
        match &mut self.kind {
            Kind::Intel(iommu) => iommu.clear(unit, source),
            Kind::Amd(iommu) => iommu.clear(unit, source),
        }
    }

    fn fault(&mut self, unit: &mut Unit) -> Option<(u16, u64)> {
        match &mut self.kind {
            Kind::Intel(iommu) => iommu.fault(unit),
            Kind::Amd(iommu) => iommu.fault(unit),
        }
    }

    fn is_fault_at(&self, fault: Option<(u16, u64)>, source: u16, address: u64) -> bool {
        match self.kind {
            Kind::Intel(_) => fault == Some((source, address)),
            Kind::Amd(_) => fault.is_some_and(|(from, at)| {
                from == source && (at == address || at == QEMU_AMD_FAULT_ADDRESS)
            }),
        }
    }

    fn needs_reserved_regions(&self) -> bool {
        matches!(self.kind, Kind::Intel(_))
    }
}

impl Engine {
    fn can_remap(&self, x2apic: bool) -> bool {
        match &self.kind {
            Kind::Intel(iommu) => iommu.can_remap(x2apic),
            Kind::Amd(_) => AmdIommu::can_remap(super::initial_apic_id()),
        }
    }

    fn start_remapping(&mut self, unit: &mut Unit, x2apic: bool) -> Result<(), Error> {
        match &mut self.kind {
            Kind::Intel(iommu) => iommu.start_remapping(unit, x2apic),
            Kind::Amd(iommu) => iommu.start_remapping(unit, super::initial_apic_id()),
        }
    }

    fn remap(
        &mut self,
        unit: &mut Unit,
        source: u16,
        vector: u8,
        level: bool,
    ) -> Result<Option<u64>, Error> {
        match &mut self.kind {
            Kind::Intel(iommu) if iommu.remapping() => iommu
                .remap(unit, vector, source, vector, super::apic_id(), level)
                .map(|handle| Some(u64::from(handle))),
            Kind::Amd(iommu) if iommu.remapping() => iommu
                .remap(unit, source, vector, super::apic_id())
                .map(|()| None),
            _ => Ok(None),
        }
    }
}

/// Starts every VT-d and AMD-Vi unit the firmware's DMAR and IVRS tables
/// list, and returns how many units they list and how many started. A table
/// that cannot be read whole counts as one more unit that did not start.
pub fn start_iommus(
    firmware: &impl PhysicalMemory,
    rsdp: u64,
    memory: &[MemoryRegion],
) -> (usize, usize) {
    let (mut units, mut started) = (0_usize, 0_usize);
    let intel = adkos_acpi::remapping(firmware, rsdp, |unit| {
        units = units.saturating_add(1);
        started = started.saturating_add(usize::from(start_vtd(&unit, memory)));
    });
    let amd = adkos_acpi::amd_remapping(firmware, rsdp, |unit| {
        units = units.saturating_add(1);
        started = started.saturating_add(usize::from(start_amd_vi(&unit, memory)));
    });
    if [intel, amd].iter().any(|found| *found != Ok(false)) {
        iommu::mark_present(intel.is_ok() && amd.is_ok());
    }
    let unread = [intel, amd].iter().filter(|found| found.is_err()).count();
    (units.saturating_add(unread), started)
}

/// Starts an AMD-Vi unit: the one the loader left running is taken over with the tables it built
/// in kernel memory; any other gets new tables.
fn start_amd_vi(scope: &AmdUnit<'_>, memory: &[MemoryRegion]) -> bool {
    let (mut ranges, mut aliases, mut io_apics) = (Vec::new(), Vec::new(), Vec::new());
    scope.devices(
        |first, last| ranges.push(first..=last),
        |first, last, alias| aliases.push((first..=last, alias)),
        |id, source| io_apics.push((id, source)),
    );
    let serves = Serves {
        all: false,
        scope: Scope {
            devices: Vec::new(),
            ranges,
        },
        resolved: true,
    };
    let kernel = memory
        .iter()
        .filter(|region| region.kind == MemoryKind::Kernel)
        .map(|region| region.start..region.end());
    let kept = |start: u64, len: u64| covers(&kernel, &(start..start.saturating_add(len)));
    let place = (scope.segment, scope.base, amd::REGISTER_BYTES);
    iommu::add_unit(memory, place, serves, |unit| {
        let found_translating = amd::translating(unit);
        let iommu = AmdIommu::adopt(unit, kept).or_else(|| AmdIommu::new(unit).ok())?;
        let kind = Kind::Amd(iommu);
        let engine = Engine {
            kind,
            io_apics,
            aliases,
        };
        Some((engine, found_translating))
    })
    .is_ok()
}

/// Starts a VT-d unit with new tables.
fn start_vtd(scope: &RemappingUnit<'_>, memory: &[MemoryRegion]) -> bool {
    let (devices, io_apics, complete) = resolve(scope);
    let serves = Serves {
        all: scope.all,
        scope: devices,
        resolved: complete,
    };
    let size = iommu::register_bytes(memory, (scope.segment, scope.base), Iommu::register_bytes);
    let place = (scope.segment, scope.base, size);
    let started = iommu::add_unit(memory, place, serves, |unit| {
        let iommu = Iommu::new(unit).ok().filter(|iommu| iommu.span() <= size)?;
        let found_translating = iommu.found_translating();
        let kind = Kind::Intel(iommu);
        let engine = Engine {
            kind,
            io_apics,
            aliases: Vec::new(),
        };
        Some((engine, found_translating))
    });
    let Err(serves) = started else {
        if !complete {
            iommu::lose(None);
        }
        return true;
    };
    if scope.segment == 0 && !scope.all {
        iommu::lose(complete.then_some(serves.scope));
    }
    false
}

fn resolve(scope: &RemappingUnit<'_>) -> (Scope, Vec<(u8, u16)>, bool) {
    let (mut devices, mut io_apics, mut complete) = (Scope::new(), Vec::new(), true);
    for device in scope.scopes.clone() {
        let Some(device) = device else {
            complete = false;
            continue;
        };
        let Some(source) = device.source(|at| bridge(at).map(|found| found.secondary)) else {
            complete = false;
            continue;
        };
        match device.kind {
            ScopeKind::Endpoint => devices.devices.push(source),
            ScopeKind::Bridge => {
                if let Some(found) = bridge(source) {
                    devices.add_bridge(&found);
                } else {
                    devices.devices.push(source);
                    complete = false;
                }
            }
            ScopeKind::IoApic(id) => io_apics.push((id, source)),
            ScopeKind::Hpet(_) => {}
        }
    }
    (devices, io_apics, complete)
}

/// Turns interrupt remapping on in every unit, if every unit can and the
/// units list every I/O APIC in `io_apics`.
pub fn start_interrupt_remapping(mut io_apics: impl Iterator<Item = u8>) -> bool {
    iommu::start_remapping(|units| {
        let x2apic = super::x2apic();
        let listed = io_apics.all(|id| {
            units
                .iter()
                .any(|remapper| remapper.engine.io_apics.iter().any(|&(apic, _)| apic == id))
        });
        if units.is_empty()
            || !listed
            || !units
                .iter()
                .all(|remapper| remapper.engine.can_remap(x2apic))
        {
            return false;
        }
        units
            .iter_mut()
            .fold(true, |started, Remapper { engine, unit, .. }| {
                engine.start_remapping(unit, x2apic).is_ok() && started
            })
    })
}

/// Claims a vector for `owner` and returns the message `pci` sends for it.
pub fn claim_message(pci: &Pci, owner: u32) -> Option<adkos_kernel::Message> {
    let vector = super::claim_vector(owner)?;
    let Some(address) = device_message_address(pci, vector) else {
        super::interrupts::unclaim(vector);
        return None;
    };
    Some(adkos_kernel::Message {
        address,
        data: u32::from(vector),
        interrupt: u32::from(vector),
    })
}

/// The message address `pci` sends `vector` to: a remapping handle when its
/// unit remaps interrupts, else the local APIC directly.
fn device_message_address(pci: &Pci, vector: u8) -> Option<u64> {
    let source = iommu::source(pci);
    let handle = match iommu::with_domain(pci, |engine, unit| {
        engine.remap(unit, source, vector, false)
    }) {
        Some(remapped) => remapped.ok()?,
        None => None,
    };
    Some(handle.map_or_else(super::message_address, |handle| {
        0xfee0_0000 | (handle & 0x7fff) << 5 | 1 << 4 | (handle >> 15) << 2
    }))
}

/// The remapping part of the redirection entry for `vector` on I/O APIC `id`,
/// or 0 when its interrupts are not remapped.
pub fn io_apic_entry(id: u8, vector: u8, level: bool) -> Option<u64> {
    let handle = iommu::with_units(|units| {
        let found = units.iter_mut().find_map(|remapper| {
            let &(_, source) = remapper
                .engine
                .io_apics
                .iter()
                .find(|&&(apic, _)| apic == id)?;
            Some((remapper, source))
        });
        match found {
            Some((Remapper { engine, unit, .. }, source)) => {
                engine.remap(unit, source, vector, level).ok()
            }
            None => Some(None),
        }
    })?;
    Some(handle.map_or(0, |handle| {
        1 << 48 | (handle & 0x7fff) << 49 | (handle >> 15) << 11
    }))
}
