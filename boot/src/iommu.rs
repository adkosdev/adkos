//! The loader's part of DMA protection at the handover. Before `ExitBootServices` it builds, for
//! each VT-d unit, tables that block every device except in the reserved memory regions (RMRR)
//! the firmware lists for its own devices, and for each AMD-Vi unit a device table that blocks
//! every device; right after `ExitBootServices`, once no firmware code can turn them off again, it
//! turns them on. Devices then stay blocked until the kernel swaps in
//! its own tables. While the boot framebuffer is shown, a unit that serves only display
//! controllers is left as the firmware set it, as the kernel leaves it.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

#![expect(
    clippy::cast_possible_truncation,
    reason = "the loader runs on 64-bit CPUs, where addresses fit in usize, and 32-bit registers take the low half"
)]

use alloc::vec::Vec;
use core::ops::Range;

use adkos_acpi::registers::{may_hold_registers, stands_apart};
use adkos_acpi::{PhysicalMemory, ReservedRegion, ScopeKind, Scopes};
use adkos_bootinfo::covers;
use adkos_iommu::amd::{AmdIommu, REGISTER_BYTES};
use adkos_iommu::{Hardware, Iommu};
use adkos_pci::registers;

use crate::arch;
use crate::pci::{Config, memory_ranges};
use crate::uefi::{Firmware, MemoryType, PAGE, PAGE_SIZE};

const DISPLAY_CLASS: u32 = 0x03;
const CLASS: u8 = 0x08;
const HEADER_TYPE: u8 = 0x0c;
const BUSES: u8 = 0x18;
const CACHE_LINE: usize = 64;

/// The IOMMU units the loader has tables ready for, by the address and size of their registers.
#[derive(Debug, Default)]
pub struct Takeover {
    units: Vec<((u64, u64), Engine)>,
}

#[derive(Debug)]
enum Engine {
    Intel(Iommu),
    Amd(AmdIommu),
}

impl Takeover {
    /// Builds the tables of every IOMMU unit on segment 0, in pages the kernel never reuses. A unit
    /// a table places on memory or on an earlier unit is left alone, for the kernel to refuse.
    pub fn prepare(firmware: &Firmware, rsdp: u64, pci: &Config, framebuffer: bool) -> Self {
        let Some(map) = firmware.memory_map_buffer().ok().and_then(|mut map| {
            firmware.read_memory_map(&mut map).ok()?;
            Some(map)
        }) else {
            return Self::default();
        };
        let kept = map
            .descriptors()
            .filter(|descriptor| !reusable(descriptor.kind))
            .map(|descriptor| {
                let bytes = descriptor.pages.saturating_mul(PAGE);
                descriptor.start..descriptor.start.saturating_add(bytes)
            });
        let tables = Tables;
        let mut regions = Vec::new();
        let read = adkos_acpi::reserved_regions(&tables, rsdp, |region| {
            if region.segment == 0 {
                regions.extend(reserved(pci, &region, |range| covers(&kept, range)));
            }
        });
        say_unreadable(firmware, "dmar reserved regions", read);
        let allowed = |base: u64, size: u64| {
            let end = base.saturating_add(size);
            base.is_multiple_of(PAGE)
                && may_hold_registers(base, end, arch::physical_limit(), memory_ranges(&map))
        };
        let mut units: Vec<((u64, u64), Engine)> = Vec::new();
        let apart = |units: &[((u64, u64), Engine)], base: u64, size: u64| {
            stands_apart((base, size), units.iter().map(|&(place, _)| place))
        };
        let read = adkos_acpi::remapping(&tables, rsdp, |unit| {
            let graphics =
                framebuffer && !unit.all && serves_only_display(pci, unit.scopes.clone());
            if unit.segment == 0 && !graphics {
                let built = build(firmware, unit.base, &regions, |base, size| {
                    allowed(base, size) && apart(&units, base, size)
                });
                units.extend(built);
            }
        });
        say_unreadable(firmware, "dmar", read);
        let read = adkos_acpi::amd_remapping(&tables, rsdp, |unit| {
            if unit.segment == 0
                && allowed(unit.base, REGISTER_BYTES)
                && apart(&units, unit.base, REGISTER_BYTES)
            {
                units.extend(build_amd(firmware, unit.base));
            }
        });
        say_unreadable(firmware, "ivrs", read);
        Self { units }
    }

    #[must_use]
    pub fn units(&self) -> usize {
        self.units.len()
    }

    /// Turns every prepared unit on. It runs after `ExitBootServices`, so it allocates nothing and
    /// a unit that does not answer is left for the kernel.
    pub fn block(self) {
        for ((base, _), engine) in self.units {
            let unit = &mut Unit {
                base,
                firmware: None,
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a unit that does not answer is left running or off as it stands, for the kernel to take over"
            )]
            let _ = match engine {
                Engine::Intel(mut iommu) => iommu.enable(unit),
                Engine::Amd(mut iommu) => iommu.enable(unit),
            };
        }
    }
}

/// A unit's tables: every device blocked, and each device a reserved region lists mapped to that
/// region at its own address. A unit whose registers do not all lie where `allowed` lets them,
/// by base and size, gets none.
fn build(
    firmware: &Firmware,
    base: u64,
    regions: &[(u16, u64, u64)],
    allowed: impl Fn(u64, u64) -> bool,
) -> Option<((u64, u64), Engine)> {
    if !allowed(base, PAGE) {
        return None;
    }
    let mut unit = Unit {
        base,
        firmware: Some(firmware),
    };
    let mut iommu = Iommu::new(&mut unit)
        .ok()
        .filter(|iommu| allowed(base, iommu.span()))?;
    for &(source, start, pages) in regions {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a device the unit refuses stays blocked, as every unlisted one is"
        )]
        let _ = iommu
            .attach(&mut unit, source)
            .and_then(|()| iommu.map(&mut unit, source, start, start, pages));
    }
    Some(((base, iommu.span()), Engine::Intel(iommu)))
}

/// An AMD-Vi unit's device table, with every device blocked. Its unity ranges (IVMD) are not
/// mapped.
fn build_amd(firmware: &Firmware, base: u64) -> Option<((u64, u64), Engine)> {
    let mut unit = Unit {
        base,
        firmware: Some(firmware),
    };
    let iommu = AmdIommu::new(&mut unit).ok()?;
    Some(((base, REGISTER_BYTES), Engine::Amd(iommu)))
}

/// The device, first address and page count of each device a reserved region lists, when the
/// region covers whole pages, all of them memory the firmware keeps (as the VT-d specification
/// requires it to report them), so that no device reaches memory the loader or the kernel uses.
fn reserved<'a>(
    pci: &'a Config,
    region: &ReservedRegion<'a>,
    kept: impl Fn(&Range<u64>) -> bool,
) -> impl Iterator<Item = (u16, u64, u64)> + 'a {
    let pages = region
        .limit
        .checked_add(1)
        .map(|end| region.base..end)
        .filter(|range| {
            !range.is_empty()
                && range.start.is_multiple_of(PAGE)
                && range.end.is_multiple_of(PAGE)
                && kept(range)
        })
        .map(|range| range.end.saturating_sub(range.start) / PAGE);
    let (base, scopes) = (region.base, region.scopes.clone());
    scopes
        .flatten()
        .filter(|scope| scope.kind == ScopeKind::Endpoint)
        .filter_map(move |scope| scope.source(|bridge| secondary_bus(pci, bridge)))
        .filter_map(move |source| Some((source, base, pages?)))
}

fn serves_only_display(pci: &Config, scopes: Scopes<'_>) -> bool {
    let mut any = false;
    let display = scopes.into_iter().all(|scope| {
        any = true;
        scope.is_some_and(|scope| {
            scope.kind == ScopeKind::Endpoint
                && scope
                    .source(|bridge| secondary_bus(pci, bridge))
                    .is_some_and(|source| {
                        registers::class(pci.read(source, CLASS)) >> 16 == DISPLAY_CLASS
                    })
        })
    });
    any && display
}

/// Memory the kernel may hand out or the loader uses, which no reserved region may cover.
const fn reusable(kind: MemoryType) -> bool {
    matches!(
        kind,
        MemoryType::Conventional
            | MemoryType::BootServicesCode
            | MemoryType::BootServicesData
            | MemoryType::LoaderCode
            | MemoryType::LoaderData
            | MemoryType::AcpiReclaim
    )
}

/// The bus behind `bridge`, when it is a PCI-to-PCI bridge whose bus lies below its own.
fn secondary_bus(pci: &Config, bridge: u16) -> Option<u8> {
    let is_bridge = registers::layout(pci.read(bridge, HEADER_TYPE)) == registers::BRIDGE;
    let [_, secondary, ..] = pci.read(bridge, BUSES).to_le_bytes();
    (is_bridge && u16::from(secondary) > bridge >> 8 && secondary != u8::MAX).then_some(secondary)
}

/// The ACPI tables, which the firmware maps at their own address while the loader runs.
pub struct Tables;

impl PhysicalMemory for Tables {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        let pointer = core::ptr::with_exposed_provenance::<u8>(usize::try_from(address).ok()?);
        (!pointer.is_null()).then(|| {
            // SAFETY: the firmware maps memory at its own address until the kernel's tables are loaded, and ACPI tables stay in place.
            unsafe { core::slice::from_raw_parts(pointer, len) }
        })
    }
}

/// A unit's registers, and the firmware to take table pages from while boot services last.
struct Unit<'a> {
    base: u64,
    firmware: Option<&'a Firmware>,
}

impl Unit<'_> {
    fn register<T>(&self, offset: u32) -> *mut T {
        core::ptr::with_exposed_provenance_mut(self.base.saturating_add(u64::from(offset)) as usize)
    }

    /// `count` pages of zeros in a row, written back to memory (see [`Hardware::allocate`]).
    fn pages(&mut self, count: usize) -> Option<u64> {
        let pages = self.firmware?.allocate_kept(count).ok()?;
        pages.fill(0);
        let first = pages.as_ptr().addr() as u64;
        (first..)
            .step_by(PAGE_SIZE)
            .take(count)
            .for_each(|page| self.flush(page));
        Some(first)
    }
}

impl Hardware for Unit<'_> {
    fn read(&mut self, offset: u32, wide: bool) -> u64 {
        let address = self.base.saturating_add(u64::from(offset));
        if wide {
            read_volatile::<u64>(address)
        } else {
            u64::from(read_volatile::<u32>(address))
        }
    }

    fn write(&mut self, offset: u32, value: u64, wide: bool) {
        // SAFETY: the firmware maps the unit's registers at their own address, and only the loader drives the unit now.
        unsafe {
            if wide {
                self.register::<u64>(offset).write_volatile(value);
            } else {
                self.register::<u32>(offset).write_volatile(value as u32);
            }
        }
    }

    fn allocate(&mut self) -> Option<u64> {
        self.pages(1)
    }

    fn allocate_run(&mut self, pages: u32) -> Option<u64> {
        self.pages(usize::try_from(pages).ok()?)
    }

    fn free(&mut self, _frame: u64) {}

    fn table(&mut self, frame: u64) -> &mut [u64; 512] {
        // SAFETY: table pages come from `pages`, which the loader alone owns, at their own address.
        unsafe { &mut *core::ptr::with_exposed_provenance_mut(frame as usize) }
    }

    fn flush(&mut self, frame: u64) {
        for line in (0..PAGE_SIZE).step_by(CACHE_LINE) {
            arch::flush_line((frame as usize).saturating_add(line));
        }
    }

    fn load(&mut self, frame: u64, index: usize) -> u64 {
        let index = index.min(PAGE_SIZE / 8 - 1) as u64;
        read_volatile::<u64>(frame.saturating_add(index.saturating_mul(8)))
    }
}

/// Reads a unit's register, or an entry of a table page the unit writes, afresh each time.
fn read_volatile<T>(address: u64) -> T {
    // SAFETY: the firmware maps the unit's registers and the loader's table pages at their own address, and only the loader drives the unit now.
    unsafe { core::ptr::with_exposed_provenance::<T>(address as usize).read_volatile() }
}

/// Says on the console that `table` could not be read. The units before
/// the damage are still prepared; the kernel reads the table again and
/// records what it finds.
fn say_unreadable(firmware: &Firmware, table: &str, read: Result<bool, adkos_acpi::Error>) {
    if let Err(error) = read {
        say!(firmware, "adkos-boot: {table} unreadable ({error:?})");
    }
}
