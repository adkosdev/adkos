//! Attack: `fuzz acpi_tables`, `mutants libs/acpi/src/lib.rs`,
//! `libs/acpi/src/proofs.rs::hostile_madt_entries_never_overrun`

#![no_std]
#![forbid(unsafe_code)]

use core::cmp::Reverse;

use adkos_bytes::{Fields, le};

pub mod fpdt;
pub mod io_apic;
pub mod registers;
pub mod resources;
pub mod smbios;
pub mod spcr;

const HEADER: usize = 36;
const RSDP_V1: usize = 20;
const RSDP_V2: usize = 36;
const LOCAL_APIC: u8 = 0;
const IO_APIC: u8 = 1;
const LOCAL_X2APIC: u8 = 9;
const OVERRIDE: u8 = 2;
pub const MAX_IO_APICS: usize = 4;
pub const ISA_LINES: usize = 16;
const ENABLED: u32 = 1;
const PM_TIMER_BLOCK: usize = 76;
const ADDRESS_SIZE: usize = 12;
const FADT_FLAGS: usize = 112;
const EXTENDED_PM_TIMER: usize = 208;
const TIMER_32_BITS: u32 = 1 << 8;
const HARDWARE_REDUCED: u32 = 1 << 20;
const HAS_RESET_REGISTER: u32 = 1 << 10;
const RESET_REGISTER: usize = 116;
const RESET_VALUE: usize = 128;
const FADT_REVISION: usize = 8;
/// The IA-PC boot architecture flags, which say from FADT revision
/// [`BOOT_FLAGS_REVISION`] (ACPI 2.0) on whether the machine has an 8042.
const BOOT_FLAGS: usize = 109;
const BOOT_FLAGS_REVISION: u8 = 3;
const KEYBOARD_CONTROLLER: u16 = 1 << 1;
/// The FADT's blocks of chipset ports: the offsets of the extended form, the legacy form and the
/// byte that holds the length of each.
const CHIPSET_BLOCKS: [(usize, usize, usize); 8] = [
    (148, 56, 88),
    (160, 60, 88),
    (172, 64, 89),
    (184, 68, 89),
    (196, 72, 90),
    (EXTENDED_PM_TIMER, PM_TIMER_BLOCK, 91),
    (220, 80, 92),
    (232, 84, 93),
];
/// The FADT's one-byte registers in extended form: reset, sleep control and sleep status.
const CHIPSET_REGISTERS: [usize; 3] = [RESET_REGISTER, 244, 256];
/// The FADT's port that takes commands for the firmware's system management mode.
const FIRMWARE_COMMAND: usize = 48;
const SYSTEM_MEMORY: u8 = 0;
const SYSTEM_IO: u8 = 1;
const EVENT_TIMER_REGISTERS: usize = 40;
const DMAR_FLAGS: usize = 37;
const DMA_CTRL_PLATFORM_OPT_IN: u8 = 1 << 2;
const DMAR_STRUCTURES: usize = 48;
const HARDWARE_UNIT: u16 = 0;
const RESERVED_MEMORY: u16 = 1;
const INCLUDE_ALL: u8 = 1;
const ENDPOINT: u8 = 1;
const BRIDGE: u8 = 2;
const SCOPE_IO_APIC: u8 = 3;
const SCOPE_HPET: u8 = 4;
const IVRS_INFO: usize = 36;
const IVRS_DMA_REMAP: u32 = 1 << 1;
const IVRS_BLOCKS: usize = 48;
const SPECIAL_IO_APIC: u8 = 1;
const MCFG_REGIONS: usize = 44;
const MCFG_REGION: usize = 16;
const TPM_START_METHOD: usize = 48;
const TPM_FIFO: u32 = 6;
const TPM_CRB: u32 = 7;
const TPM_ACPI_START: u32 = 2;
const TPM_CRB_ACPI_START: u32 = 8;
const TPM_CONTROL_AREA: usize = 40;
const CRB_CONTROL: u64 = 0x40;
pub const TPM_REGISTERS: u64 = 0xfed4_0000;

pub trait PhysicalMemory {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unreadable(u64),
    BadSignature(u64),
    BadChecksum(u64),
    Truncated(u64),
    MissingRsdp,
    MissingMadt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Topology {
    pub processors: u32,
    pub io_apics: u32,
    pub controllers: [Option<IoApic>; MAX_IO_APICS],
    pub isa: [Route; ISA_LINES],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoApic {
    pub id: u8,
    pub address: u64,
    pub base: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub gsi: u32,
    pub low_active: bool,
    pub level: bool,
}

impl Topology {
    #[must_use]
    pub fn new() -> Self {
        Self {
            processors: 0,
            io_apics: 0,
            controllers: [None; MAX_IO_APICS],
            isa: core::array::from_fn(|line| Route {
                gsi: u32::try_from(line).unwrap_or(0),
                low_active: false,
                level: false,
            }),
        }
    }

    /// Records an I/O APIC in the first free slot, if any, and counts it. A
    /// table of at most `u32::MAX` bytes cannot list enough to saturate.
    fn add_io_apic(&mut self, controller: IoApic) {
        if let Some(slot) = self.controllers.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(controller);
        }
        self.io_apics = self.io_apics.saturating_add(1);
    }
}

impl Default for Topology {
    fn default() -> Self {
        Self::new()
    }
}

/// An I/O port that the FADT gives a register of the machine, never 0. Only this crate makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FadtPort(u16);

impl FadtPort {
    fn parse(number: u64) -> Option<Self> {
        u16::try_from(number)
            .ok()
            .filter(|&number| number != 0)
            .map(Self)
    }

    #[must_use]
    pub const fn number(self) -> u16 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmTimer {
    pub port: FadtPort,
    pub wide: bool,
}

/// The FADT's reset register: writing `value` to `port` restarts the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetRegister {
    pub port: FadtPort,
    pub value: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    Endpoint,
    Bridge,
    IoApic(u8),
    Hpet(u8),
}

/// A device or bridge a VT-d unit lists: the bus it starts from and the
/// device and function of each hop down from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceScope<'a> {
    pub kind: ScopeKind,
    pub bus: u8,
    path: &'a [[u8; 2]],
}

impl DeviceScope<'_> {
    /// The source ID the device sends DMA with, following each bridge on the
    /// path through `secondary`, which gives the bus behind a bridge.
    pub fn source(&self, mut secondary: impl FnMut(u16) -> Option<u8>) -> Option<u16> {
        let (last, through) = self.path.split_last()?;
        let mut bus = self.bus;
        for &hop in through {
            bus = secondary(source(bus, hop))?;
        }
        Some(source(bus, *last))
    }
}

fn source(bus: u8, [device, function]: [u8; 2]) -> u16 {
    u16::from(bus) << 8 | u16::from((device & 0x1f) << 3 | function & 7)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemappingUnit<'a> {
    pub base: u64,
    pub segment: u16,
    pub all: bool,
    pub scopes: Scopes<'a>,
}

/// The device scopes of a VT-d unit, read from the table as they are
/// needed. `None` marks the unit's list as incomplete: it stands for an
/// endpoint or bridge entry with an empty or odd path, and for a tail that
/// holds no whole entry, which ends the list. Other entries the kernel does
/// not use are skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scopes<'a> {
    bytes: &'a [u8],
}

impl<'a> Iterator for Scopes<'a> {
    type Item = Option<DeviceScope<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let [kind, ..] = *self.bytes else {
                return None;
            };
            let len = self.bytes.get(1).map_or(0, |&len| usize::from(len));
            let Some((entry, rest)) = self.bytes.split_at_checked(len).filter(|_| len >= 6) else {
                self.bytes = &[];
                return Some(None);
            };
            self.bytes = rest;
            let [_, _, _, _, id, bus, path @ ..] = entry else {
                continue;
            };
            let Some(kind) = scope_kind(kind, *id) else {
                continue;
            };
            let (path, odd) = path.as_chunks::<2>();
            let scope = (!path.is_empty() && odd.is_empty()).then_some(DeviceScope {
                kind,
                bus: *bus,
                path,
            });
            if scope.is_some() || matches!(kind, ScopeKind::Endpoint | ScopeKind::Bridge) {
                return Some(scope);
            }
        }
    }
}

const fn scope_kind(kind: u8, id: u8) -> Option<ScopeKind> {
    match kind {
        ENDPOINT => Some(ScopeKind::Endpoint),
        BRIDGE => Some(ScopeKind::Bridge),
        SCOPE_IO_APIC => Some(ScopeKind::IoApic(id)),
        SCOPE_HPET => Some(ScopeKind::Hpet(id)),
        _ => None,
    }
}

/// Calls `unit` with each VT-d unit the DMAR table lists, and returns whether the table exists. A
/// unit entry shorter than its header is an error, returned once every other unit was given; one
/// whose length does not fit the table ends it there.
pub fn remapping<'a>(
    memory: &'a impl PhysicalMemory,
    rsdp: u64,
    mut unit: impl FnMut(RemappingUnit<'a>),
) -> Result<bool, Error> {
    let Some((dmar, address)) = find(memory, rsdp, *b"DMAR")? else {
        return Ok(false);
    };
    let mut damaged = false;
    for entry in Structures::new(dmar, DMAR_STRUCTURES) {
        let entry = entry.ok_or(Error::Truncated(address))?;
        if dmar_kind(entry) == HARDWARE_UNIT {
            match hardware_unit(entry) {
                Some(found) => unit(found),
                None => damaged = true,
            }
        }
    }
    if damaged {
        return Err(Error::Truncated(address));
    }
    Ok(true)
}

/// A reserved memory region (RMRR) of the DMAR table: memory from `base` to `limit` inclusive that
/// the firmware keeps for the DMA of the devices its scopes list, such as an integrated GPU's
/// stolen memory or the buffers of the firmware's USB keyboard emulation (Intel VT-d
/// specification, "Reserved Memory Region Reporting Structure").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservedRegion<'a> {
    pub segment: u16,
    pub base: u64,
    pub limit: u64,
    pub scopes: Scopes<'a>,
}

/// Calls `region` with each reserved memory region the DMAR table lists, and returns whether the
/// table exists. An entry shorter than its 24-byte header is skipped.
pub fn reserved_regions<'a>(
    memory: &'a impl PhysicalMemory,
    rsdp: u64,
    mut region: impl FnMut(ReservedRegion<'a>),
) -> Result<bool, Error> {
    let Some((dmar, address)) = find(memory, rsdp, *b"DMAR")? else {
        return Ok(false);
    };
    for entry in Structures::new(dmar, DMAR_STRUCTURES) {
        let entry = entry.ok_or(Error::Truncated(address))?;
        if dmar_kind(entry) == RESERVED_MEMORY
            && let Some((header, scopes)) = entry.split_first_chunk::<24>()
        {
            region(ReservedRegion {
                segment: le::u16([header[6], header[7]]),
                base: u64_at(header, 8),
                limit: u64_at(header, 16),
                scopes: Scopes { bytes: scopes },
            });
        }
    }
    Ok(true)
}

fn dmar_kind(entry: &[u8]) -> u16 {
    u16_at(entry, 0).unwrap_or(u16::MAX)
}

/// The VT-d unit a DMAR hardware unit entry describes, or `None` when the
/// entry is shorter than its 16-byte header.
fn hardware_unit(entry: &[u8]) -> Option<RemappingUnit<'_>> {
    let (header, scopes) = entry.split_first_chunk::<16>()?;
    Some(RemappingUnit {
        base: u64_at(header, 8),
        segment: le::u16([header[6], header[7]]),
        all: header[4] & INCLUDE_ALL != 0,
        scopes: Scopes { bytes: scopes },
    })
}

/// Whether the firmware announces that it protected memory from DMA before the handover: the
/// DMAR flag `DMA_CTRL_PLATFORM_OPT_IN` or the IVRS `IVinfo` bit for DMA remapping.
pub fn pre_boot_dma_protection(memory: &impl PhysicalMemory, rsdp: u64) -> Result<bool, Error> {
    let intel = find(memory, rsdp, *b"DMAR")?.is_some_and(|(dmar, _)| dmar_opts_in(dmar));
    let amd = find(memory, rsdp, *b"IVRS")?.is_some_and(|(ivrs, _)| ivrs_opts_in(ivrs));
    Ok(intel || amd)
}

fn dmar_opts_in(dmar: &[u8]) -> bool {
    dmar.get(DMAR_FLAGS)
        .is_some_and(|flags| flags & DMA_CTRL_PLATFORM_OPT_IN != 0)
}

fn ivrs_opts_in(ivrs: &[u8]) -> bool {
    u32_at(ivrs, IVRS_INFO) & IVRS_DMA_REMAP != 0
}

/// An AMD-Vi unit and the bytes of its device entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmdUnit<'a> {
    pub base: u64,
    pub segment: u16,
    pub kind: u8,
    entries: &'a [u8],
}

impl AmdUnit<'_> {
    /// Calls `range` with each range of device IDs the unit translates,
    /// `alias` with each range whose DMA carries the ID given last, and
    /// `io_apic` with the ID and source of each I/O APIC it lists.
    pub fn devices(
        &self,
        mut range: impl FnMut(u16, u16),
        mut alias: impl FnMut(u16, u16, u16),
        mut io_apic: impl FnMut(u8, u16),
    ) {
        let mut bytes = self.entries;
        let mut start = None;
        while let [kind, low, high, ..] = *bytes {
            let Some((entry, rest)) = bytes.split_at_checked(device_entry_len(bytes)) else {
                break;
            };
            bytes = rest;
            let device = le::u16([low, high]);
            match (kind, entry) {
                (1, _) => range(0, u16::MAX),
                (2 | 0x46, _) => range(device, device),
                (3 | 0x47, _) => start = Some((device, None)),
                (4, _) => {
                    if let Some((first, carried)) = start.take()
                        && first <= device
                    {
                        range(first, device);
                        if let Some(carried) = carried {
                            alias(first, device, carried);
                        }
                    }
                }
                (0x42, [_, _, _, _, _, low, high, ..]) => {
                    range(device, device);
                    let carried = le::u16([*low, *high]);
                    range(carried, carried);
                    alias(device, device, carried);
                }
                (0x43, [_, _, _, _, _, low, high, ..]) => {
                    let carried = le::u16([*low, *high]);
                    range(carried, carried);
                    start = Some((device, Some(carried)));
                }
                (0x48, [_, _, _, _, id, low, high, SPECIAL_IO_APIC, ..]) => {
                    io_apic(*id, le::u16([*low, *high]));
                }
                _ => {}
            }
        }
    }
}

/// The length of the IVHD device entry at the start of `bytes`, or
/// `usize::MAX` when it has none.
fn device_entry_len(bytes: &[u8]) -> usize {
    match bytes.first() {
        Some(0xf0) => bytes
            .get(21)
            .map_or(usize::MAX, |&uid| usize::from(uid).saturating_add(22)),
        Some(0..0x40) => 4,
        Some(0x40..0x80) => 8,
        _ => usize::MAX,
    }
}

/// Calls `unit` with each AMD-Vi unit the IVRS table lists, in the order its
/// base first appears. A unit listed by several blocks is given once, by the
/// block of the highest type, the first of them when two share it. A unit
/// block shorter than its header is an error, as in [`remapping`].
pub fn amd_remapping<'a>(
    memory: &'a impl PhysicalMemory,
    rsdp: u64,
    mut unit: impl FnMut(AmdUnit<'a>),
) -> Result<bool, Error> {
    let Some((ivrs, address)) = find(memory, rsdp, *b"IVRS")? else {
        return Ok(false);
    };
    let blocks = Structures::new(ivrs, IVRS_BLOCKS);
    if blocks.clone().any(|block| block.is_none()) {
        return Err(Error::Truncated(address));
    }
    let units = blocks.clone().flatten().filter_map(amd_unit);
    for (at, first) in units.clone().enumerate() {
        let same_base = |other: &AmdUnit<'_>| other.base == first.base;
        if !units.clone().take(at).any(|earlier| same_base(&earlier)) {
            let listings = units.clone().filter(same_base);
            unit(
                listings
                    .min_by_key(|other| Reverse(other.kind))
                    .unwrap_or(first),
            );
        }
    }
    if blocks.flatten().any(is_short_amd_unit) {
        return Err(Error::Truncated(address));
    }
    Ok(true)
}

/// The structures of a DMAR or IVRS table from `start`, each with its type first and its 16-bit
/// length at byte 2, or `None` for one whose length runs past the table, which ends them.
#[derive(Debug, Clone)]
struct Structures<'a> {
    bytes: &'a [u8],
}

impl<'a> Structures<'a> {
    fn new(table: &'a [u8], start: usize) -> Self {
        Self {
            bytes: table.get(start..).unwrap_or_default(),
        }
    }
}

impl<'a> Iterator for Structures<'a> {
    type Item = Option<&'a [u8]>;

    fn next(&mut self) -> Option<Self::Item> {
        let [_, _, low, high, ..] = *self.bytes else {
            return None;
        };
        let len = usize::from(le::u16([low, high]));
        let Some((structure, rest)) = self.bytes.split_at_checked(len).filter(|_| len >= 4) else {
            self.bytes = &[];
            return Some(None);
        };
        self.bytes = rest;
        Some(Some(structure))
    }
}

/// The length of the header of an IVRS block that describes an AMD-Vi unit, or `None` for
/// another block.
const fn amd_unit_header(kind: u8) -> Option<usize> {
    match kind {
        0x10 => Some(24),
        0x11 | 0x40 => Some(40),
        _ => None,
    }
}

fn is_short_amd_unit(block: &[u8]) -> bool {
    let header = block.first().and_then(|&kind| amd_unit_header(kind));
    header.is_some_and(|header| block.len() < header)
}

fn amd_unit(block: &[u8]) -> Option<AmdUnit<'_>> {
    let kind = *block.first()?;
    let entries = block.get(amd_unit_header(kind)?..)?;
    Some(AmdUnit {
        base: u64_at(block, 8),
        segment: u16_at(block, 16)?,
        kind,
        entries,
    })
}

/// A region of memory-mapped PCI configuration space (ECAM) the MCFG table lists: buses
/// `first_bus..=last_bus` of PCI `segment`, 4 KiB per function, with `base` the address of bus 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ecam {
    pub base: u64,
    pub segment: u16,
    pub first_bus: u8,
    pub last_bus: u8,
}

impl Ecam {
    /// The physical address of the configuration dword at `offset` of function `source` (bus,
    /// device and function, as in a requester id) in this region (PCI Express Base Specification,
    /// "Enhanced Configuration Access Mechanism"), or `None` when the region does not cover the
    /// function's bus or `offset` is not an aligned dword of its 4 KiB space.
    #[must_use]
    pub fn config_address(&self, source: u16, offset: u16) -> Option<u64> {
        let [_, bus] = source.to_le_bytes();
        ((self.first_bus..=self.last_bus).contains(&bus)
            && offset < 0x1000
            && offset.is_multiple_of(4))
        .then(|| {
            self.base
                .checked_add(u64::from(source) << 12)?
                .checked_add(u64::from(offset))
        })
        .flatten()
    }
}

/// The most ECAM regions of segment 0 kept: firmware that splits the segment's 256 buses lists a
/// few.
pub const MAX_SEGMENT_ZERO_REGIONS: usize = 8;

const BUS_SIZE: u64 = 1 << 20;

/// The ECAM regions of PCI segment 0, which the MCFG table may split by bus range.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SegmentZero {
    regions: [Option<Ecam>; MAX_SEGMENT_ZERO_REGIONS],
}

impl SegmentZero {
    /// No region.
    pub const EMPTY: Self = Self {
        regions: [None; MAX_SEGMENT_ZERO_REGIONS],
    };

    /// Keeps `region` if it is of segment 0, its buses are in order, its base is aligned to a bus,
    /// the addresses of its buses pass [`registers::may_hold_registers`] for `limit` and
    /// `memory`, it shares no bus and no address with a region
    /// already kept, and there is room; returns whether it was kept.
    pub fn add(
        &mut self,
        region: Ecam,
        limit: u64,
        memory: impl IntoIterator<Item = (u64, u64)>,
    ) -> bool {
        let placed = occupied(&region)
            .is_some_and(|(start, end)| registers::may_hold_registers(start, end, limit, memory));
        let usable = region.segment == 0
            && region.first_bus <= region.last_bus
            && region.base.is_multiple_of(BUS_SIZE)
            && placed
            && !self.kept().any(|kept| shares_with(kept, &region));
        let free = self.regions.iter_mut().find(|slot| slot.is_none());
        match free {
            Some(slot) if usable => {
                *slot = Some(region);
                true
            }
            _ => false,
        }
    }

    /// Whether no region was kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.kept().next().is_none()
    }

    /// The address of the configuration dword at `offset` of function `source`, through the
    /// region that covers its bus, as [`Ecam::config_address`] gives it.
    #[must_use]
    pub fn config_address(&self, source: u16, offset: u16) -> Option<u64> {
        self.kept()
            .find_map(|region| region.config_address(source, offset))
    }

    /// The start and length of the registers of each region's buses, which no driver may claim.
    pub fn ranges(self) -> impl Iterator<Item = (u64, u64)> {
        self.regions
            .into_iter()
            .flatten()
            .filter_map(|region| occupied(&region))
            .map(|(start, end)| (start, end.saturating_sub(start)))
    }

    fn kept(&self) -> impl Iterator<Item = &Ecam> {
        self.regions.iter().flatten()
    }
}

/// Whether two regions share a bus or a register address: through either,
/// one function's configuration would be written through the other's.
fn shares_with(kept: &Ecam, region: &Ecam) -> bool {
    let buses = kept.first_bus <= region.last_bus && region.first_bus <= kept.last_bus;
    let addresses = match (occupied(kept), occupied(region)) {
        (Some(a), Some(b)) => registers::overlap(a, b),
        _ => true,
    };
    buses || addresses
}

/// The addresses the registers of `region`'s own buses take, `start..end`.
fn occupied(region: &Ecam) -> Option<(u64, u64)> {
    let start = region
        .base
        .checked_add(u64::from(region.first_bus).checked_mul(BUS_SIZE)?)?;
    let end = region.base.checked_add(span(region))?;
    Some((start, end))
}

/// The length of `region` counted from bus 0, at most 256 MiB.
fn span(region: &Ecam) -> u64 {
    u64::from(region.last_bus)
        .saturating_add(1)
        .saturating_mul(BUS_SIZE)
}

/// Calls `region` with each ECAM region the MCFG table lists, and returns whether the table
/// exists. A table whose regions do not fill it exactly is truncated.
pub fn ecam(
    memory: &impl PhysicalMemory,
    rsdp: u64,
    mut region: impl FnMut(Ecam),
) -> Result<bool, Error> {
    let Some((mcfg, address)) = find(memory, rsdp, *b"MCFG")? else {
        return Ok(false);
    };
    for entry in mcfg_regions(mcfg).ok_or(Error::Truncated(address))? {
        region(ecam_region(entry));
    }
    Ok(true)
}

fn ecam_region(entry: &[u8; MCFG_REGION]) -> Ecam {
    Ecam {
        base: u64_at(entry, 0),
        segment: le::u16([entry[8], entry[9]]),
        first_bus: entry[10],
        last_bus: entry[11],
    }
}

/// The MCFG table's region entries, or `None` when they do not fill it exactly.
fn mcfg_regions(mcfg: &[u8]) -> Option<&[[u8; MCFG_REGION]]> {
    let (regions, rest) = mcfg.get(MCFG_REGIONS..).unwrap_or_default().as_chunks();
    rest.is_empty().then_some(regions)
}

/// The first PCI segment other than 0 that an ECAM region, VT-d unit or AMD-Vi unit block lists,
/// in every MCFG, DMAR and IVRS table. The kernel reaches only segment 0, so a device elsewhere
/// would keep the DMA the firmware left it. A table or entry that cannot be read may hide a
/// segment, so it is an error, but a machine without ACPI tables has segment 0 alone.
pub fn other_pci_segment(memory: &impl PhysicalMemory, rsdp: u64) -> Result<Option<u16>, Error> {
    let tables = match root_tables(memory, rsdp) {
        Err(Error::MissingRsdp) => return Ok(None),
        tables => tables?,
    };
    let mut other = None;
    for address in tables {
        for signature in [*b"MCFG", *b"DMAR", *b"IVRS"] {
            if let Some(table) = table(memory, address, signature)? {
                let mut note = |segment| {
                    if segment != 0 {
                        other.get_or_insert(segment);
                    }
                };
                segments(signature, table, &mut note).ok_or(Error::Truncated(address))?;
            }
        }
    }
    Ok(other)
}

/// Calls `segment` with the PCI segment of every ECAM region, VT-d unit or AMD-Vi unit block of
/// the MCFG, DMAR or IVRS `table`, or returns `None` when one of them cannot be read.
fn segments(signature: [u8; 4], table: &[u8], segment: &mut impl FnMut(u16)) -> Option<()> {
    if signature == *b"MCFG" {
        for entry in mcfg_regions(table)? {
            segment(ecam_region(entry).segment);
        }
        Some(())
    } else if signature == *b"DMAR" {
        Structures::new(table, DMAR_STRUCTURES).try_for_each(|entry| {
            let entry = entry?;
            if dmar_kind(entry) == HARDWARE_UNIT {
                segment(u16_at(entry, 6)?);
            }
            Some(())
        })
    } else {
        Structures::new(table, IVRS_BLOCKS).try_for_each(|block| {
            let block = block?;
            if amd_unit_header(*block.first()?).is_some() {
                segment(u16_at(block, 16)?);
            }
            Some(())
        })
    }
}

pub fn topology(
    memory: &impl PhysicalMemory,
    rsdp: u64,
    processor: impl FnMut(u32),
) -> Result<Topology, Error> {
    let (madt, address) = find(memory, rsdp, *b"APIC")?.ok_or(Error::MissingMadt)?;
    parse_madt(madt, address, processor)
}

pub fn pm_timer(memory: &impl PhysicalMemory, rsdp: u64) -> Result<Option<PmTimer>, Error> {
    Ok(find(memory, rsdp, *b"FACP")?.and_then(|(fadt, _)| parse_fadt(fadt)))
}

/// The register that restarts the machine, when the FADT says it has one and
/// it is an I/O port; one in memory or in PCI configuration space, which PCs
/// do not use, counts as none.
pub fn reset_register(
    memory: &impl PhysicalMemory,
    rsdp: u64,
) -> Result<Option<ResetRegister>, Error> {
    Ok(find(memory, rsdp, *b"FACP")?.and_then(|(fadt, _)| parse_reset_register(fadt)))
}

fn parse_reset_register(fadt: &[u8]) -> Option<ResetRegister> {
    if u32_at(fadt, FADT_FLAGS) & HAS_RESET_REGISTER == 0 {
        return None;
    }
    Some(ResetRegister {
        port: FadtPort::parse(extended_port(fadt, RESET_REGISTER)?)?,
        value: *fadt.get(RESET_VALUE)?,
    })
}

/// Whether the machine has a PS/2 (8042) keyboard controller: no when the
/// FADT is hardware-reduced, which has no legacy devices, or clears its
/// 8042 flag; yes without a FADT, or with one older than ACPI 2.0 or too
/// short to hold the flag, which does not say.
pub fn keyboard_controller(memory: &impl PhysicalMemory, rsdp: u64) -> Result<bool, Error> {
    Ok(find(memory, rsdp, *b"FACP")?.is_none_or(|(fadt, _)| has_keyboard_controller(fadt)))
}

fn has_keyboard_controller(fadt: &[u8]) -> bool {
    if u32_at(fadt, FADT_FLAGS) & HARDWARE_REDUCED != 0 {
        return false;
    }
    let revision = fadt.get(FADT_REVISION).copied().unwrap_or(0);
    let flags = u16_at(fadt, BOOT_FLAGS);
    revision < BOOT_FLAGS_REVISION || flags.is_none_or(|flags| flags & KEYBOARD_CONTROLLER != 0)
}

/// Where the registers of each HPET (event timer block) start, one table each. A damaged table, or
/// one whose registers are not in memory, is passed over.
pub fn event_timers(
    memory: &impl PhysicalMemory,
    rsdp: u64,
) -> Result<impl Iterator<Item = u64> + '_, Error> {
    let tables = root_tables(memory, rsdp)?;
    Ok(tables.filter_map(|address| {
        let table = table(memory, address, *b"HPET").ok()??;
        let gas = array_at::<ADDRESS_SIZE>(table, EVENT_TIMER_REGISTERS)?;
        Some(u64_at(gas, 4)).filter(|&start| gas[0] == SYSTEM_MEMORY && start != 0)
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmInterface {
    /// The TIS FIFO registers.
    Fifo,
    /// A CRB started through its start register.
    Crb,
    /// A CRB the firmware starts through an ACPI method, as AMD's firmware
    /// TPMs are; its start register still runs a command.
    AcpiStart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tpm {
    /// The FIFO registers or the CRB control area.
    pub control: u64,
    pub interface: TpmInterface,
}

/// What the TPM2 table names, whether or not the kernel can drive it, so a
/// boot without a usable TPM can say why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpmTable {
    pub start_method: u32,
    pub control_area: u64,
}

/// The TPM2 table's start method and control area address. A table too short
/// for its start method reads 0 there, which is no interface.
pub fn tpm_table(memory: &impl PhysicalMemory, rsdp: u64) -> Result<Option<TpmTable>, Error> {
    Ok(find(memory, rsdp, *b"TPM2")?.map(|(table, _)| TpmTable {
        start_method: u32_at(table, TPM_START_METHOD),
        control_area: u64_at(table, TPM_CONTROL_AREA),
    }))
}

impl TpmTable {
    /// The TPM this table names, if the kernel can drive it: a FIFO or a CRB
    /// at the standard registers, or a CRB started through ACPI anywhere.
    #[must_use]
    pub fn supported(self) -> Option<Tpm> {
        let (control, interface) = match self.start_method {
            TPM_FIFO => (TPM_REGISTERS, TpmInterface::Fifo),
            TPM_CRB if self.control_area == TPM_REGISTERS + CRB_CONTROL => {
                (self.control_area, TpmInterface::Crb)
            }
            TPM_ACPI_START | TPM_CRB_ACPI_START => (self.control_area, TpmInterface::AcpiStart),
            _ => return None,
        };
        Some(Tpm { control, interface })
    }
}

fn find(
    memory: &impl PhysicalMemory,
    rsdp: u64,
    signature: [u8; 4],
) -> Result<Option<(&[u8], u64)>, Error> {
    for address in root_tables(memory, rsdp)? {
        if let Some(found) = table(memory, address, signature)? {
            return Ok(Some((found, address)));
        }
    }
    Ok(None)
}

fn parse_fadt(fadt: &[u8]) -> Option<PmTimer> {
    let flags = u32_at(fadt, FADT_FLAGS);
    if flags & HARDWARE_REDUCED != 0 {
        return None;
    }
    let port = FadtPort::parse(io_port(fadt, EXTENDED_PM_TIMER, PM_TIMER_BLOCK))?;
    Some(PmTimer {
        port,
        wide: flags & TIMER_32_BITS != 0,
    })
}

/// The I/O port of a FADT block: its extended form at `extended` if that is a nonzero I/O
/// address, otherwise its legacy form at `legacy`.
fn io_port(fadt: &[u8], extended: usize, legacy: usize) -> u64 {
    extended_port(fadt, extended).unwrap_or_else(|| u64::from(u32_at(fadt, legacy)))
}

fn extended_port(fadt: &[u8], offset: usize) -> Option<u64> {
    array_at::<ADDRESS_SIZE>(fadt, offset)
        .filter(|gas| gas[0] == SYSTEM_IO)
        .map(|gas| u64_at(gas, 4))
        .filter(|&port| port != 0)
}

/// Whether a UART a table names may have the `count` I/O ports from `first` on: they pass
/// [`registers::may_hold_uart_ports`] and are none the FADT gives the chipset.
pub fn uart_may_have_ports(
    memory: &impl PhysicalMemory,
    rsdp: u64,
    (first, count): (u16, u16),
) -> Result<bool, Error> {
    let ports = (u64::from(first), u64::from(count));
    let fadt = find(memory, rsdp, *b"FACP")?;
    Ok(registers::may_hold_uart_ports(first, count)
        && fadt.is_none_or(|(fadt, _)| registers::stands_apart(ports, chipset_ports(fadt))))
}

/// The ports a FADT gives the chipset, each block a first port and a count. A block's extended and
/// legacy forms both count, even when they differ.
fn chipset_ports(fadt: &[u8]) -> impl Iterator<Item = (u64, u64)> + '_ {
    let legacy = |offset| Some(u64::from(u32_at(fadt, offset))).filter(|&port| port != 0);
    let blocks = CHIPSET_BLOCKS
        .into_iter()
        .flat_map(move |(extended, old, length)| {
            let count = fadt.get(length).copied().unwrap_or(0).max(1);
            [extended_port(fadt, extended), legacy(old)].map(|port| (port, count))
        });
    let registers = CHIPSET_REGISTERS.map(|offset| (extended_port(fadt, offset), 1));
    blocks
        .chain(registers)
        .chain([(legacy(FIRMWARE_COMMAND), 1)])
        .filter_map(|(port, count)| Some((port?, count.into())))
}

fn root_tables(
    memory: &impl PhysicalMemory,
    rsdp: u64,
) -> Result<impl Iterator<Item = u64> + '_, Error> {
    if rsdp == 0 {
        return Err(Error::MissingRsdp);
    }
    let pointer = read_array::<RSDP_V1>(memory, rsdp)?;
    if &pointer[..8] != b"RSD PTR " {
        return Err(Error::BadSignature(rsdp));
    }
    verify(pointer, rsdp)?;
    let extended = pointer[15] >= 2;
    let (root, signature, width) = if extended {
        let pointer = read_array::<RSDP_V2>(memory, rsdp)?;
        verify(pointer, rsdp)?;
        (u64_at(pointer, 24), *b"XSDT", 8)
    } else {
        (u64::from(u32_at(pointer, 16)), *b"RSDT", 4)
    };
    let root_table = table(memory, root, signature)?.ok_or(Error::BadSignature(root))?;
    let entries = body(root_table).chunks_exact(width);
    Ok(entries.map(move |entry| {
        if width == 8 {
            u64_at(entry, 0)
        } else {
            u64::from(u32_at(entry, 0))
        }
    }))
}

fn table(
    memory: &impl PhysicalMemory,
    address: u64,
    signature: [u8; 4],
) -> Result<Option<&[u8]>, Error> {
    let header = read_array::<HEADER>(memory, address)?;
    if header[..4] != signature {
        return Ok(None);
    }
    let len = u32_at(header, 4) as usize;
    if len < HEADER {
        return Err(Error::Truncated(address));
    }
    let table = read(memory, address, len)?;
    verify(table, address)?;
    Ok(Some(table))
}

/// The bytes of a table after its header.
#[expect(
    clippy::indexing_slicing,
    reason = "`table` refuses a table shorter than its header"
)]
fn body(table: &[u8]) -> &[u8] {
    &table[HEADER..]
}

/// Reads the MADT's processors, I/O APICs and ISA overrides. Its counts
/// cannot saturate: a table of at most `u32::MAX` bytes holds fewer entries.
fn parse_madt(
    madt: &[u8],
    address: u64,
    mut processor: impl FnMut(u32),
) -> Result<Topology, Error> {
    let mut topology = Topology::new();
    let mut entries = madt.get(HEADER + 8..).unwrap_or_default();
    while let [kind, len, ..] = *entries {
        let len = usize::from(len);
        let (entry, rest) = entries
            .split_at_checked(len)
            .filter(|_| len >= 2)
            .ok_or(Error::Truncated(address))?;
        let enabled = match kind {
            LOCAL_APIC => local_apic(entry),
            LOCAL_X2APIC => local_x2apic(entry),
            IO_APIC => {
                if let Some(controller) = io_apic(entry) {
                    topology.add_io_apic(controller);
                }
                None
            }
            OVERRIDE => {
                if let Some((line, route)) = isa_override(entry)
                    && let Some(slot) = topology.isa.get_mut(usize::from(line))
                {
                    *slot = route;
                }
                None
            }
            _ => None,
        };
        if let Some((id, _)) = enabled.filter(|(_, flags)| flags & ENABLED != 0) {
            topology.processors = topology.processors.saturating_add(1);
            processor(id);
        }
        entries = rest;
    }
    Ok(topology)
}

/// The ID and flags of a MADT local APIC entry, or `None` if it is short.
fn local_apic(entry: &[u8]) -> Option<(u32, u32)> {
    let entry = entry.first_chunk::<8>()?;
    Some((u32::from(entry[3]), u32_at(entry, 4)))
}

/// The ID and flags of a MADT local x2APIC entry, or `None` if it is short.
fn local_x2apic(entry: &[u8]) -> Option<(u32, u32)> {
    let entry = entry.first_chunk::<16>()?;
    Some((u32_at(entry, 4), u32_at(entry, 8)))
}

/// The I/O APIC a MADT entry describes, or `None` if it is short.
fn io_apic(entry: &[u8]) -> Option<IoApic> {
    let entry = entry.first_chunk::<12>()?;
    Some(IoApic {
        id: entry[2],
        address: u64::from(u32_at(entry, 4)),
        base: u32_at(entry, 8),
    })
}

/// The ISA line a MADT interrupt source override replaces and its new
/// route, or `None` if the entry is short.
fn isa_override(entry: &[u8]) -> Option<(u8, Route)> {
    let entry = entry.first_chunk::<10>()?;
    let flags = le::u16([entry[8], entry[9]]);
    let route = Route {
        gsi: u32_at(entry, 4),
        low_active: flags & 3 == 3,
        level: flags >> 2 & 3 == 3,
    };
    Some((entry[3], route))
}

fn read(memory: &impl PhysicalMemory, address: u64, len: usize) -> Result<&[u8], Error> {
    memory
        .read(address, len)
        .filter(|bytes| bytes.len() == len)
        .ok_or(Error::Unreadable(address))
}

fn read_array<const N: usize>(
    memory: &impl PhysicalMemory,
    address: u64,
) -> Result<&[u8; N], Error> {
    memory
        .read(address, N)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Unreadable(address))
}

fn verify(bytes: &[u8], address: u64) -> Result<(), Error> {
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    if sum == 0 {
        Ok(())
    } else {
        Err(Error::BadChecksum(address))
    }
}

/// The `N` bytes at `offset`, or `None` if they run past the end.
fn array_at<const N: usize>(bytes: &[u8], offset: usize) -> Option<&[u8; N]> {
    bytes.get(offset..)?.first_chunk()
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Fields::new(bytes).u16_le(offset)
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    Fields::new(bytes).u32_le(offset).unwrap_or(0)
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    Fields::new(bytes).u64_le(offset).unwrap_or(0)
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
