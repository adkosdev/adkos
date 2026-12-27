//! Attack: pending COB-6, mutants over the crate, every survivor killed

#![no_std]
#![forbid(unsafe_code)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "register fields are narrower than the registers that hold them"
)]

//! Drivers for the IOMMU units the kernel programs, Intel VT-d here and AMD-Vi in [`amd`]: the
//! tables they read and the registers that start them, block every device and map its DMA. They
//! reach the hardware only through [`Hardware`], which the kernel supplies today and the loader
//! will supply too, each with its own register access and memory.

#[expect(
    unused_imports,
    reason = "`vec!` is for cargo-mutants, which replaces a body that returns a `Vec` with one"
)]
#[macro_use]
extern crate alloc;

use alloc::vec::Vec;

use entry::{ContextEntry, Destination, PageEntry, RemapEntry, RootEntry};

pub mod amd;
pub mod bus;
mod entry;
pub mod faults;
mod registers;

/// When the kernel gives a device DMA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaRules {
    /// Only behind an IOMMU, in a domain of its own and while interrupts
    /// are remapped, since its writes could otherwise reach any memory or
    /// inject any interrupt.
    Strict,
    /// The `no-iommu` install mode: also on a machine without an IOMMU,
    /// while a machine with one keeps every rule.
    WithoutIommu,
    /// Test mode: also without an IOMMU or without interrupt remapping.
    Relaxed,
}

impl DmaRules {
    /// Whether a device gets DMA, on a machine with an IOMMU (`present`)
    /// that remaps interrupts (`remapping`) and holds it in a domain of its
    /// own (`isolated`), or on one without.
    #[must_use]
    pub fn allow(self, present: bool, remapping: bool, isolated: bool) -> bool {
        if !present {
            return self != Self::Strict;
        }
        (remapping || self == Self::Relaxed) && isolated
    }

    /// The rules once the `no-iommu` mode applies: test mode keeps its own.
    #[must_use]
    pub fn without_iommu(self) -> Self {
        match self {
            Self::Strict => Self::WithoutIommu,
            rules => rules,
        }
    }
}

const CAPABILITY: u32 = 0x08;
const EXTENDED: u32 = 0x10;
const COMMAND: u32 = 0x18;
const STATUS: u32 = 0x1c;
const ROOT: u32 = 0x20;
const CONTEXT_COMMAND: u32 = 0x28;
const FAULT_STATUS: u32 = 0x34;
const PROTECTED_MEMORY: u32 = 0x64;
const SET_ROOT: u32 = 1 << 30;
const TRANSLATE: u32 = 1 << 31;
const ONE_SHOT: u32 = 0x96ff_ffff;
const COMPATIBILITY_FORMAT: u32 = 1 << 23;
const INVALIDATE: u64 = 1 << 63;
const CONTEXT_GLOBAL: u64 = 1 << 61;
const IOTLB_GLOBAL: u64 = 1 << 60;
const PRIMARY_FAULT: u32 = 1 << 1;
const FAULT_CLEAR: u32 = 0x7f;
const FAULT_PENDING: u64 = 1 << 63;
/// The address a blocked interrupt request of a device is reported at,
/// whatever it asked for: the start of the range that x86 keeps for them.
pub const INTERRUPT_REQUESTS: u64 = 0xfee0_0000;
const THREE_LEVELS: u64 = 1 << 9;
const FOUR_LEVELS: u64 = 1 << 10;
const CACHING_MODE: u64 = 1 << 7;
const PROTECTED_REGIONS: u64 = 0b11 << 5;
const NEEDS_WRITE_FLUSH: u64 = 1 << 4;
const DRAINS_READS: u64 = 1 << 55;
const DRAINS_WRITES: u64 = 1 << 54;
const FLUSH_WRITES: u32 = 1 << 27;
const CONTEXT_DONE: u64 = 0b11 << 59;
const IOTLB_DONE: u64 = 0b11 << 57;
/// The unit takes 2 MiB pages in the second level of its tables.
const LARGE_PAGES: u64 = 1 << 34;
const COHERENT: u64 = 1;
const PAGE: u64 = 4096;
const PAGE_BYTES: usize = 4096;
/// One past the highest physical address a page entry of either format holds.
const PHYSICAL_END: u64 = 1 << 52;

/// Whether `frames`, mapped from `address`, can be one large page: as many as
/// a table names, in a row, both ends aligned to the size of them all.
#[must_use]
pub fn fills_a_large_page(address: u64, frames: &[u64]) -> bool {
    let size = 1 << level_shift(1);
    let Some(&first) = frames.first() else {
        return false;
    };
    frames.len() == 512
        && address.is_multiple_of(size)
        && first.is_multiple_of(size)
        && frames
            .iter()
            .zip((first..).step_by(PAGE_BYTES))
            .all(|(&frame, expected)| frame == expected)
}

/// Whether `bytes` from `physical` are whole frames a page entry can name.
fn fits_frames(physical: u64, bytes: u64) -> bool {
    physical.is_multiple_of(PAGE)
        && physical
            .checked_add(bytes)
            .is_some_and(|end| end <= PHYSICAL_END)
}
/// Polls before a unit counts as hung; fewer under Miri, where each is slow.
const SPINS: u32 = if cfg!(miri) { 1_000 } else { 1_000_000 };
const QUEUE_HEAD: u32 = 0x80;
const QUEUE_TAIL: u32 = 0x88;
const QUEUE_ADDRESS: u32 = 0x90;
const REMAP_TABLE: u32 = 0xb8;
const QUEUE_ON: u32 = 1 << 26;
const REMAP_ON: u32 = 1 << 25;
const SET_REMAP_TABLE: u32 = 1 << 24;
const HAS_QUEUE: u64 = 1 << 1;
const HAS_REMAP: u64 = 1 << 3;
const HAS_X2APIC: u64 = 1 << 4;
const X2APIC_MODE: u64 = 1 << 11;
const REMAP_ENTRIES: u64 = 7;
const QUEUE_ENTRIES: u64 = 256;
const CONTEXT_DESCRIPTOR: u64 = 1 | 1 << 4;
const IOTLB_DESCRIPTOR: u64 = 2 | 1 << 4;
const ENTRY_CACHE_DESCRIPTOR: u64 = 4;
const WAIT_DESCRIPTOR: u64 = 5 | 1 << 5 | 1 << 32;

pub trait Hardware {
    fn read(&mut self, offset: u32, wide: bool) -> u64;
    fn write(&mut self, offset: u32, value: u64, wide: bool);
    /// A frame of zeros, which a unit that does not look in the CPU's caches sees too: a table
    /// is linked before it is written.
    fn allocate(&mut self) -> Option<u64>;
    /// `pages` frames of zeros in a row, for the caller to flush before a unit reads them.
    fn allocate_run(&mut self, pages: u32) -> Option<u64>;
    fn free(&mut self, frame: u64);
    fn table(&mut self, frame: u64) -> &mut [u64; 512];
    fn flush(&mut self, frame: u64);
    fn load(&mut self, frame: u64, index: usize) -> u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    NoMemory,
    NoDomains,
    Timeout,
    /// The requester ID already belongs to another device's domain.
    Shared,
}

#[derive(Debug)]
struct Domain {
    source: u16,
    id: u64,
    table: u64,
    aliases: Vec<u16>,
}

#[derive(Debug)]
struct Queue {
    frame: u64,
    status: u64,
    tail: u64,
}

#[derive(Debug, Clone, Copy)]
struct Remapping {
    table: u64,
    x2apic: bool,
}

#[derive(Debug)]
pub struct Iommu {
    root: u64,
    capability: u64,
    extended: u64,
    domains: Vec<Domain>,
    enabled: bool,
    found_translating: bool,
    levels: u32,
    queue: Option<Queue>,
    remapping: Option<Remapping>,
}

impl Iommu {
    /// The bytes a unit's registers span, in whole pages: at least one page,
    /// and enough to hold the IOTLB registers and every fault record, which
    /// the capability registers may place past the first page.
    pub fn register_bytes(hardware: &mut impl Hardware) -> u64 {
        let (capability, extended) = (
            hardware.read(CAPABILITY, true),
            hardware.read(EXTENDED, true),
        );
        registers::register_bytes(capability, extended)
    }

    /// The bytes the registers this driver reaches span, from the capability
    /// values it keeps. A unit that reports more than it did when it was
    /// measured must not be driven.
    #[must_use]
    pub fn span(&self) -> u64 {
        registers::register_bytes(self.capability, self.extended)
    }

    pub fn new(hardware: &mut impl Hardware) -> Result<Self, Error> {
        let capability = hardware.read(CAPABILITY, true);
        let levels = if capability & FOUR_LEVELS != 0 {
            4
        } else if capability & THREE_LEVELS != 0 {
            3
        } else {
            return Err(Error::Unsupported);
        };
        let root = hardware.allocate().ok_or(Error::NoMemory)?;
        Ok(Self {
            root,
            capability,
            extended: hardware.read(EXTENDED, true),
            domains: Vec::new(),
            enabled: false,
            found_translating: hardware.read(STATUS, false) as u32 & TRANSLATE != 0,
            levels,
            queue: None,
            remapping: None,
        })
    }

    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether the unit already translated when this driver took it, through tables the loader
    /// or the firmware set.
    #[must_use]
    pub const fn found_translating(&self) -> bool {
        self.found_translating
    }

    /// Writes entry `index` of the table at `frame`.
    fn write_table(&self, hardware: &mut impl Hardware, frame: u64, index: usize, value: u64) {
        *table_entry(hardware, frame, index) = value;
        self.flush_table(hardware, frame);
    }

    /// Makes what was written to the table at `frame` reach memory, for a unit that does not
    /// look in the CPU's caches.
    fn flush_table(&self, hardware: &mut impl Hardware, frame: u64) {
        if self.extended & COHERENT == 0 {
            hardware.flush(frame);
        }
    }

    pub fn attach(&mut self, hardware: &mut impl Hardware, source: u16) -> Result<(), Error> {
        if self.domains.iter().any(|domain| domain.source == source) {
            return Ok(());
        }
        if self.claimed(source) {
            return Err(Error::Shared);
        }
        let id = (self.domains.len() as u64).saturating_add(1);
        if id >> registers::domain_bits(self.capability) != 0 {
            return Err(Error::NoDomains);
        }
        let context = self.context(hardware, source)?;
        let table = hardware.allocate().ok_or(Error::NoMemory)?;
        self.point(hardware, context, source, id, table);
        self.domains.push(Domain {
            source,
            id,
            table,
            aliases: Vec::new(),
        });
        self.publish(hardware)?;
        Ok(())
    }

    /// Points `alias`, a requester ID that bridges give to `source`'s DMA, at `source`'s domain.
    pub fn alias(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        alias: u16,
    ) -> Result<(), Error> {
        let domain = self.domain(source)?;
        if alias == source || domain.aliases.contains(&alias) {
            return Ok(());
        }
        let (id, table) = (domain.id, domain.table);
        if self.claimed(alias) {
            return Err(Error::Shared);
        }
        let context = self.context(hardware, alias)?;
        self.point(hardware, context, alias, id, table);
        self.domain_mut(source)?.aliases.push(alias);
        self.publish(hardware)?;
        Ok(())
    }

    fn domain(&self, source: u16) -> Result<&Domain, Error> {
        self.domains
            .iter()
            .find(|domain| domain.source == source)
            .ok_or(Error::Unsupported)
    }

    fn domain_mut(&mut self, source: u16) -> Result<&mut Domain, Error> {
        self.domains
            .iter_mut()
            .find(|domain| domain.source == source)
            .ok_or(Error::Unsupported)
    }

    /// The first device address past what the page tables translate.
    fn address_limit(&self) -> u64 {
        1 << level_shift(self.levels)
    }

    /// The root table entry of `requester`'s bus.
    fn root_entry(&self, hardware: &mut impl Hardware, requester: u16) -> RootEntry {
        let [entry, _] = *table_pair(hardware, self.root, usize::from(requester >> 8));
        RootEntry(entry)
    }

    fn claimed(&self, source: u16) -> bool {
        self.domains
            .iter()
            .any(|domain| domain.source == source || domain.aliases.contains(&source))
    }

    fn context(&self, hardware: &mut impl Hardware, source: u16) -> Result<u64, Error> {
        let context = self.root_entry(hardware, source).context_table();
        if context != 0 {
            return Ok(context);
        }
        let context = hardware.allocate().ok_or(Error::NoMemory)?;
        let entry = RootEntry::pointing_at(context);
        self.write_table(hardware, self.root, low_slot(source >> 8), entry.0);
        Ok(context)
    }

    /// Points `source`'s context entry at `table`, for untranslated requests only (see
    /// [`ContextEntry`]). The high half is written first, so the entry turns present whole.
    fn point(&self, hardware: &mut impl Hardware, context: u64, source: u16, id: u64, table: u64) {
        let slot = low_slot(source & 0xff);
        let entry = ContextEntry::new(table, id, self.levels);
        self.write_table(hardware, context, slot | 1, entry.high);
        self.write_table(hardware, context, slot, entry.low);
    }

    pub fn map(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        address: u64,
        physical: u64,
        pages: u64,
    ) -> Result<(), Error> {
        if !fits_frames(physical, pages.saturating_mul(PAGE)) {
            return Err(Error::Unsupported);
        }
        let frames = (0..pages).map(|page| physical.saturating_add(page.saturating_mul(PAGE)));
        self.map_each(hardware, (source, address), (pages, frames), 0)
    }

    /// Maps `frames`, wherever each lies, at the pages in a row from `address`, with one
    /// invalidation for them all. Where they fill a large page and the unit takes one, they
    /// take one entry; no other call may then map part of it.
    pub fn map_frames(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        address: u64,
        frames: &[u64],
    ) -> Result<(), Error> {
        if !frames.iter().all(|&frame| fits_frames(frame, PAGE)) {
            return Err(Error::Unsupported);
        }
        if self.capability & LARGE_PAGES != 0 && fills_a_large_page(address, frames) {
            let first = frames.iter().copied().take(1);
            return self.map_each(hardware, (source, address), (1, first), 1);
        }
        let pages = frames.len() as u64;
        self.map_each(
            hardware,
            (source, address),
            (pages, frames.iter().copied()),
            0,
        )
    }

    /// Maps `count` pages, each one entry of the tables at `last`: 4 KiB at 0, 2 MiB at 1.
    fn map_each(
        &mut self,
        hardware: &mut impl Hardware,
        (source, address): (u16, u64),
        (count, pages): (u64, impl Iterator<Item = u64>),
        last: u32,
    ) -> Result<(), Error> {
        let table = self.domain(source)?.table;
        let size = 1_u64 << level_shift(last);
        let bytes = count.checked_mul(size).ok_or(Error::Unsupported)?;
        if address
            .checked_add(bytes)
            .is_none_or(|end| end > self.address_limit())
            || !address.is_multiple_of(size)
        {
            return Err(Error::Unsupported);
        }
        let mut replaced = false;
        let mut written = None;
        let filled = (address..)
            .step_by(size as usize)
            .zip(pages)
            .try_for_each(|(at, page)| {
                let frame = self.table_for(hardware, table, at, last)?;
                if let Some(full) = written.replace(frame).filter(|&full| full != frame) {
                    self.flush_table(hardware, full);
                }
                let slot = table_entry(hardware, frame, page_index(at, last));
                let (old, new) = (PageEntry(*slot), PageEntry::page(page, last));
                if last > 0 && old.present() && !old.is_large() {
                    return Err(Error::Unsupported);
                }
                replaced |= old.present() && old != new;
                *slot = new.0;
                Ok(())
            });
        if let Some(frame) = written {
            self.flush_table(hardware, frame);
        }
        let seen = if replaced && self.enabled {
            self.invalidate(hardware)
        } else {
            self.publish(hardware)
        };
        filled.and(seen)
    }

    /// The table at level `last` under `table` that holds the entry of `address`, with those
    /// above it made if missing. `Unsupported` where a large page covers `address`.
    fn table_for(
        &self,
        hardware: &mut impl Hardware,
        table: u64,
        address: u64,
        last: u32,
    ) -> Result<u64, Error> {
        let mut frame = table;
        for level in (last.saturating_add(1)..self.levels).rev() {
            let index = page_index(address, level);
            let entry = PageEntry(*table_entry(hardware, frame, index));
            frame = if entry.is_large() {
                return Err(Error::Unsupported);
            } else if entry.present() {
                entry.frame()
            } else {
                let child = hardware.allocate().ok_or(Error::NoMemory)?;
                let entry = PageEntry::read_write(child);
                self.write_table(hardware, frame, index, entry.0);
                child
            };
        }
        Ok(frame)
    }

    /// Points `source` and its aliases at a fresh, empty table and frees the old one. Only the
    /// low half of each context entry is rewritten, so the domain ID stays.
    pub fn clear(&mut self, hardware: &mut impl Hardware, source: u16) -> Result<(), Error> {
        let Some(domain) = self.domains.iter().find(|domain| domain.source == source) else {
            return Ok(());
        };
        let (old, id) = (domain.table, domain.id);
        let fresh = hardware.allocate().ok_or(Error::NoMemory)?;
        let entry = ContextEntry::new(fresh, id, self.levels);
        for requester in core::iter::once(source).chain(domain.aliases.iter().copied()) {
            let context = self.root_entry(hardware, requester).context_table();
            self.write_table(hardware, context, low_slot(requester & 0xff), entry.low);
        }
        self.domain_mut(source)?.table = fresh;
        self.invalidate(hardware)?;
        release(hardware, old, self.levels.saturating_sub(1));
        Ok(())
    }

    /// Translates through the unit's own root table, which blocks every device not yet attached.
    /// Translation the firmware left on is never turned off: the root table is swapped under it.
    pub fn enable(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if self.enabled {
            return Ok(());
        }
        self.stop_firmware_queue(hardware)?;
        hardware.write(ROOT, self.root, true);
        Self::command(hardware, SET_ROOT)?;
        self.invalidate(hardware)?;
        Self::command(hardware, TRANSLATE)?;
        self.enabled = true;
        self.release_protected_regions(hardware);
        Ok(())
    }

    /// Turns off the protected memory regions (PLMR, PHMR) the firmware may have left on, which
    /// would also block the DMA the kernel maps into them. `enable` calls it only once the unit
    /// translates through its own blocking tables, which then stand in their place.
    fn release_protected_regions(&self, hardware: &mut impl Hardware) {
        if self.capability & PROTECTED_REGIONS != 0 {
            hardware.write(PROTECTED_MEMORY, 0, false);
        }
    }

    /// The requester ID and address of the next request the unit blocked, a
    /// DMA or, at [`INTERRUPT_REQUESTS`], an interrupt.
    pub fn fault(&mut self, hardware: &mut impl Hardware) -> Option<(u16, u64)> {
        let status = hardware.read(FAULT_STATUS, false) as u32;
        if status & PRIMARY_FAULT == 0 {
            return None;
        }
        let record = registers::fault_record(self.capability, registers::first_fault(status));
        let details_register = record.saturating_add(8);
        let (address, details) = (
            hardware.read(record, true),
            hardware.read(details_register, true),
        );
        hardware.write(details_register, FAULT_PENDING, true);
        hardware.write(FAULT_STATUS, u64::from(FAULT_CLEAR), false);
        let at = if registers::is_interrupt_fault(details) {
            INTERRUPT_REQUESTS
        } else {
            address & entry::FRAME
        };
        (details & FAULT_PENDING != 0).then_some((details as u16, at))
    }

    #[must_use]
    pub const fn remapping(&self) -> bool {
        self.remapping.is_some()
    }

    #[must_use]
    pub const fn can_remap(&self, x2apic: bool) -> bool {
        self.extended & (HAS_QUEUE | HAS_REMAP) == HAS_QUEUE | HAS_REMAP
            && (!x2apic || self.extended & HAS_X2APIC != 0)
    }

    pub fn start_remapping(
        &mut self,
        hardware: &mut impl Hardware,
        x2apic: bool,
    ) -> Result<(), Error> {
        if self.remapping.is_some() {
            return Ok(());
        }
        if !self.can_remap(x2apic) {
            return Err(Error::Unsupported);
        }
        self.stop_firmware_queue(hardware)?;
        let [frame, status, table] = allocate_all(hardware)?;
        if self.queue.is_none() {
            hardware.write(QUEUE_TAIL, 0, true);
            hardware.write(QUEUE_ADDRESS, frame, true);
            Self::command(hardware, QUEUE_ON)?;
            self.queue = Some(Queue {
                frame,
                status,
                tail: 0,
            });
        } else {
            hardware.free(frame);
            hardware.free(status);
        }
        let mode = if x2apic { X2APIC_MODE } else { 0 };
        hardware.write(REMAP_TABLE, table | mode | REMAP_ENTRIES, true);
        Self::command(hardware, SET_REMAP_TABLE)?;
        self.submit(hardware, &[ENTRY_CACHE_DESCRIPTOR])?;
        Self::command(hardware, REMAP_ON)?;
        if !x2apic && Self::stop_compatibility_format(hardware).is_err() {
            Self::turn_off(hardware, REMAP_ON)?;
            hardware.free(table);
            return Err(Error::Timeout);
        }
        self.remapping = Some(Remapping { table, x2apic });
        Ok(())
    }

    pub fn remap(
        &mut self,
        hardware: &mut impl Hardware,
        index: u8,
        source: u16,
        vector: u8,
        destination: u32,
        level: bool,
    ) -> Result<u16, Error> {
        let remapping = self.remapping.ok_or(Error::Unsupported)?;
        let destination = if remapping.x2apic {
            Destination::X2Apic(destination)
        } else {
            Destination::XApic(destination as u8)
        };
        let entry = RemapEntry::new(source, vector, destination, level);
        let slot = low_slot(index.into());
        self.write_table(hardware, remapping.table, slot, 0);
        self.write_table(hardware, remapping.table, slot | 1, entry.high);
        self.write_table(hardware, remapping.table, slot, entry.low);
        self.submit(hardware, &[ENTRY_CACHE_DESCRIPTOR])?;
        Ok(u16::from(index))
    }

    fn submit(&mut self, hardware: &mut impl Hardware, descriptors: &[u64]) -> Result<(), Error> {
        let coherent = self.extended & COHERENT != 0;
        let queue = self.queue.as_mut().ok_or(Error::Unsupported)?;
        hardware.table(queue.status)[0] = 0;
        for (index, &low) in descriptors.iter().chain([&WAIT_DESCRIPTOR]).enumerate() {
            let high = if index == descriptors.len() {
                queue.status
            } else {
                0
            };
            *table_pair(hardware, queue.frame, queue.tail as usize) = [low, high];
            queue.tail = queue.tail.saturating_add(1) % QUEUE_ENTRIES;
        }
        if !coherent {
            hardware.flush(queue.frame);
            hardware.flush(queue.status);
        }
        let (status, tail) = (queue.status, queue.tail);
        hardware.write(QUEUE_TAIL, tail << 4, true);
        wait(|| hardware.load(status, 0) & 0xffff_ffff == 1)
    }

    /// Turns off, once the unit has worked through it, an invalidation queue the firmware left on:
    /// while it is on, register-based invalidation is not allowed and the queue cannot be moved.
    fn stop_firmware_queue(&self, hardware: &mut impl Hardware) -> Result<(), Error> {
        let status = hardware.read(STATUS, false) as u32 & ONE_SHOT;
        if self.queue.is_some() || status & QUEUE_ON == 0 {
            return Ok(());
        }
        wait(|| hardware.read(QUEUE_HEAD, true) == hardware.read(QUEUE_TAIL, true))?;
        hardware.write(COMMAND, u64::from(status & !QUEUE_ON), false);
        wait(|| hardware.read(STATUS, false) as u32 & QUEUE_ON == 0)
    }

    /// Turns off compatibility-format interrupts the firmware may have left on, as the status
    /// shows them once remapping is on: with them on, a unit in xAPIC mode lets interrupts that
    /// skip the remapping table through. In x2APIC mode the unit ignores them.
    fn stop_compatibility_format(hardware: &mut impl Hardware) -> Result<(), Error> {
        if hardware.read(STATUS, false) as u32 & COMPATIBILITY_FORMAT == 0 {
            return Ok(());
        }
        Self::turn_off(hardware, COMPATIBILITY_FORMAT)
    }

    /// Turns one persistent control off, in a write of its own.
    fn turn_off(hardware: &mut impl Hardware, bit: u32) -> Result<(), Error> {
        let status = hardware.read(STATUS, false) as u32 & ONE_SHOT;
        hardware.write(COMMAND, u64::from(status & !bit), false);
        wait(|| hardware.read(STATUS, false) as u32 & bit == 0)
    }

    fn command(hardware: &mut impl Hardware, bit: u32) -> Result<(), Error> {
        let status = hardware.read(STATUS, false) as u32 & ONE_SHOT;
        hardware.write(COMMAND, u64::from(status | bit), false);
        wait(|| hardware.read(STATUS, false) as u32 & bit != 0)
    }

    /// Makes entries that went from absent to present visible to the unit. Only a unit in caching
    /// mode may have cached the absent ones, so only it needs a full invalidation. Before `enable`
    /// the unit reads none of these tables, and `enable` invalidates everything.
    fn publish(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if !self.enabled {
            Ok(())
        } else if self.capability & CACHING_MODE != 0 {
            self.invalidate(hardware)
        } else {
            self.flush_writes(hardware)
        }
    }

    /// Empties the unit's write buffer, on units that need it before they see new table entries.
    fn flush_writes(&self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if self.capability & NEEDS_WRITE_FLUSH == 0 {
            return Ok(());
        }
        let status = hardware.read(STATUS, false) as u32 & ONE_SHOT;
        hardware.write(COMMAND, u64::from(status | FLUSH_WRITES), false);
        wait(|| hardware.read(STATUS, false) as u32 & FLUSH_WRITES == 0)
    }

    /// Returns `reads` and `writes`, the drain bits of one invalidation format, for what the unit
    /// can drain.
    const fn drain(&self, reads: u64, writes: u64) -> u64 {
        let reads = if self.capability & DRAINS_READS != 0 {
            reads
        } else {
            0
        };
        let writes = if self.capability & DRAINS_WRITES != 0 {
            writes
        } else {
            0
        };
        reads | writes
    }

    /// Drops every cached context and translation and waits until the unit reports it done. The
    /// unit drains the reads and writes it can, so DMA already translated with the old entries has
    /// finished too before their frames are reused.
    fn invalidate(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        self.flush_writes(hardware)?;
        if self.queue.is_some() {
            let iotlb = IOTLB_DESCRIPTOR | self.drain(1 << 7, 1 << 6);
            return self.submit(hardware, &[CONTEXT_DESCRIPTOR, iotlb]);
        }
        hardware.write(CONTEXT_COMMAND, INVALIDATE | CONTEXT_GLOBAL, true);
        wait(|| hardware.read(CONTEXT_COMMAND, true) & INVALIDATE == 0)?;
        if hardware.read(CONTEXT_COMMAND, true) & CONTEXT_DONE == 0 {
            return Err(Error::Unsupported);
        }
        let iotlb = registers::iotlb_register(self.extended);
        let request = INVALIDATE | IOTLB_GLOBAL | self.drain(1 << 49, 1 << 48);
        hardware.write(iotlb, request, true);
        wait(|| hardware.read(iotlb, true) & INVALIDATE == 0)?;
        if hardware.read(iotlb, true) & IOTLB_DONE == 0 {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}

/// The index of the low word of two-word entry `slot`; the high word follows it.
fn low_slot(slot: u16) -> usize {
    usize::from(slot).saturating_mul(2)
}

/// Entry `index` of the table at `frame`. Every caller passes an index below
/// 512: a slot from an 8-bit number, or a 9-bit page table index.
#[expect(
    clippy::indexing_slicing,
    reason = "every caller passes an index below 512"
)]
pub(crate) fn table_entry(hardware: &mut impl Hardware, frame: u64, index: usize) -> &mut u64 {
    &mut hardware.table(frame)[index]
}

/// Entry `slot` of a table that keeps two words per entry, as `[low, high]`.
/// Every caller passes a slot below 256: an 8-bit number or a ring position.
#[expect(
    clippy::indexing_slicing,
    reason = "every caller passes a slot below 256"
)]
pub(crate) fn table_pair(hardware: &mut impl Hardware, frame: u64, slot: usize) -> &mut [u64; 2] {
    &mut hardware.table(frame).as_chunks_mut::<2>().0[slot]
}

/// The 9-bit index of `address` in a page table at `level` (0 for the last).
pub(crate) fn page_index(address: u64, level: u32) -> usize {
    (address >> level_shift(level) & 0x1ff) as usize
}

/// How far a page table index at `level` is shifted in an address.
fn level_shift(level: u32) -> u32 {
    level.saturating_mul(9).saturating_add(12)
}

/// Allocates three frames, or none: any taken before one fails are freed.
pub(crate) fn allocate_all(hardware: &mut impl Hardware) -> Result<[u64; 3], Error> {
    let mut frames = [0; 3];
    for (taken, slot) in frames.iter_mut().enumerate() {
        let Some(frame) = hardware.allocate() else {
            frames
                .iter()
                .take(taken)
                .for_each(|&frame| hardware.free(frame));
            return Err(Error::NoMemory);
        };
        *slot = frame;
    }
    Ok(frames)
}

fn wait(mut done: impl FnMut() -> bool) -> Result<(), Error> {
    if (0..SPINS).any(|_| done()) {
        Ok(())
    } else {
        Err(Error::Timeout)
    }
}

fn release(hardware: &mut impl Hardware, frame: u64, level: u32) {
    if level > 0 {
        let children = hardware.table(frame).map(PageEntry);
        for entry in children
            .iter()
            .filter(|entry| entry.present() && !entry.is_large())
        {
            release(hardware, entry.frame(), level.saturating_sub(1));
        }
    }
    hardware.free(frame);
}

#[cfg(test)]
mod tests;
