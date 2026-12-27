//! Attack: pending COB-6, mutants over the crate, every survivor killed

use alloc::vec::Vec;

use format::{FRAME, InterruptEntry, PageEntry, command, device};
use registers::{
    ENTRY, RING_LENGTH, ring_length, ring_offset, table_pages, with_ring_length, with_table_pages,
};

use crate::{
    Error, Hardware, allocate_all, fills_a_large_page, fits_frames, level_shift, page_index,
    table_entry, table_pair,
};

mod format;
mod registers;

const DEVICE_TABLE: u32 = 0x00;
const COMMAND_BUFFER: u32 = 0x08;
const EVENT_LOG: u32 = 0x10;
const CONTROL: u32 = 0x18;
/// While on, the exclusion range lets a device it covers (every device, by its `Allow` bit)
/// reach the range's memory without translation.
const EXCLUSION_BASE: u32 = 0x20;
const EXCLUSION_LIMIT: u32 = 0x28;
const EXTENDED_FEATURES: u32 = 0x30;
const COMMAND_HEAD: u32 = 0x2000;
const COMMAND_TAIL: u32 = 0x2008;
const EVENT_HEAD: u32 = 0x2010;
const EVENT_TAIL: u32 = 0x2018;
const STATUS: u32 = 0x2020;
/// `EventLogRun` and `CmdBufRun`: the unit still uses its event log or its command buffer.
const RINGS_RUNNING: u64 = 0b11 << 3;
const ENABLE: u64 = 1;
/// `IASup`: the unit takes `INVALIDATE_IOMMU_ALL`.
const INVALIDATE_ALL: u64 = 1 << 6;
const EVENT_LOG_ON: u64 = 1 << 2;
const COHERENT: u64 = 1 << 10;
const COMMANDS_ON: u64 = 1 << 12;
/// Device table entries invalidated in one submission, which leaves room in the ring for its wait.
const INVALIDATIONS: usize = 128;
const DEVICE_PAGES: u32 = 512;
const PAGE: u64 = 4096;
/// Device table entries are 32 bytes, so a page holds 128.
const PAGE_DEVICES: u64 = 128;
const LIMIT: u64 = 1 << 48;
/// Polls before a unit counts as hung; fewer under Miri, where each is slow.
const SPINS: u32 = if cfg!(miri) { 1_000 } else { 1_000_000 };

#[derive(Debug)]
struct Domain {
    source: u16,
    id: u16,
    table: u64,
    /// The other requester IDs `source`'s DMA may carry.
    aliases: Vec<u16>,
}

#[derive(Debug)]
pub struct AmdIommu {
    devices: u64,
    commands: u64,
    events: u64,
    status: u64,
    command_tail: u64,
    event_head: u64,
    waits: u64,
    domains: Vec<Domain>,
    interrupts: Option<Vec<(u16, u64)>>,
    enabled: bool,
    /// The unit holds this driver's device table but has not yet dropped what it cached before.
    stale: bool,
}

/// The bytes of registers this driver keeps for a unit, in whole pages.
pub const REGISTER_BYTES: u64 = 0x4000;

/// Whether the unit translates, through anyone's tables.
pub fn translating(hardware: &mut impl Hardware) -> bool {
    hardware.read(CONTROL, true) & ENABLE != 0
}

impl AmdIommu {
    pub fn new(hardware: &mut impl Hardware) -> Result<Self, Error> {
        let devices = hardware.allocate_run(DEVICE_PAGES).ok_or(Error::NoMemory)?;
        let [commands, events, status] = allocate_all(hardware).inspect_err(|_| {
            (0..u64::from(DEVICE_PAGES)).for_each(|page| hardware.free(device_page(devices, page)));
        })?;
        set_every_device(hardware, devices, device::DMA, device::BLOCKED);
        Ok(Self {
            devices,
            commands,
            events,
            status,
            command_tail: 0,
            event_head: 0,
            waits: 0,
            domains: Vec::new(),
            interrupts: None,
            enabled: false,
            stale: false,
        })
    }

    /// Takes over a unit that already runs with a device table, command buffer and event log of
    /// this driver's sizes, all in memory `kept` says nothing else will reuse (the tables the
    /// loader built), which saves building others. [`AmdIommu::enable`] still has it drop what it
    /// cached before the loader. `None` leaves the unit as it was, for [`AmdIommu::new`].
    pub fn adopt(hardware: &mut impl Hardware, kept: impl Fn(u64, u64) -> bool) -> Option<Self> {
        let devices = hardware.read(DEVICE_TABLE, true);
        let commands = hardware.read(COMMAND_BUFFER, true);
        let events = hardware.read(EVENT_LOG, true);
        let sized = table_pages(devices) == u64::from(DEVICE_PAGES)
            && ring_length(commands) == RING_LENGTH
            && ring_length(events) == RING_LENGTH;
        let (devices, commands, events) = (devices & FRAME, commands & FRAME, events & FRAME);
        let owned = kept(devices, u64::from(DEVICE_PAGES).saturating_mul(PAGE))
            && kept(commands, PAGE)
            && kept(events, PAGE);
        if !(translating(hardware) && sized && owned) {
            return None;
        }
        Some(Self {
            devices,
            commands,
            events,
            status: hardware.allocate()?,
            command_tail: ring_offset(hardware.read(COMMAND_TAIL, true)),
            event_head: ring_offset(hardware.read(EVENT_HEAD, true)),
            waits: 0,
            domains: Vec::new(),
            interrupts: None,
            enabled: true,
            stale: true,
        })
    }

    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    /// Translates through the kernel's own device table, which blocks every device not attached.
    /// A refused call leaves the unit's old cached entries in force; calling again retries
    /// dropping them, and `Ok` means they are gone.
    pub fn enable(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if !self.enabled {
            self.take_over(hardware)?;
        }
        if self.stale {
            self.invalidate_every_device(hardware)?;
            let ids: Vec<u16> = self.domains.iter().map(|domain| domain.id).collect();
            ids.into_iter()
                .try_for_each(|id| self.submit(hardware, &[command::invalidate_pages(id)]))?;
            self.stale = false;
        }
        Ok(())
    }

    /// Gives the unit this driver's tables and turns it on. A unit that already translates never
    /// stops: its device table is swapped in one write, before its rings, which may only change
    /// once the unit no longer uses them.
    fn take_over(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        let translation = hardware.read(CONTROL, true) & ENABLE;
        let table = with_table_pages(self.devices, u64::from(DEVICE_PAGES));
        hardware.write(DEVICE_TABLE, table, true);
        hardware.write(CONTROL, translation, true);
        hardware.write(EXCLUSION_BASE, 0, true);
        hardware.write(EXCLUSION_LIMIT, 0, true);
        self.stale = true;
        if !(0..SPINS).any(|_| hardware.read(STATUS, true) & RINGS_RUNNING == 0) {
            return Err(Error::Timeout);
        }
        hardware.write(COMMAND_BUFFER, with_ring_length(self.commands), true);
        hardware.write(EVENT_LOG, with_ring_length(self.events), true);
        for pointer in [COMMAND_HEAD, COMMAND_TAIL, EVENT_HEAD, EVENT_TAIL] {
            hardware.write(pointer, 0, true);
        }
        self.command_tail = 0;
        self.event_head = 0;
        hardware.write(
            CONTROL,
            COMMANDS_ON | EVENT_LOG_ON | COHERENT | ENABLE,
            true,
        );
        self.enabled = true;
        Ok(())
    }

    /// Drops every device table entry the unit cached, since giving it a new table does not:
    /// an entry the firmware left could otherwise keep translating into memory the kernel reuses.
    fn invalidate_every_device(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if hardware.read(EXTENDED_FEATURES, true) & INVALIDATE_ALL != 0 {
            return self.submit(hardware, &[command::invalidate_all()]);
        }
        (0..=u16::MAX).step_by(INVALIDATIONS).try_for_each(|first| {
            let commands: [[u64; 2]; INVALIDATIONS] = core::array::from_fn(|index| {
                let offset = u16::try_from(index).unwrap_or(0);
                command::invalidate_device(first.saturating_add(offset))
            });
            self.submit(hardware, &commands)
        })
    }

    #[must_use]
    pub const fn remapping(&self) -> bool {
        self.interrupts.is_some()
    }

    #[must_use]
    pub const fn can_remap(destination: u32) -> bool {
        destination < 0xff
    }

    /// Blocks every device's interrupts until [`AmdIommu::remap`] remaps them. On failure the unit
    /// goes on blocking their DMA; one that already did not answer never blocks their interrupts.
    pub fn start_remapping(
        &mut self,
        hardware: &mut impl Hardware,
        destination: u32,
    ) -> Result<(), Error> {
        if self.interrupts.is_some() {
            return Ok(());
        }
        if !Self::can_remap(destination) {
            return Err(Error::Unsupported);
        }
        self.enable(hardware)?;
        self.check_interrupts(hardware, device::INTERRUPTS_BLOCKED);
        self.stale = true;
        if let Err(error) = self.enable(hardware) {
            self.check_interrupts(hardware, 0);
            return Err(error);
        }
        self.interrupts = Some(Vec::new());
        Ok(())
    }

    fn check_interrupts(&self, hardware: &mut impl Hardware, control: u64) {
        set_every_device(hardware, self.devices, device::INTERRUPTS, control);
    }

    pub fn remap(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        vector: u8,
        destination: u32,
    ) -> Result<(), Error> {
        let Some(destination) = u8::try_from(destination)
            .ok()
            .filter(|_| Self::can_remap(destination))
        else {
            return Err(Error::Unsupported);
        };
        let tables = self.interrupts.as_mut().ok_or(Error::Unsupported)?;
        let known = tables.iter().find(|&&(owner, _)| owner == source);
        let (table, fresh) = match known {
            Some(&(_, table)) => (table, false),
            None => (hardware.allocate().ok_or(Error::NoMemory)?, true),
        };
        let entry = InterruptEntry::new(vector, destination);
        let slot = table_entry(hardware, table, usize::from(vector / 2));
        let shift = u32::from(vector % 2) * 32;
        *slot = *slot & !(0xffff_ffff << shift) | u64::from(entry.0) << shift;
        hardware.flush(table);
        if fresh {
            tables.push((source, table));
            let (frame, entry) = self.device_entry(hardware, source);
            entry[device::INTERRUPTS] = device::interrupts_remapped(table);
            hardware.flush(frame);
        }
        self.submit(
            hardware,
            &[
                command::invalidate_device(source),
                command::invalidate_interrupts(source),
            ],
        )
    }

    pub fn attach(&mut self, hardware: &mut impl Hardware, source: u16) -> Result<(), Error> {
        if self.domains.iter().any(|domain| domain.source == source) {
            return Ok(());
        }
        if self.claimed(source) {
            return Err(Error::Shared);
        }
        let id =
            u16::try_from(self.domains.len().saturating_add(1)).map_err(|_| Error::NoDomains)?;
        let table = hardware.allocate().ok_or(Error::NoMemory)?;
        self.domains.push(Domain {
            source,
            id,
            table,
            aliases: Vec::new(),
        });
        self.point(hardware, source, id, table)
    }

    /// Points `alias`, another requester ID `source`'s DMA may carry, at `source`'s domain.
    pub fn alias(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        alias: u16,
    ) -> Result<(), Error> {
        let claimed = self.claimed(alias);
        let domain = self.domain(source).ok_or(Error::Unsupported)?;
        if alias == source || domain.aliases.contains(&alias) {
            return Ok(());
        }
        if claimed {
            return Err(Error::Shared);
        }
        domain.aliases.push(alias);
        let (id, table) = (domain.id, domain.table);
        self.point(hardware, alias, id, table)
    }

    /// Whether `requester` already leads to a domain.
    fn claimed(&self, requester: u16) -> bool {
        self.domains
            .iter()
            .any(|domain| domain.source == requester || domain.aliases.contains(&requester))
    }

    fn domain(&mut self, source: u16) -> Option<&mut Domain> {
        self.domains
            .iter_mut()
            .find(|domain| domain.source == source)
    }

    /// Points `source`'s device table entry at `table`, in domain `id`. The domain word is written
    /// first, so the translation turns on with it; see [`device::DOMAIN`] for ATS.
    fn point(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        id: u16,
        table: u64,
    ) -> Result<(), Error> {
        let (frame, entry) = self.device_entry(hardware, source);
        entry[device::DOMAIN] = device::domain(id);
        entry[device::DMA] = device::translated(table);
        hardware.flush(frame);
        self.submit(
            hardware,
            &[
                command::invalidate_device(source),
                command::invalidate_pages(id),
            ],
        )
    }

    /// The frame holding `source`'s device table entry, and the entry itself.
    #[expect(
        clippy::indexing_slicing,
        reason = "the slot is below PAGE_DEVICES, the entries in a page"
    )]
    fn device_entry<'a>(
        &self,
        hardware: &'a mut impl Hardware,
        source: u16,
    ) -> (u64, &'a mut [u64; device::WORDS]) {
        let source = u64::from(source);
        let frame = device_page(self.devices, source / PAGE_DEVICES);
        let slot = (source % PAGE_DEVICES) as usize;
        (
            frame,
            &mut hardware.table(frame).as_chunks_mut::<{ device::WORDS }>().0[slot],
        )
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
    /// invalidation for them all. Where they fill a large page, they take one entry; no
    /// other call may then map part of it.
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
        if fills_a_large_page(address, frames) {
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
        let domain = self.domain(source).ok_or(Error::Unsupported)?;
        let (table, id) = (domain.table, domain.id);
        let size = 1_u64 << level_shift(last);
        let bytes = count.checked_mul(size).ok_or(Error::Unsupported)?;
        if address.checked_add(bytes).is_none_or(|end| end > LIMIT) || !address.is_multiple_of(size)
        {
            return Err(Error::Unsupported);
        }
        let mut written = None;
        let filled = (address..)
            .step_by(size as usize)
            .zip(pages)
            .try_for_each(|(at, page)| {
                let frame = table_for(hardware, table, at, last)?;
                if let Some(full) = written.replace(frame).filter(|&full| full != frame) {
                    hardware.flush(full);
                }
                let slot = table_entry(hardware, frame, page_index(at, last));
                let old = PageEntry(*slot);
                if old.present() && !old.is_page() {
                    return Err(Error::Unsupported);
                }
                *slot = PageEntry::page(page).0;
                Ok(())
            });
        if let Some(frame) = written {
            hardware.flush(frame);
        }
        let seen = self.submit(hardware, &[command::invalidate_pages(id)]);
        filled.and(seen)
    }

    pub fn clear(&mut self, hardware: &mut impl Hardware, source: u16) -> Result<(), Error> {
        let Some(domain) = self.domain(source) else {
            return Ok(());
        };
        let fresh = hardware.allocate().ok_or(Error::NoMemory)?;
        let (old, id) = (domain.table, domain.id);
        domain.table = fresh;
        let requesters: Vec<u16> = [source].iter().chain(&domain.aliases).copied().collect();
        requesters
            .into_iter()
            .try_for_each(|requester| self.point(hardware, requester, id, fresh))?;
        release(hardware, old, 3);
        Ok(())
    }

    pub fn fault(&mut self, hardware: &mut impl Hardware) -> Option<(u16, u64)> {
        let tail = ring_offset(hardware.read(EVENT_TAIL, true));
        let mut found = None;
        while found.is_none() && self.event_head != tail {
            let index = (self.event_head / 8) as usize;
            let (event, address) = (
                hardware.load(self.events, index),
                hardware.load(self.events, index.saturating_add(1)),
            );
            self.event_head = ring_offset(self.event_head.saturating_add(ENTRY));
            found = format::page_fault(event, address);
        }
        hardware.write(EVENT_HEAD, self.event_head, true);
        found
    }

    /// Queues `commands` and a completion wait, once the unit has read every earlier command (an
    /// adopted unit may still hold some) so that none is overwritten, and waits for it. A unit
    /// that does not hold this driver's tables yet has nothing of them cached to drop.
    fn submit(&mut self, hardware: &mut impl Hardware, commands: &[[u64; 2]]) -> Result<(), Error> {
        if !self.enabled {
            return if self.stale {
                Err(Error::Timeout)
            } else {
                Ok(())
            };
        }
        if !(0..SPINS).any(|_| ring_offset(hardware.read(COMMAND_HEAD, true)) == self.command_tail)
        {
            return Err(Error::Timeout);
        }
        self.waits = self.waits.wrapping_add(1).max(1);
        let token = self.waits;
        for &[low, high] in commands.iter().chain(&[command::wait(self.status, token)]) {
            let slot = (self.command_tail / 16) as usize;
            *table_pair(hardware, self.commands, slot) = [low, high];
            self.command_tail = ring_offset(self.command_tail.saturating_add(ENTRY));
        }
        hardware.flush(self.commands);
        hardware.write(COMMAND_TAIL, self.command_tail, true);
        let status = self.status;
        if (0..SPINS).any(|_| hardware.load(status, 0) == token) {
            Ok(())
        } else {
            Err(Error::Timeout)
        }
    }
}

/// The frame of page `page` of the device table at `devices`.
const fn device_page(devices: u64, page: u64) -> u64 {
    devices.saturating_add(page.saturating_mul(PAGE))
}

/// Sets word `word` of every device table entry to `value`.
#[expect(
    clippy::indexing_slicing,
    reason = "every caller passes a word below device::WORDS"
)]
fn set_every_device(hardware: &mut impl Hardware, devices: u64, word: usize, value: u64) {
    for page in 0..u64::from(DEVICE_PAGES) {
        let frame = device_page(devices, page);
        for entry in hardware.table(frame).as_chunks_mut::<{ device::WORDS }>().0 {
            entry[word] = value;
        }
        hardware.flush(frame);
    }
}

/// The table at level `last` under `table` that holds the entry of `address`, with those above
/// it made if missing. `Unsupported` where a large page covers `address`.
fn table_for(
    hardware: &mut impl Hardware,
    table: u64,
    address: u64,
    last: u32,
) -> Result<u64, Error> {
    let mut frame = table;
    for level in (last.saturating_add(1)..4).rev() {
        let index = page_index(address, level);
        let entry = PageEntry(*table_entry(hardware, frame, index));
        frame = if entry.is_page() {
            return Err(Error::Unsupported);
        } else if entry.present() {
            entry.frame()
        } else {
            let child = hardware.allocate().ok_or(Error::NoMemory)?;
            *table_entry(hardware, frame, index) = PageEntry::table(child, u64::from(level)).0;
            hardware.flush(frame);
            child
        };
    }
    Ok(frame)
}

fn release(hardware: &mut impl Hardware, frame: u64, level: u32) {
    if level > 0 {
        let children = hardware.table(frame).map(PageEntry);
        for entry in children
            .iter()
            .filter(|entry| entry.present() && !entry.is_page())
        {
            release(hardware, entry.frame(), level.saturating_sub(1));
        }
    }
    hardware.free(frame);
}

#[cfg(test)]
mod tests;
