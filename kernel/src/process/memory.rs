//! Memory: mappings, shared memory, the heap, charging pages to a process's
//! budget, pressure levels and revoking expired mappings.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use adkos_abi::{DmaOptions, map};
use alloc::vec::Vec;

use crate::lock::Locks;

use super::{
    Call, Error, FOREVER, MAX_ALLOCATION, MAX_MAPPINGS, MAX_SHARED, Mapping, Memory, NO_HANDLE,
    Object, PAGE_BYTES, RESERVE_PAGES, Rights, System, UserAccess, audit, launch::read_options,
    pages_in, pressure, pressure_level, store, tables_for,
};

impl<L: Locks> System<L> {
    pub(super) fn map(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        options: u64,
        physical: u64,
        kind: u64,
    ) -> Result<u64, Error> {
        let (object, rights) = self.check(call, handle, Rights::MAP, "map")?;
        if !is_kind(&object, kind) {
            return Err(Error::WrongObject);
        }
        let unread = match object {
            Object::Display(_) => options | physical,
            Object::Registers { .. } | Object::Memory { .. } => options,
            _ => 0,
        };
        if unread != 0 {
            return Err(Error::BadCall);
        }
        let until = self
            .processes
            .get(call.id)
            .and_then(|process| process.handles.with(|handles| handles.entry(handle)))
            .map_or(FOREVER, |(_, _, until)| until);
        match object {
            Object::Display(display) => {
                self.charge(call, 0, tables_for(display.size.div_ceil(PAGE_BYTES)))?;
                call.user
                    .map_device(display.base, display.size)
                    .ok_or(Error::NoMemory)
            }
            Object::Registers { base, size } => {
                if !call.user.write(physical, &[0; 8]) {
                    return Err(Error::BadAddress);
                }
                self.charge(call, 0, tables_for(size.div_ceil(PAGE_BYTES)))?;
                let address = call.user.map_registers(base, size).ok_or(Error::NoMemory)?;
                if call.user.write(physical, &size.to_le_bytes()) {
                    Ok(address)
                } else {
                    Err(Error::BadAddress)
                }
            }
            Object::Dma => {
                let asked = DmaOptions::decode(&read_options(call, options)?)?;
                let pages = asked.bytes.div_ceil(PAGE_BYTES);
                self.map_dma(call, pages, asked.last_address(), physical)
            }
            Object::Memory { id } => {
                let sealed = self.memory(id)?.sealed;
                let writable = rights.contains(Rights::WRITE) && !sealed;
                let refused = match kind {
                    map::LENT => !writable || until != FOREVER,
                    map::SEALED => !sealed || until != FOREVER,
                    _ => false,
                };
                if refused {
                    return Err(Error::AccessDenied);
                }
                self.map_memory(call, (id, until), writable, physical)
            }
            _ => Err(Error::WrongObject),
        }
    }

    pub(super) fn memory(&self, id: usize) -> Result<&Memory, Error> {
        let memory = self.memories.get(id).and_then(Option::as_ref);
        memory.ok_or(Error::BadHandle)
    }

    /// Maps `pages` of DMA memory for the caller's device, which reaches no
    /// address past `last`, and writes the one it uses at `bus`.
    fn map_dma(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        pages: u64,
        last: u64,
        bus: u64,
    ) -> Result<u64, Error> {
        if !call.user.write(bus, &[0; 8]) {
            return Err(Error::BadAddress);
        }
        self.charge(call, pages, tables_for(pages).saturating_mul(2))?;
        let mapped = call.user.map_memory(pages, last, self.device(call.id));
        if mapped.is_ok() || mapped == Err(true) {
            self.own(call.id, pages);
        } else {
            self.refund(call.id, pages);
        }
        let (address, device) = mapped.map_err(|_| Error::NoMemory)?;
        if call.user.write(bus, &device.to_le_bytes()) {
            Ok(address)
        } else {
            Err(Error::BadAddress)
        }
    }

    fn map_memory(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        (id, until): (usize, u64),
        writable: bool,
        size: u64,
    ) -> Result<u64, Error> {
        let count = self.memory(id)?.frames.len() as u64;
        let bytes = count.saturating_mul(PAGE_BYTES);
        if !call.user.write(size, &bytes.to_le_bytes()) {
            return Err(Error::BadAddress);
        }
        self.map_frames(call, id, writable, until)
    }

    /// Maps the shared memory `id` for the caller, and answers where.
    pub(super) fn map_frames(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        id: usize,
        writable: bool,
        until: u64,
    ) -> Result<u64, Error> {
        let process = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        let mappings = process.mapped.len().saturating_add(process.revoked.len());
        if mappings.saturating_add(process.reserved.len()) >= MAX_MAPPINGS {
            return Err(Error::NoMemory);
        }
        let count = self.memory(id)?.frames.len() as u64;
        self.charge(call, 0, tables_for(count))?;
        let address = call
            .user
            .map_shared(&self.memory(id)?.frames, writable)
            .ok_or(Error::NoMemory)?;
        if let Some(process) = self.processes.get_mut(call.id) {
            process.mapped.push(Mapping {
                memory: id,
                address,
                pages: count,
                until,
                writable,
            });
        }
        self.retain(Object::Memory { id });
        self.expiry = self.expiry.min(until);
        Ok(address)
    }

    #[must_use]
    pub fn revoking(&self) -> bool {
        !self.revoking.is_empty()
    }

    #[must_use]
    pub fn expiry(&self) -> u64 {
        self.expiry
    }

    pub fn tick(&mut self, id: u32, user: &mut impl UserAccess) {
        let mut call = Call { id, user };
        let now = call.user.clock();
        if now >= self.expiry {
            self.expire(&mut call, now);
        }
        let _ = self.unmap_revoked(&mut call);
    }

    pub(super) fn unmap_revoked(&mut self, call: &mut Call<'_, impl UserAccess>) -> bool {
        self.revoking.remove(&call.id);
        let Some(process) = self.processes.get_mut(call.id) else {
            return true;
        };
        let mut objects = Vec::new();
        let mut stuck = 0_usize;
        for mapping in core::mem::take(&mut process.revoked) {
            if call.user.reserve_shared(mapping.address, mapping.pages) {
                process.reserved.push((mapping.address, mapping.pages));
                objects.push(Object::Memory { id: mapping.memory });
            } else {
                stuck = stuck.saturating_add(1);
                process.mapped.push(mapping);
            }
        }
        if stuck > 0 {
            let detail = format_args!("killed: {stuck} expired mappings could not be closed");
            self.audit(call, "killed: expired mappings could not be closed", detail);
            self.doomed.insert(call.id);
        }
        self.drop_references(objects);
        stuck == 0
    }

    /// Unmaps the shared memory the caller mapped at `address`, or the
    /// reserved range an expired mapping left there.
    pub(super) fn unmap(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        address: u64,
    ) -> Result<u64, Error> {
        let process = self.processes.get_mut(call.id).ok_or(Error::BadHandle)?;
        if let Some(at) = process.mapped.iter().position(|m| m.address == address) {
            let pages = process.mapped.get(at).map_or(0, |mapping| mapping.pages);
            if !call.user.release_shared(address, pages) {
                return Err(Error::BadAddress);
            }
            let memory = process.mapped.swap_remove(at).memory;
            self.drop_references(Vec::from([Object::Memory { id: memory }]));
        } else {
            let at = process
                .reserved
                .iter()
                .position(|&(start, _)| start == address);
            let (_, pages) = *at
                .and_then(|at| process.reserved.get(at))
                .ok_or(Error::BadAddress)?;
            if !call.user.release_shared(address, pages) {
                return Err(Error::BadAddress);
            }
            process.reserved.retain(|&(start, _)| start != address);
        }
        Ok(0)
    }

    pub(super) fn share(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        bytes: u64,
    ) -> Result<u64, Error> {
        let pages = pages_in(bytes, MAX_SHARED)?;
        let process = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        if process.handles.with(|handles| handles.spare()) == 0 {
            return Err(Error::NoMemory);
        }
        self.charge(call, pages, 0)?;
        let Some(frames) = call.user.share(pages) else {
            self.refund(call.id, pages);
            return Err(Error::NoMemory);
        };
        let process = self.processes.get_mut(call.id).ok_or(Error::BadHandle)?;
        process.lent = process.lent.saturating_add(pages);
        let memory = Memory {
            frames,
            references: 0,
            owner: (call.id, process.serial),
            sealed: false,
        };
        let id = store(&mut self.memories, memory);
        self.grant(call.id, Object::Memory { id }, Rights::ALL)
            .ok_or(Error::NoMemory)
    }

    /// Seals memory the caller made. A mapping whose handle expired counts
    /// until it is closed, as its process may still write through it.
    pub(super) fn seal(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
    ) -> Result<u64, Error> {
        let (Object::Memory { id }, _) = self.check(call, handle, Rights::WRITE, "seal")? else {
            return Err(Error::WrongObject);
        };
        let serial = self.processes.get(call.id).map(|process| process.serial);
        let memory = self.memory(id)?;
        if serial.map(|serial| (call.id, serial)) != Some(memory.owner) {
            return Err(Error::AccessDenied);
        }
        let written = self
            .processes
            .values()
            .flat_map(|process| process.mapped.iter().chain(&process.revoked))
            .any(|mapping| mapping.memory == id && mapping.writable);
        if written {
            return Err(Error::WouldBlock);
        }
        if let Some(memory) = self.memories.get_mut(id).and_then(Option::as_mut) {
            memory.sealed = true;
        }
        Ok(0)
    }

    pub(super) fn allocate(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        bytes: u64,
        grown: u64,
    ) -> Result<u64, Error> {
        let pages = pages_in(bytes, MAX_ALLOCATION)?;
        let place = (grown != 0).then_some(grown);
        let process = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        let ends_there = |end| {
            let before = process.heap.range(..end).next_back();
            before.is_some_and(|(_, &stop)| stop == end)
        };
        if place.is_some_and(|end| !ends_there(end)) {
            return Err(Error::BadAddress);
        }
        self.charge(call, pages, tables_for(pages))?;
        let Some(address) = call.user.map_heap(pages, place) else {
            self.refund(call.id, pages);
            return Err(Error::NoMemory);
        };
        self.own(call.id, pages);
        if let Some(process) = self.processes.get_mut(call.id) {
            process.heap.insert(address, address.saturating_add(bytes));
        }
        Ok(address)
    }

    pub(super) fn free(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        address: u64,
        bytes: u64,
    ) -> Result<u64, Error> {
        let pages = pages_in(bytes, MAX_ALLOCATION)?;
        let end = address
            .checked_add(bytes)
            .filter(|_| address.is_multiple_of(PAGE_BYTES))
            .ok_or(Error::BadAddress)?;
        let process = self.processes.get_mut(call.id).ok_or(Error::BadHandle)?;
        let (&start, &stop) = process
            .heap
            .range(..=address)
            .next_back()
            .filter(|&(_, &stop)| end <= stop)
            .ok_or(Error::BadAddress)?;
        if !call.user.unmap_heap(address, pages) {
            return Err(Error::BadAddress);
        }
        process.heap.remove(&start);
        if start < address {
            process.heap.insert(start, address);
        }
        if end < stop {
            process.heap.insert(end, stop);
        }
        process.owned = process.owned.saturating_sub(pages);
        self.refund(call.id, pages);
        Ok(0)
    }

    /// Charges `pages` to the caller, if its share of the table zone also has
    /// room for the `tables` the call can add.
    fn charge(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        pages: u64,
        tables: u64,
    ) -> Result<(), Error> {
        let held = call.user.held();
        let counted = call.user.tables();
        self.admit(call.id, held, counted);
        let free = call.user.stats().available;
        let process = self.processes.get_mut(call.id).ok_or(Error::BadHandle)?;
        let used = process.used.saturating_add(pages);
        if used > process.budget
            || tables > process.spare_tables()
            || free.saturating_sub(pages) < RESERVE_PAGES
        {
            let kind = "exceeded its memory budget";
            let quiet = (call.id, Some(&process.quiet));
            audit::audit(call.user, quiet, self.testing, kind, format_args!("{kind}"));
            return Err(Error::NoMemory);
        }
        process.used = used;
        self.wake_pressure();
        Ok(())
    }

    pub(super) fn pressure(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
    ) -> Result<u64, Error> {
        let target = if handle == NO_HANDLE {
            call.id
        } else {
            let (Object::Process { id }, _) = self.check(call, handle, Rights::READ, "pressure")?
            else {
                return Err(Error::WrongObject);
            };
            self.exit(id)
                .and_then(|exit| exit.child)
                .ok_or(Error::PeerClosed)?
        };
        let serial = self.processes.get(target).ok_or(Error::PeerClosed)?.serial;
        let rights = Rights::READ.with(Rights::DUPLICATE).with(Rights::TRANSFER);
        self.grant(call.id, Object::Pressure { id: target, serial }, rights)
            .ok_or(Error::NoMemory)
    }

    pub(super) fn level(&self, (id, serial): (u32, u64)) -> Option<u64> {
        let process = self
            .processes
            .get(id)
            .filter(|process| process.serial == serial)?;
        let tables = process.table_budget.saturating_sub(process.spare_tables());
        Some(
            pressure_level(process.used, process.budget)
                .max(pressure_level(tables, process.table_budget)),
        )
    }

    pub(super) fn raised(&self, waiter: u32, target: (u32, u64)) -> bool {
        let seen = self
            .processes
            .get(waiter)
            .and_then(|process| process.seen.get(&target.1))
            .copied()
            .unwrap_or(pressure::NONE);
        self.level(target).is_none_or(|level| level > seen)
    }

    fn wake_pressure(&mut self) {
        let woken = self
            .waiting
            .iter()
            .filter(|&(&waiter, objects)| {
                objects.iter().any(|&object| match object {
                    Object::Pressure { id, serial } => self.raised(waiter, (id, serial)),
                    _ => false,
                })
            })
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in woken {
            self.stop_waiting(id);
            self.wakes.push(id);
        }
    }

    /// Counts `pages` charged to a process as frames of its address space.
    fn own(&mut self, id: u32, pages: u64) {
        if let Some(process) = self.processes.get_mut(id) {
            process.owned = process.owned.saturating_add(pages);
        }
    }

    /// Charges a process for the frames of the `held` in its address space
    /// that it did not ask for (its image and its stack), and tells whether
    /// its budget holds them and its share of the table zone its `tables`.
    /// The kernel calls it before a process runs and after each of its calls
    /// that may change them.
    pub fn admit(&mut self, id: u32, held: u64, tables: u64) -> bool {
        let Some(process) = self.processes.get_mut(id) else {
            return false;
        };
        let overhead = held.saturating_sub(process.owned);
        process.used = process
            .used
            .saturating_add(overhead)
            .saturating_sub(process.overhead);
        process.overhead = overhead;
        process.tables = tables;
        process.check_charges();
        let held = process.used <= process.budget
            && tables.saturating_add(process.lent_tables) <= process.table_budget;
        self.pressure_changed(id);
        held
    }

    fn refund(&mut self, id: u32, pages: u64) {
        if let Some(process) = self.processes.get_mut(id) {
            process.used = process.used.saturating_sub(pages);
        }
    }
}

/// Whether `object` is of the kind `MAP`'s caller expects (`adkos_abi::map`).
/// An object `MAP` cannot map passes here and is refused by `map` itself.
fn is_kind(object: &Object, kind: u64) -> bool {
    match object {
        Object::Display(_) => matches!(kind, map::ANY | map::DISPLAY),
        Object::Registers { .. } => matches!(kind, map::ANY | map::REGISTERS),
        Object::Dma => kind == map::DMA_WITHIN,
        Object::Memory { .. } => matches!(kind, map::ANY | map::MEMORY | map::LENT | map::SEALED),
        _ => true,
    }
}
