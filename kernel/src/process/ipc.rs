//! Channels and waiting: channel pairs, sending, and receiving and waiting
//! on channels, interrupts, process exits and memory pressure.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use alloc::vec::Vec;

use adkos_bytes::le;

use crate::lock::Locks;

use super::handles::Table;
use super::{
    CHANNEL_DEPTH, Call, Channel, Error, FOREVER, Handle, Inbox, MAX_MESSAGE, Message, NO_HANDLE,
    Object, Owner, Rights, System, UserAccess, peer, take_first, wait_set,
};

/// How many handles waiting reads from user memory at a time.
const WAIT_CHUNK: usize = 32;

impl<L: Locks> System<L> {
    pub(super) fn pair(&mut self, call: &mut Call<'_, impl UserAccess>) -> Result<u64, Error> {
        let ends = self.channel();
        let rights = Rights::READ.with(Rights::WRITE).with(Rights::TRANSFER);
        self.grant_pair(call, ends, [rights; 2])
    }

    /// Gives the caller a handle to each end of a new object, the second in
    /// the high half of the result, or to neither, which frees it.
    pub(super) fn grant_pair(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        [first, second]: [Object; 2],
        rights: [Rights; 2],
    ) -> Result<u64, Error> {
        let Some(one) = self.grant(call.id, first, rights[0]) else {
            self.retain(first);
            self.release(first);
            return Err(Error::NoMemory);
        };
        let Some(other) = self.grant(call.id, second, rights[1]) else {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "it was granted just above, so it closes"
            )]
            let _ = self.close(call, one);
            return Err(Error::NoMemory);
        };
        Ok(one | other << 32)
    }

    pub(super) fn close(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
    ) -> Result<u64, Error> {
        self.check(call, handle, Rights::NONE, "close")?;
        let process = self.processes.get_mut(call.id).ok_or(Error::BadHandle)?;
        let object = process.handles.with(|handles| handles.close(handle))?;
        self.forget_lost(call.id, handle);
        self.release(object);
        Ok(0)
    }

    fn take(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        needed: Rights,
        operation: &str,
    ) -> Result<Handle, Error> {
        self.check(call, handle, needed, operation)?;
        self.processes
            .get_mut(call.id)
            .and_then(|process| process.handles.with(|handles| handles.take(handle)))
            .ok_or(Error::BadHandle)
    }

    pub(super) fn send(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
        transfer: u64,
    ) -> Result<u64, Error> {
        let (Object::Channel { id, end }, rights) =
            self.check(call, handle, Rights::WRITE, "send")?
        else {
            return Err(Error::WrongObject);
        };
        let sender = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        let owner = (call.id, sender.serial);
        let (closed, queued) = self
            .with_channel(id, |channel| {
                (channel.peer_closed(end), channel.queued(end, owner))
            })
            .ok_or(Error::BadHandle)?;
        if closed {
            return Err(Error::PeerClosed);
        }
        if transfer == handle {
            return Err(Error::AccessDenied);
        }
        if transfer != NO_HANDLE {
            self.check(call, transfer, Rights::TRANSFER, "transfer")?;
        }
        if sender.messages == 0 || queued >= CHANNEL_DEPTH {
            self.starve_handle(call.id, handle);
            return Err(Error::WouldBlock);
        }
        let size = usize::try_from(len)
            .ok()
            .filter(|&size| size <= MAX_MESSAGE)
            .ok_or(Error::BadAddress)?;
        let mut slot = self.slot(call.id);
        let read = slot.front_mut().is_some_and(|message| {
            message.bytes.resize(size, 0);
            call.user.read_into(address, &mut message.bytes)
        });
        let handle = match (read, transfer) {
            (false, _) => Err(Error::BadAddress),
            (true, NO_HANDLE) => Ok(None),
            (true, _) => self
                .take(call, transfer, Rights::TRANSFER, "transfer")
                .map(Some),
        };
        let handle = match handle {
            Ok(handle) => handle,
            Err(error) => {
                self.keep(owner, slot);
                return Err(error);
            }
        };
        if let Some(message) = slot.front_mut() {
            message.handle = handle;
            message.sender = Some(owner);
            message.rights = rights;
        }
        self.with_channel(id, |channel| channel.inbox_mut(peer(end)).append(&mut slot));
        if let Some(sender) = self.processes.get_mut(call.id) {
            sender.messages = sender.messages.saturating_sub(1);
        }
        self.forget_lost(call.id, transfer);
        let receiver = Object::Channel { id, end: peer(end) };
        self.notify(receiver);
        self.signal(receiver, wait_set::READABLE);
        Ok(len)
    }

    pub(super) fn wait(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        address: u64,
        count: u64,
        deadline: u64,
    ) -> Result<Option<u64>, Error> {
        let limit = self
            .processes
            .get(call.id)
            .map_or(0, |process| process.handles.with(|handles| handles.limit()));
        let count = usize::try_from(count)
            .ok()
            .filter(|&count| count <= limit)
            .ok_or(Error::BadAddress)?;
        for start in (0..count).step_by(WAIT_CHUNK) {
            read_handles(call, address, start, count)?;
        }
        let mut objects = Vec::with_capacity(count);
        for start in (0..count).step_by(WAIT_CHUNK) {
            let (handles, read) = read_handles(call, address, start, count)?;
            for handle in handles.iter().take(read) {
                objects.push(self.waitable(call, *handle, Rights::READ)?);
            }
        }
        self.stop_waiting(call.id);
        for (index, &object) in objects.iter().enumerate() {
            if self.ready(call, object) {
                return Ok(Some(index as u64));
            }
        }
        self.block(call, objects, deadline)?;
        Ok(None)
    }

    /// Makes the caller wait on `objects`, none of which is ready, unless
    /// `deadline` has passed.
    pub(super) fn block(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        objects: Vec<Object>,
        deadline: u64,
    ) -> Result<(), Error> {
        if deadline != FOREVER && call.user.clock() >= deadline {
            return Err(Error::TimedOut);
        }
        self.start_waiting(call.id, objects);
        if self
            .processes
            .get(call.id)
            .is_some_and(|process| !process.revoked.is_empty())
            && !self.wakes.contains(&call.id)
        {
            self.wakes.push(call.id);
        }
        Ok(())
    }

    /// The object of `handle`, which must have the rights `needed` and be
    /// one a process can wait on.
    pub(super) fn waitable(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        needed: Rights,
    ) -> Result<Object, Error> {
        let (object, _) = self.check(call, handle, needed, "wait")?;
        if matches!(
            object,
            Object::Channel { .. }
                | Object::Interrupt { .. }
                | Object::Process { .. }
                | Object::Pressure { .. }
        ) {
            Ok(object)
        } else {
            Err(Error::WrongObject)
        }
    }

    /// Whether interrupt `number` arrived and its driver is not serving it
    /// already, which it is from now on.
    pub(super) fn interrupted(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        number: u32,
    ) -> bool {
        !self.serving.contains(&number)
            && call.user.interrupted(number)
            && self.serving.insert(number)
    }

    /// Ends the service of an interrupt, so that it can be given again.
    pub(super) fn confirm(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
    ) -> Result<u64, Error> {
        let (Object::Interrupt { number }, _) =
            self.check(call, handle, Rights::READ, "confirm")?
        else {
            return Err(Error::WrongObject);
        };
        if self.serving.remove(&number) {
            Ok(0)
        } else {
            Err(Error::NotFound)
        }
    }

    fn ready(&mut self, call: &mut Call<'_, impl UserAccess>, object: Object) -> bool {
        match object {
            Object::Channel { id, end } => self
                .with_channel(id, |channel| {
                    !channel.inbox(end).is_empty() || channel.peer_closed(end)
                })
                .unwrap_or(true),
            Object::Interrupt { number } => self.interrupted(call, number),
            Object::Process { id } => self.exit(id).is_none_or(|exit| exit.report.is_some()),
            Object::Pressure { id, serial } => self.raised(call.id, (id, serial)),
            _ => false,
        }
    }

    /// Wakes the processes waiting on `object`. A channel end lists its
    /// own waiters; the rarer objects are looked for among all of them.
    pub(super) fn notify(&mut self, object: Object) {
        if let Object::Channel { id, end } = object {
            let Some(waiters) =
                self.with_channel(id, |channel| core::mem::take(channel.waiters_mut(end)))
            else {
                return;
            };
            for waiter in waiters {
                if self.stop_waiting(waiter) {
                    self.wakes.push(waiter);
                }
            }
            return;
        }
        let woken = self
            .waiting
            .iter()
            .filter(|(_, objects)| objects.contains(&object))
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in woken {
            self.stop_waiting(id);
            self.wakes.push(id);
        }
    }

    /// Records that `id` waits on `objects`, and lists it once on each
    /// channel end among them. `id` was listed nowhere, so on an end it was
    /// already listed on in this call it is the last.
    fn start_waiting(&mut self, id: u32, objects: Vec<Object>) {
        for &object in &objects {
            if let Object::Channel { id: channel, end } = object {
                self.with_channel(channel, |channel| {
                    let waiters = channel.waiters_mut(end);
                    if waiters.last() != Some(&id) {
                        waiters.push(id);
                    }
                });
            }
        }
        self.waiting.insert(id, objects);
    }

    /// Ends the wait of `id`, if it waits, and takes it off every channel
    /// end it is listed on; whether it was waiting.
    pub(super) fn stop_waiting(&mut self, id: u32) -> bool {
        let Some(objects) = self.waiting.remove(&id) else {
            return false;
        };
        for object in objects {
            if let Object::Channel { id: channel, end } = object {
                self.with_channel(channel, |channel| {
                    leave(channel.waiters_mut(end), id);
                });
            }
        }
        true
    }

    pub(super) fn receive(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        capacity: u64,
        received: u64,
    ) -> Result<u64, Error> {
        let (id, end) = match self.check(call, handle, Rights::READ, "receive")? {
            (Object::Channel { id, end }, _) => (id, end),
            (Object::Pressure { id, serial }, _) => {
                let level = self.level((id, serial)).ok_or(Error::PeerClosed)?;
                if capacity < 8
                    || !call.user.write(address, &level.to_le_bytes())
                    || !call.user.write(received, &NO_HANDLE.to_le_bytes())
                {
                    return Err(Error::BadAddress);
                }
                if let Some(process) = self.processes.get_mut(call.id) {
                    process.seen.insert(serial, level);
                }
                return Ok(8);
            }
            (Object::Process { id }, _) => {
                let report = self
                    .exit(id)
                    .and_then(|exit| exit.report.as_ref())
                    .ok_or(Error::WouldBlock)?;
                return if report.len() as u64 <= capacity
                    && call.user.write(address, report)
                    && call.user.write(received, &NO_HANDLE.to_le_bytes())
                {
                    Ok(report.len() as u64)
                } else {
                    Err(Error::BadAddress)
                };
            }
            _ => return Err(Error::WrongObject),
        };
        let process = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        let channel = self.channel_lock(id).ok_or(Error::BadHandle)?;
        let slot = process.handles.with(|handles| {
            channel.with(|channel| {
                channel.take_message(end, call, handles, (address, capacity, received))
            })
        })?;
        let Some(message) = slot.front() else {
            return Err(Error::WouldBlock);
        };
        let len = message.bytes.len() as u64;
        let result = message.rights.protocol().saturating_add(len);
        self.repay_message(message);
        if let Some(sender) = message.sender {
            self.keep(sender, slot);
            self.signal_room((id, peer(end)), sender);
        }
        Ok(result)
    }

    /// A slot for a message `id` sends, as a list of exactly one message: a
    /// spare one of its own, or a new one.
    fn slot(&mut self, id: u32) -> Inbox {
        let spare = self
            .processes
            .get_mut(id)
            .map(|process| take_first(&mut process.spare));
        let mut slot = spare.unwrap_or_default();
        if slot.is_empty() {
            slot.push_back(Message::slot());
        }
        slot
    }

    /// Wipes the messages in `slots` and keeps them for their sender
    /// `owner`, one for each message it may still send, if it still runs;
    /// frees the rest.
    pub(super) fn keep(&mut self, (id, serial): Owner, mut slots: Inbox) {
        slots.iter_mut().for_each(Message::wipe);
        let Some(process) = self
            .processes
            .get_mut(id)
            .filter(|process| process.serial == serial)
        else {
            return;
        };
        let room = usize::try_from(process.messages)
            .unwrap_or(usize::MAX)
            .saturating_sub(process.spare.len());
        let _freed = slots.split_off(room.min(slots.len()));
        process.spare.append(&mut slots);
    }
}

/// Reads the handles of a wait list of `count` at `address` from index
/// `start`, at most [`WAIT_CHUNK`] of them, and says how many it read.
fn read_handles(
    call: &mut Call<'_, impl UserAccess>,
    address: u64,
    start: usize,
    count: usize,
) -> Result<([u64; WAIT_CHUNK], usize), Error> {
    let read = count.saturating_sub(start).min(WAIT_CHUNK);
    let mut bytes = [0; WAIT_CHUNK * 8];
    let at = address.saturating_add((start as u64).saturating_mul(8));
    let chunk = bytes.get_mut(..read.saturating_mul(8)).unwrap_or_default();
    if !call.user.read_into(at, chunk) {
        return Err(Error::BadAddress);
    }
    let mut handles = [0; WAIT_CHUNK];
    for (handle, word) in handles.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *handle = le::u64(*word);
    }
    Ok((handles, read))
}

impl Channel {
    /// Takes the first message at `end`, as a list of its own, into the
    /// receiver's buffer at `address` of `capacity` bytes, and its handle,
    /// if any, into `handles`, writing the new handle's number or
    /// [`NO_HANDLE`] at `received`. A message too long for the buffer stays
    /// queued and its length is written at `received` instead.
    fn take_message(
        &mut self,
        end: usize,
        call: &mut Call<'_, impl UserAccess>,
        handles: &mut Table<Object>,
        (address, capacity, received): (u64, u64, u64),
    ) -> Result<Inbox, Error> {
        let Some(message) = self.inbox(end).front() else {
            return Err(if self.peer_closed(end) {
                Error::PeerClosed
            } else {
                Error::WouldBlock
            });
        };
        let len = message.bytes.len() as u64;
        if len > capacity {
            return if call.user.write(received, &len.to_le_bytes()) {
                Err(Error::NoMemory)
            } else {
                Err(Error::BadAddress)
            };
        }
        if !call.user.write(address, &message.bytes) {
            return Err(Error::BadAddress);
        }
        let number = match message.handle {
            Some(_) => Some(handles.vacant().ok_or(Error::NoMemory)?),
            None => None,
        };
        if !call
            .user
            .write(received, &number.unwrap_or(NO_HANDLE).to_le_bytes())
        {
            return Err(Error::BadAddress);
        }
        let mut slot = take_first(self.inbox_mut(end));
        if let Some(handle) = slot.front_mut().and_then(|message| message.handle.take()) {
            handles.insert(handle);
        }
        Ok(slot)
    }
}

/// Takes `id` off a list of waiters. The list keeps room for at most four
/// times the waiters it holds, so room left by waiters that went is not kept
/// without a handle paying for it, and halves its room only past that, so
/// waiters coming and going do not reallocate it each time.
pub(super) fn leave(waiters: &mut Vec<u32>, id: u32) {
    waiters.retain(|&waiter| waiter != id);
    if waiters.len().saturating_mul(4) < waiters.capacity() {
        waiters.shrink_to(waiters.len().saturating_mul(2));
    }
}
