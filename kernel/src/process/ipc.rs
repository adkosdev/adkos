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
    Call, Carried, Channel, Error, FOREVER, Inbox, MAX_MESSAGE, MAX_MESSAGE_HANDLES, Message,
    NO_HANDLE, Object, Owner, Rights, Service, System, UserAccess, message, peer, take_first,
    wait_set,
};

/// How many handles waiting and sending read from user memory at a time.
const WAIT_CHUNK: usize = 32;
const _: () = assert!(MAX_MESSAGE_HANDLES <= WAIT_CHUNK);

impl<L: Locks> System<L> {
    pub(super) fn pair(&mut self, call: &mut Call<'_, impl UserAccess>) -> Result<u64, Error> {
        let [first, second] = self.channel();
        let rights = Rights::READ.with(Rights::WRITE).with(Rights::TRANSFER);
        let Some(one) = self.grant(call.id, first, rights) else {
            self.retain(first);
            self.release(first);
            return Err(Error::NoMemory);
        };
        let Some(other) = self.grant(call.id, second, rights) else {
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

    pub(super) fn send(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        word: u64,
        list: u64,
    ) -> Result<u64, Error> {
        let (size, count) = message_counts(word, list)?;
        if size > MAX_MESSAGE {
            return Err(Error::BadAddress);
        }
        let (Object::Channel { id, end }, rights) =
            self.check(call, handle, Rights::WRITE, "send")?
        else {
            return Err(Error::WrongObject);
        };
        let sender = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        let owner = (call.id, sender.serial);
        let (closed, queued, most) = self
            .with_channel(id, |channel| {
                (
                    channel.peer_closed(end),
                    channel.queued(end, owner),
                    channel.most_handles(peer(end)),
                )
            })
            .ok_or(Error::BadHandle)?;
        if closed {
            return Err(Error::PeerClosed);
        }
        if count > most {
            return Err(Error::AccessDenied);
        }
        let chunk;
        let listed = if count == 0 {
            &[]
        } else {
            chunk = read_handles(call, list, 0, count)?;
            chunk.0.get(..chunk.1).unwrap_or_default()
        };
        self.check_listed(call, handle, listed)?;
        if !sender.may_queue(queued) {
            self.starve_handle(call.id, handle);
            return Err(Error::WouldBlock);
        }
        let mut slot = self.slot(call.id);
        let read = slot.front_mut().is_some_and(|message| {
            message.bytes.resize(size, 0);
            call.user.read_into(address, &mut message.bytes)
        });
        if !read {
            self.keep(owner, slot);
            return Err(Error::BadAddress);
        }
        let handles = self.lend_handles(call.id, listed);
        let moves_an_end = handles
            .iter()
            .flatten()
            .any(|(object, ..)| matches!(object, Object::Channel { .. }));
        if let Some(message) = slot.front_mut() {
            message.handles = handles;
            message.sender = Some(owner);
            message.rights = rights;
        }
        self.with_channel(id, |channel| channel.inbox_mut(peer(end)).append(&mut slot));
        if let Some(sender) = self.processes.get_mut(call.id) {
            sender.charge_message();
        }
        for &transfer in listed {
            self.forget_lost(call.id, transfer);
        }
        let receiver = Object::Channel { id, end: peer(end) };
        self.notify(receiver);
        self.signal(receiver, wait_set::READABLE);
        if moves_an_end {
            self.collect();
        }
        Ok(size as u64)
    }

    /// Checks that a message through `handle` may carry the handles `listed`:
    /// all of them the caller's to transfer, none twice, nor `handle` itself.
    fn check_listed(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        listed: &[u64],
    ) -> Result<(), Error> {
        for (index, &transfer) in listed.iter().enumerate() {
            let before = listed.get(..index).unwrap_or_default();
            if transfer == handle || before.contains(&transfer) {
                return Err(Error::AccessDenied);
            }
            self.check(call, transfer, Rights::TRANSFER, "transfer")?;
        }
        Ok(())
    }

    /// Takes the handles `listed`, which [`check_listed`](Self::check_listed)
    /// passed, from process `id` into a message. They stay in its quota.
    fn lend_handles(&mut self, id: u32, listed: &[u64]) -> Carried {
        let Some(process) = self.processes.get_mut(id).filter(|_| !listed.is_empty()) else {
            return Carried::new();
        };
        process.handles.with(|table| {
            let taken: Carried = listed.iter().map(|&handle| table.take(handle)).collect();
            let lent = table.lend(taken.len());
            debug_assert!(lent, "handles just taken leave their room");
            taken
        })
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
        if self.revoking.contains(&call.id) && !self.wakes.contains(&call.id) {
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
    /// already. It stays so until a wait gives it.
    pub(super) fn interrupted(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        number: u32,
    ) -> bool {
        let found = self.interrupts.get(&number);
        if found == Some(&Service::Given) {
            return false;
        }
        let found = found.is_some();
        if call.user.interrupted(number) {
            self.interrupts.insert(number, Service::Arrived);
            return true;
        }
        found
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
        if self.interrupts.get(&number) != Some(&Service::Given) {
            return Err(Error::NotFound);
        }
        self.interrupts.remove(&number);
        Ok(0)
    }

    fn ready(&mut self, call: &mut Call<'_, impl UserAccess>, object: Object) -> bool {
        match object {
            Object::Channel { id, end } => self
                .with_channel(id, |channel| {
                    !channel.inbox(end).is_empty() || channel.peer_closed(end)
                })
                .unwrap_or(true),
            Object::Interrupt { number } => {
                let arrived = self.interrupted(call, number);
                if arrived {
                    self.interrupts.insert(number, Service::Given);
                }
                arrived
            }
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
        room: u64,
        list: u64,
    ) -> Result<u64, Error> {
        let (capacity, count) = message_counts(room, list)?;
        let (id, end) = match self.check(call, handle, Rights::READ, "receive")? {
            (Object::Channel { id, end }, _) => (id, end),
            (Object::Pressure { id, serial }, _) => {
                let level = self.level((id, serial)).ok_or(Error::PeerClosed)?;
                if capacity < 8 || !call.user.write(address, &level.to_le_bytes()) {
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
                return if report.len() <= capacity && call.user.write(address, report) {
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
                let receiver = (process.serial, handles);
                channel.take_message(end, call, receiver, (address, capacity), (list, count))
            })
        })?;
        let Some(message) = slot.front() else {
            return Err(Error::WouldBlock);
        };
        let word = message::word(message.bytes.len(), message.handles.len());
        let result = message.rights.protocol().saturating_add(word);
        self.repay_message(message);
        if let Some(sender) = message.sender {
            self.keep(sender, slot);
            self.signal_room((id, peer(end)), sender);
        }
        Ok(result)
    }

    /// Sets the most handles a message sent to `handle`'s end may bring.
    pub(super) fn limit_handles(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        most: u64,
    ) -> Result<u64, Error> {
        let most = usize::try_from(most)
            .ok()
            .filter(|&most| most <= MAX_MESSAGE_HANDLES)
            .ok_or(Error::BadCall)?;
        let (Object::Channel { id, end }, _) = self.check(call, handle, Rights::READ, "admit")?
        else {
            return Err(Error::WrongObject);
        };
        self.with_channel(id, |channel| channel.set_most_handles(end, most))
            .ok_or(Error::BadHandle)?;
        Ok(0)
    }

    /// Drops the message `receive` would take next, and closes its handles.
    pub(super) fn discard_next(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
    ) -> Result<u64, Error> {
        let (Object::Channel { id, end }, _) = self.check(call, handle, Rights::READ, "discard")?
        else {
            return Err(Error::WrongObject);
        };
        let (slot, closed) = self
            .with_channel(id, |channel| {
                let closed = channel.peer_closed(end);
                (take_first(channel.inbox_mut(end)), closed)
            })
            .ok_or(Error::BadHandle)?;
        let sender = match slot.front() {
            Some(message) => message.sender,
            None if closed => return Err(Error::PeerClosed),
            None => return Err(Error::WouldBlock),
        };
        let objects = self.discard(&slot);
        if let Some(sender) = sender {
            self.keep(sender, slot);
            self.signal_room((id, peer(end)), sender);
        }
        if self.drop_references(objects) {
            self.collect();
        }
        Ok(0)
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

/// The bytes and handles a message `word` counts, whose handles are listed at
/// `list`: 0 when there are none.
fn message_counts(word: u64, list: u64) -> Result<(usize, usize), Error> {
    message::counts(word)
        .filter(|&(_, handles)| handles > 0 || list == 0)
        .ok_or(Error::BadCall)
}

/// Reads the handles of a list of `count` at `address` from index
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

/// The numbers that the handles `carried` get in `table`, in order, or
/// [`NO_HANDLE`] for one that expired.
fn new_numbers(carried: &Carried, table: &Table<Object>) -> [[u8; 8]; MAX_MESSAGE_HANDLES] {
    let mut numbers = [[0; 8]; MAX_MESSAGE_HANDLES];
    let mut vacancies = table.vacancies();
    for (number, handle) in numbers.iter_mut().zip(carried) {
        let vacancy = handle.and_then(|_| vacancies.next());
        *number = vacancy.unwrap_or(NO_HANDLE).to_le_bytes();
    }
    numbers
}

impl Channel {
    /// Takes the first message at `end`, as a list of its own, into the
    /// receiver's buffer at `address` of `capacity` bytes, and its handles
    /// into its `table`, writing their new numbers, or [`NO_HANDLE`] for one
    /// that expired, to the `list` with room for `count`. A message that does
    /// not fit stays queued. The handles of a message charged to the receiver
    /// itself, sent by it or by a program it started, already have their room
    /// in its quota, which the caller then repays.
    fn take_message(
        &mut self,
        end: usize,
        call: &mut Call<'_, impl UserAccess>,
        (serial, table): (u64, &mut Table<Object>),
        (address, capacity): (u64, usize),
        (list, count): (u64, usize),
    ) -> Result<Inbox, Error> {
        let Some(message) = self.inbox(end).front() else {
            return Err(if self.peer_closed(end) {
                Error::PeerClosed
            } else {
                Error::WouldBlock
            });
        };
        let arrived = message.handles.iter().flatten();
        let own = message.sender == Some((call.id, serial));
        let kept = if own { message.handles.len() } else { 0 };
        if message.bytes.len() > capacity
            || message.handles.len() > count
            || arrived.count() > table.spare().saturating_add(kept)
        {
            return Err(Error::NoMemory);
        }
        let numbers;
        let written = if message.handles.is_empty() {
            &[]
        } else {
            numbers = new_numbers(&message.handles, table);
            numbers.get(..message.handles.len()).unwrap_or_default()
        };
        if !call.user.write(address, &message.bytes)
            || !(written.is_empty() || call.user.write(list, written.as_flattened()))
        {
            return Err(Error::BadAddress);
        }
        for (number, handle) in written.iter().zip(&message.handles) {
            if let Some(handle) = handle {
                table.insert_at(le::u64(*number), *handle);
            }
        }
        Ok(take_first(self.inbox_mut(end)))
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
