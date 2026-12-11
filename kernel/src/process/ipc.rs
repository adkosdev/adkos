//! Channels and waiting: channel pairs, sending, and receiving and waiting
//! on channels, interrupts, process exits and memory pressure.

use alloc::vec::Vec;

use super::{
    Call, Error, FOREVER, Handle, MAX_HANDLES, MAX_MESSAGE, Message, NO_HANDLE, Object, Rights,
    System, UserAccess, peer, read_message,
};

impl System {
    pub(super) fn pair(&mut self, call: &mut Call<'_, impl UserAccess>) -> Result<u64, Error> {
        let [first, second] = self.channel();
        let rights = Rights::READ.with(Rights::WRITE).with(Rights::TRANSFER);
        let Some(one) = self.grant(call.id, first, rights) else {
            self.retain(first);
            self.release(first);
            return Err(Error::NoMemory);
        };
        let Some(other) = self.grant(call.id, second, rights) else {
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
        let process = self.processes.get_mut(&call.id).ok_or(Error::BadHandle)?;
        let object = process.handles.close(handle)?;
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
            .get_mut(&call.id)
            .and_then(|process| process.handles.take(handle))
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
        let moved: &[u64] = if transfer == NO_HANDLE {
            &[]
        } else {
            &[transfer]
        };
        self.enqueue(call, handle, (address, len), moved)
    }

    /// Sends a message with the handles listed at `handles`, as
    /// `count << 32 | len` says.
    pub(super) fn send_many(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        sizes: u64,
        handles: u64,
    ) -> Result<u64, Error> {
        let (len, count) = (sizes & 0xFFFF_FFFF, sizes >> 32);
        let count = usize::try_from(count)
            .ok()
            .filter(|&count| count <= MAX_HANDLES)
            .ok_or(Error::BadCall)?;
        let listed = read_words(call, handles, count)?;
        self.enqueue(call, handle, (address, len), &listed)
    }

    /// Checks everything a send needs before moving anything, so that a
    /// refused send leaves every handle with its sender.
    fn enqueue(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        (address, len): (u64, u64),
        moved: &[u64],
    ) -> Result<u64, Error> {
        let (Object::Channel { id, end }, _) = self.check(call, handle, Rights::WRITE, "send")?
        else {
            return Err(Error::WrongObject);
        };
        let channel = self.channel_at(id).ok_or(Error::BadHandle)?;
        if channel.peer_closed(end) {
            return Err(Error::PeerClosed);
        }
        let sender = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        if sender.messages == 0 {
            return Err(Error::WouldBlock);
        }
        let owner = (call.id, sender.serial);
        for (index, &transfer) in moved.iter().enumerate() {
            if transfer == handle
                || moved
                    .get(..index)
                    .is_some_and(|seen| seen.contains(&transfer))
            {
                return Err(Error::AccessDenied);
            }
            self.check(call, transfer, Rights::TRANSFER, "transfer")?;
        }
        let mut bytes = Vec::with_capacity(MAX_MESSAGE);
        bytes.extend_from_slice(&read_message(call, address, len)?);
        let mut handles = Vec::with_capacity(moved.len());
        for &transfer in moved {
            handles.push(Some(self.take(
                call,
                transfer,
                Rights::TRANSFER,
                "transfer",
            )?));
        }
        if let Some(channel) = self.channel_at_mut(id) {
            channel.inbox_mut(peer(end)).push_back(Message {
                bytes,
                handles,
                sender: Some(owner),
            });
        }
        if let Some(sender) = self.processes.get_mut(&call.id) {
            sender.messages = sender.messages.saturating_sub(1);
        }
        self.notify(Object::Channel { id, end: peer(end) });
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
            .get(&call.id)
            .map_or(0, |process| process.handles.limit());
        let count = usize::try_from(count)
            .ok()
            .filter(|&count| count <= limit)
            .ok_or(Error::BadAddress)?;
        let bytes = if count == 0 {
            Vec::new()
        } else {
            call.user
                .read(address, count.saturating_mul(8))
                .ok_or(Error::BadAddress)?
        };
        let mut objects = Vec::with_capacity(count);
        for chunk in bytes.chunks_exact(8) {
            let mut handle = [0; 8];
            handle.copy_from_slice(chunk);
            let (object, _) = self.check(call, u64::from_le_bytes(handle), Rights::READ, "wait")?;
            if !matches!(
                object,
                Object::Channel { .. }
                    | Object::Interrupt { .. }
                    | Object::Process { .. }
                    | Object::Pressure { .. }
            ) {
                return Err(Error::WrongObject);
            }
            objects.push(object);
        }
        for (index, &object) in objects.iter().enumerate() {
            if self.ready(call, object) {
                self.waiting.remove(&call.id);
                return Ok(Some(index as u64));
            }
        }
        if deadline != FOREVER && call.user.clock() >= deadline {
            self.waiting.remove(&call.id);
            return Err(Error::TimedOut);
        }
        self.waiting.insert(call.id, objects);
        if self
            .processes
            .get(&call.id)
            .is_some_and(|process| !process.revoked.is_empty())
            && !self.wakes.contains(&call.id)
        {
            self.wakes.push(call.id);
        }
        Ok(None)
    }

    fn ready(&self, call: &mut Call<'_, impl UserAccess>, object: Object) -> bool {
        match object {
            Object::Channel { id, end } => self
                .channel_at(id)
                .is_none_or(|channel| !channel.inbox(end).is_empty() || channel.peer_closed(end)),
            Object::Interrupt { number } => call.user.interrupted(number),
            Object::Process { id } => self.exit(id).is_none_or(|exit| exit.report.is_some()),
            Object::Pressure { id, serial } => {
                let free = call.user.stats().free_kib / 4;
                self.raised(call.id, (id, serial), free)
            }
            _ => false,
        }
    }

    pub(super) fn notify(&mut self, object: Object) {
        let woken = self
            .waiting
            .iter()
            .filter(|(_, objects)| objects.contains(&object))
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in woken {
            self.waiting.remove(&id);
            self.wakes.push(id);
        }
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
                let free = call.user.stats().free_kib / 4;
                let level = self.level((id, serial), free).ok_or(Error::PeerClosed)?;
                if capacity < 8
                    || !call.user.write(address, &level.to_le_bytes())
                    || !call.user.write(received, &NO_HANDLE.to_le_bytes())
                {
                    return Err(Error::BadAddress);
                }
                if let Some(process) = self.processes.get_mut(&call.id) {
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
        let message = self.head(id, end)?;
        let len = message.bytes.len() as u64;
        if len > capacity {
            return if call.user.write(received, &len.to_le_bytes()) {
                Err(Error::NoMemory)
            } else {
                Err(Error::BadAddress)
            };
        }
        if message.handles.len() > 1 {
            return Err(Error::BadCall);
        }
        self.may_receive(call.id, message)?;
        if !call.user.write(address, &message.bytes) {
            return Err(Error::BadAddress);
        }
        let process = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        let slot = match message.handles.first() {
            Some(Some(_)) => Some(process.handles.vacant().ok_or(Error::NoMemory)?),
            _ => None,
        };
        if !call
            .user
            .write(received, &slot.unwrap_or(NO_HANDLE).to_le_bytes())
        {
            return Err(Error::BadAddress);
        }
        let message = self.pop(id, end)?;
        if let (Some(Some(handle)), Some(process)) =
            (message.handles.first(), self.processes.get_mut(&call.id))
        {
            process.handles.insert(*handle);
        }
        self.repay_message(&message);
        Ok(message.bytes.len() as u64)
    }

    /// Receives a message and every handle it carries into the receiver's
    /// table, or nothing when either does not fit.
    pub(super) fn receive_many(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        capacities: u64,
        handles: u64,
    ) -> Result<u64, Error> {
        let (Object::Channel { id, end }, _) = self.check(call, handle, Rights::READ, "receive")?
        else {
            return Err(Error::WrongObject);
        };
        let (capacity, room) = (capacities & 0xFFFF_FFFF, capacities >> 32);
        let message = self.head(id, end)?;
        let (len, count) = (message.bytes.len() as u64, message.handles.len() as u64);
        let held = message.handles.iter().flatten().count();
        let process = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        self.may_receive(call.id, message)?;
        if len > capacity || count > room || held > process.handles.spare() {
            return if call.user.write(handles, &(len | count << 32).to_le_bytes()) {
                Err(Error::NoMemory)
            } else {
                Err(Error::BadAddress)
            };
        }
        if !call.user.write(address, &message.bytes) {
            return Err(Error::BadAddress);
        }
        let message = self.pop(id, end)?;
        let mut indexes = Vec::with_capacity(message.handles.len().saturating_mul(8));
        let process = self.processes.get_mut(&call.id).ok_or(Error::BadHandle)?;
        for moved in &message.handles {
            let index = moved
                .and_then(|handle| process.handles.insert(handle))
                .unwrap_or(NO_HANDLE);
            indexes.extend_from_slice(&index.to_le_bytes());
        }
        self.repay_message(&message);
        if call.user.write(handles, &indexes) {
            Ok(len | count << 32)
        } else {
            Err(Error::BadAddress)
        }
    }

    /// Drops the message at the head of the inbox, so that a message whose
    /// handles do not fit cannot block a server.
    pub(super) fn discard_head(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
    ) -> Result<u64, Error> {
        let (Object::Channel { id, end }, _) = self.check(call, handle, Rights::READ, "discard")?
        else {
            return Err(Error::WrongObject);
        };
        self.head(id, end)?;
        let message = self.pop(id, end)?;
        let objects = self.discard(alloc::vec![message]);
        if self.drop_references(objects) {
            self.collect();
        }
        Ok(0)
    }

    /// Refuses, keeping it queued, a message carrying a handle the receiver
    /// may not hold; the receiver can drop it with `DISCARD`.
    fn may_receive(&self, id: u32, message: &Message) -> Result<(), Error> {
        let process = self.processes.get(&id).ok_or(Error::BadHandle)?;
        let moved = message.handles.iter().flatten();
        moved
            .clone()
            .all(|&(object, ..)| process.may_hold(object))
            .then_some(())
            .ok_or(Error::AccessDenied)
    }

    fn head(&self, id: usize, end: usize) -> Result<&Message, Error> {
        let channel = self.channel_at(id).ok_or(Error::BadHandle)?;
        channel
            .inbox(end)
            .front()
            .ok_or(if channel.peer_closed(end) {
                Error::PeerClosed
            } else {
                Error::WouldBlock
            })
    }

    fn pop(&mut self, id: usize, end: usize) -> Result<Message, Error> {
        self.channel_at_mut(id)
            .and_then(|channel| channel.inbox_mut(end).pop_front())
            .ok_or(Error::WouldBlock)
    }
}

fn read_words(
    call: &mut Call<'_, impl UserAccess>,
    address: u64,
    count: usize,
) -> Result<Vec<u64>, Error> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let bytes = call
        .user
        .read(address, count.saturating_mul(8))
        .ok_or(Error::BadAddress)?;
    Ok(bytes
        .chunks_exact(8)
        .map(|chunk| {
            let mut word = [0; 8];
            word.copy_from_slice(chunk);
            u64::from_le_bytes(word)
        })
        .collect())
}
