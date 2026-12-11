//! Starting programs, and what happens when they exit or are killed.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{
    ArgumentsEvent, Call, Endorsement, Error, Event, Exit, ExitedEvent, FIRST_LAUNCHED, Image,
    KilledEvent, LAUNCH_SHARE, Launch, Launched, MAX_IMAGE, MAX_MESSAGE, Message, Object, Owner,
    PROGRAM_DOMAIN, Quota, RUNNABLE, Rights, Start, System, UNBOUNDED, UserAccess, store,
};

fn launch_options(call: &mut Call<'_, impl UserAccess>, address: u64) -> Result<Launch, Error> {
    call.user
        .read(address, Launch::SIZE)
        .and_then(|bytes| Launch::decode(&bytes))
        .ok_or(Error::BadAddress)
}

const fn share(spare: u64, asked: u64) -> u64 {
    if asked == 0 {
        spare / LAUNCH_SHARE
    } else {
        asked
    }
}

/// The largest signed program: an image of at most `MAX_IMAGE` bytes and its signature.
const MAX_SIGNED_IMAGE: u64 = MAX_IMAGE + adkos_sign::SIGNATURE as u64;

impl System {
    pub(super) fn spawn(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
        options: u64,
    ) -> Result<u64, Error> {
        let (Object::Launcher, _) = self.check(call, handle, Rights::WRITE, "spawn")? else {
            return Err(Error::WrongObject);
        };
        let options = launch_options(call, options)?;
        let name = RUNNABLE
            .iter()
            .any(|name| name.len() as u64 == len)
            .then(|| usize::try_from(len).ok())
            .flatten()
            .and_then(|len| call.user.read(address, len))
            .ok_or(Error::NotFound)?;
        let name = core::str::from_utf8(&name).map_err(|_| Error::NotFound)?;
        if !self.testing || !RUNNABLE.contains(&name) {
            return Err(Error::NotFound);
        }
        let image = adkos_initrd::files(self.programs)
            .find_map(|file| file.ok().filter(|file| file.name == name))
            .ok_or(Error::NotFound)?
            .data;
        self.launch(call, Image::Static(image), options, None)
    }

    pub(super) fn load(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
        options: u64,
    ) -> Result<u64, Error> {
        let (Object::Launcher, _) = self.check(call, handle, Rights::WRITE, "load")? else {
            return Err(Error::WrongObject);
        };
        let options = launch_options(call, options)?;
        if len <= adkos_sign::SIGNATURE as u64 || len > MAX_SIGNED_IMAGE {
            return Err(Error::BadAddress);
        }
        let bytes = usize::try_from(len)
            .ok()
            .and_then(|len| call.user.read(address, len))
            .ok_or(Error::BadAddress)?;
        let (image, signature) = bytes
            .split_last_chunk::<{ adkos_sign::SIGNATURE }>()
            .ok_or(Error::BadAddress)?;
        let mut message = Vec::from(PROGRAM_DOMAIN);
        message.extend_from_slice(&adkos_sign::sha512(image));
        let signed = self
            .program_keys
            .is_some_and(|keys| keys.accepts(adkos_keys::PROGRAMS, &message, signature));
        if !signed {
            call.user.audit(format_args!(
                "process {} loaded an unsigned program",
                call.id
            ));
            return Err(Error::AccessDenied);
        }
        self.launch(call, Image::Loaded(Arc::from(image)), options, None)
    }

    /// Starts the image at `address` if its SHA-512, computed here over the
    /// kernel's own copy, is the one the verifier declared after it.
    pub(super) fn endorse(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
        options: u64,
    ) -> Result<u64, Error> {
        let (Object::Endorser, _) = self.check(call, handle, Rights::WRITE, "endorse")? else {
            return Err(Error::WrongObject);
        };
        let options = launch_options(call, options)?;
        if len <= 64 || len > MAX_IMAGE.saturating_add(64) {
            return Err(Error::BadAddress);
        }
        let bytes = usize::try_from(len)
            .ok()
            .and_then(|len| call.user.read(address, len))
            .ok_or(Error::BadAddress)?;
        let (image, declared) = bytes.split_last_chunk::<64>().ok_or(Error::BadAddress)?;
        let computed = adkos_sign::sha512(image);
        if computed != *declared {
            call.user.audit(format_args!(
                "process {} endorsed an image whose hash differs",
                call.id
            ));
            return Err(Error::AccessDenied);
        }
        call.user.audit(format_args!(
            "process {} started a third-party program {:02x}{:02x}{:02x}{:02x}",
            call.id, computed[0], computed[1], computed[2], computed[3]
        ));
        let endorsement = Endorsement {
            by: call.id,
            image: computed,
        };
        self.launch(
            call,
            Image::Loaded(Arc::from(image)),
            options,
            Some(endorsement),
        )
    }

    fn arguments(
        call: &mut Call<'_, impl UserAccess>,
        (address, len): (u64, u64),
    ) -> Result<Option<Vec<u8>>, Error> {
        if len == 0 {
            return Ok(None);
        }
        let text = usize::try_from(len)
            .ok()
            .filter(|&len| len <= adkos_proto::process::MAX_ARGUMENTS)
            .and_then(|len| call.user.read(address, len))
            .ok_or(Error::BadAddress)?;
        let text = core::str::from_utf8(&text).map_err(|_| Error::BadAddress)?;
        let event = Event::Arguments(ArgumentsEvent::default().with_text(adkos_wire::Text(text)));
        encode(&event).map(Some)
    }

    fn lendable(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        asked: Quota,
        moved: usize,
    ) -> Result<Quota, Error> {
        let free = call.user.stats().free_kib / 4 / LAUNCH_SHARE;
        let caller = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        let remaining = caller.budget.saturating_sub(caller.used);
        let spare = caller
            .handles
            .spare()
            .saturating_add(moved)
            .saturating_sub(2) as u64;
        let quota = Quota {
            pages: if asked.pages == 0 {
                remaining.min(free)
            } else {
                asked.pages
            },
            handles: share(spare, asked.handles).max((moved as u64).saturating_add(1)),
            messages: share(caller.messages, asked.messages),
            programs: share(caller.programs.saturating_sub(1), asked.programs),
        };
        if quota.pages > remaining
            || quota.handles > spare
            || quota.messages > caller.messages
            || quota.programs >= caller.programs
        {
            call.user
                .audit(format_args!("process {} exceeded its quota", call.id));
            return Err(Error::NoMemory);
        }
        Ok(quota)
    }

    fn launch(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        image: Image,
        options: Launch,
        endorsed: Option<Endorsement>,
    ) -> Result<u64, Error> {
        let arguments = Self::arguments(call, options.arguments)?;
        let limit = self
            .processes
            .get(&call.id)
            .map_or(0, |caller| caller.handles.limit() as u64);
        if options.handles.1 >= limit {
            return Err(Error::BadAddress);
        }
        let moved = words(call, options.handles.0, options.handles.1)?;
        for (index, &handle) in moved.iter().enumerate() {
            if moved.iter().take(index).any(|&earlier| earlier == handle) {
                return Err(Error::AccessDenied);
            }
            let (object, _) = self.check(call, handle, Rights::TRANSFER, "transfer")?;
            if endorsed.is_some() && matches!(object, Object::Launcher | Object::Endorser) {
                return Err(Error::AccessDenied);
            }
        }
        let start = Start {
            parent: u32::try_from(moved.len()).map_err(|_| Error::BadAddress)?,
            arguments: u32::try_from(options.arguments.1).map_err(|_| Error::BadAddress)?,
        };
        let quota = self.lendable(call, options.quota, moved.len())?;
        let id = (FIRST_LAUNCHED..u32::MAX)
            .find(|id| !self.processes.contains_key(id) && !self.finished.contains_key(id))
            .ok_or(Error::NoMemory)?;
        self.create(id, quota);
        let (Some(mut caller), Some(mut child)) =
            (self.processes.remove(&call.id), self.processes.remove(&id))
        else {
            return Err(Error::BadHandle);
        };
        for &handle in &moved {
            if let Some(taken) = caller.handles.take(handle) {
                child.handles.insert(taken);
            }
        }
        let charged = if caller.budget == UNBOUNDED {
            0
        } else {
            quota.pages
        };
        let lent = Quota {
            pages: charged,
            programs: quota.programs.saturating_add(1),
            ..quota
        };
        caller.used = caller.used.saturating_add(lent.pages);
        caller.lent = caller.lent.saturating_add(lent.pages);
        caller
            .handles
            .lend(usize::try_from(quota.handles).unwrap_or(usize::MAX));
        caller.messages = caller.messages.saturating_sub(lent.messages);
        caller.programs = caller.programs.saturating_sub(lent.programs);
        let owner = (call.id, caller.serial);
        child.endorsed = endorsed;
        self.processes.insert(call.id, caller);
        self.processes.insert(id, child);
        let [parent, channel] = self.channel();
        let both = Rights::READ.with(Rights::WRITE);
        self.grant(id, channel, both);
        self.retain(channel);
        if let (Some(bytes), Object::Channel { id, end }) = (arguments.as_ref(), channel)
            && let Some(channel) = self.channel_at_mut(id)
        {
            channel.inbox_mut(end).push_back(Message {
                bytes: bytes.clone(),
                handles: Vec::new(),
                sender: None,
            });
        }
        let record = Exit {
            child: Some(id),
            endorsed,
            report: None,
            references: 1,
        };
        let exit = store(&mut self.exits, record);
        let process = Object::Process { id: exit };
        let watch = self.grant(call.id, process, Rights::ALL.without(Rights::MAP));
        let talk = self.grant(call.id, parent, both);
        self.launched.insert(
            id,
            Launched {
                channel,
                exit,
                parent: owner,
                lent,
            },
        );
        if let (Some(watch), Some(talk)) = (watch, talk)
            && call.user.start(id, image, start.word())
        {
            return Ok(watch | talk << 32);
        }
        self.unlaunch(call, id, &moved, [watch, talk]);
        Err(Error::NoMemory)
    }

    fn unlaunch(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        id: u32,
        moved: &[u64],
        granted: [Option<u64>; 2],
    ) {
        for handle in granted.into_iter().flatten() {
            let _ = self.close(call, handle);
        }
        if let (Some(mut caller), Some(mut child)) =
            (self.processes.remove(&call.id), self.processes.remove(&id))
        {
            for (slot, &handle) in moved.iter().enumerate() {
                if let Some(taken) = child.handles.take(slot as u64) {
                    caller.handles.place(handle, taken);
                }
            }
            self.processes.insert(call.id, caller);
            self.processes.insert(id, child);
        }
        self.finish(id, crate::UserRun::default());
    }

    pub(super) fn kill(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
    ) -> Result<u64, Error> {
        let (Object::Process { id }, _) = self.check(call, handle, Rights::WRITE, "kill")? else {
            return Err(Error::WrongObject);
        };
        if let Some(child) = self.exit(id).and_then(|exit| exit.child) {
            self.doomed.insert(child);
            self.waiting.remove(&child);
            self.wakes.push(child);
        }
        Ok(0)
    }

    pub(super) fn exit(&self, id: usize) -> Option<&Exit> {
        self.exits.get(id)?.as_ref()
    }

    pub(super) fn report(&mut self, exit: usize, outcome: Option<crate::UserOutcome>) {
        let killed = |code, fault| {
            Event::Killed(
                KilledEvent::default()
                    .with_code(code)
                    .with_fault(adkos_wire::Text(fault)),
            )
        };
        let event = match outcome {
            Some(crate::UserOutcome::Exited(code)) => {
                Event::Exited(ExitedEvent::default().with_code(code))
            }
            Some(crate::UserOutcome::Killed { fault, code, .. }) => killed(code, fault),
            None => killed(0, "not-started"),
        };
        let bytes = encode(&event)
            .or_else(|_| match event {
                Event::Killed(KilledEvent { code, .. }) => encode(&killed(code, "")),
                _ => Err(Error::BadAddress),
            })
            .unwrap_or_default();
        if let Some(Some(entry)) = self.exits.get_mut(exit) {
            entry.child = None;
            entry.report = Some(bytes);
            self.notify(Object::Process { id: exit });
        }
    }

    pub(super) fn repay(&mut self, (id, serial): Owner, lent: Quota) {
        let Some(process) = self
            .processes
            .get_mut(&id)
            .filter(|process| process.serial == serial)
        else {
            return;
        };
        process.used = process.used.saturating_sub(lent.pages);
        process.lent = process.lent.saturating_sub(lent.pages);
        process
            .handles
            .repay(usize::try_from(lent.handles).unwrap_or(usize::MAX));
        process.messages = process.messages.saturating_add(lent.messages);
        process.programs = process.programs.saturating_add(lent.programs);
    }

    /// Charges to `parent` what the ending process `id` still has out: messages not yet received and
    /// shared memory not yet freed. Returns that amount, which stays out of the parent's budget.
    pub(super) fn hand_over(&mut self, id: u32, parent: Owner) -> Quota {
        let mut kept = Quota::default();
        let Some(serial) = self.processes.get(&id).map(|process| process.serial) else {
            return kept;
        };
        let child = Some((id, serial));
        let messages = self
            .channels
            .iter_mut()
            .flatten()
            .flat_map(|channel| channel.inbox.iter_mut().flatten());
        for message in messages.filter(|message| message.sender == child) {
            message.sender = Some(parent);
            kept.messages = kept.messages.saturating_add(1);
        }
        for memory in self.memories.iter_mut().flatten() {
            if Some(memory.owner) == child {
                memory.owner = parent;
                kept.pages = kept.pages.saturating_add(memory.frames.len() as u64);
            }
        }
        kept
    }

    pub(super) fn repay_message(&mut self, message: &Message) {
        if let Some(sender) = message.sender {
            let lent = Quota {
                messages: 1,
                ..Quota::default()
            };
            self.repay(sender, lent);
        }
    }
}

fn words(
    call: &mut Call<'_, impl UserAccess>,
    address: u64,
    count: u64,
) -> Result<Vec<u64>, Error> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let bytes = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(8))
        .and_then(|len| call.user.read(address, len))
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

fn encode(event: &Event<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = alloc::vec![0; MAX_MESSAGE];
    let (len, _) = event
        .encode(adkos_proto::process::SINCE, &mut bytes, &mut [])
        .map_err(|_| Error::BadAddress)?;
    bytes.truncate(len);
    bytes.shrink_to_fit();
    Ok(bytes)
}
