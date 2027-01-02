//! Starting programs, and what happens when they exit or are killed.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec::Vec;

use adkos_abi::endorsed;
use adkos_bytes::le;
use adkos_protocols::process::{Fault, MAX_FAULT};
use adkos_wire::Text;

use crate::lock::Locks;
use crate::{Cause, Killed, UserOutcome, UserRun};

use super::{
    ArgumentsEvent, Call, Endorsement, Error, Event, Exit, ExitedEvent, FIRST_LAUNCHED, FOREVER,
    Image, KilledEvent, LAUNCH_SHARE, LEAST_TABLES, Launch, Launched, MAX_IMAGE, MAX_MESSAGE,
    MAX_PROCESSES, Message, Object, Owner, PAGE_BYTES, PROGRAM_DOMAIN, Quota, RUNNABLE, Rights,
    Start, System, UNBOUNDED, UserAccess, options_size, read_message, store, wait_set,
};

/// The most page tables a program is lent past its part of the caller's.
pub(super) const MOST_SMALL_TABLES: u64 = 256;

/// The options a caller passes at `address`, as long as they say they are.
pub(super) fn read_options(
    call: &mut Call<'_, impl UserAccess>,
    address: u64,
) -> Result<Vec<u8>, Error> {
    let first = call.user.read(address, 8).ok_or(Error::BadAddress)?;
    let size = options_size(&first)?;
    call.user.read(address, size).ok_or(Error::BadAddress)
}

fn launch_options(call: &mut Call<'_, impl UserAccess>, address: u64) -> Result<Launch, Error> {
    Launch::decode(&read_options(call, address)?)
}

const fn share(spare: u64, asked: u64) -> u64 {
    if asked == 0 {
        spare / LAUNCH_SHARE
    } else {
        asked
    }
}

/// The largest signed program: an image of at most `MAX_IMAGE` bytes and its signature.
pub(super) const MAX_SIGNED_IMAGE: u64 = MAX_IMAGE + adkos_sign::SIGNATURE as u64;

/// The same for a third party's program: its image and the image's hash.
pub(super) const MAX_ENDORSED_IMAGE: u64 = MAX_IMAGE + endorsed::HASH as u64;

impl<L: Locks> System<L> {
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
            let kind = "loaded an unsigned program";
            self.audit(call, kind, format_args!("{kind}"));
            return Err(Error::AccessDenied);
        }
        self.launch(call, Image::Loaded(Arc::from(image)), options, None)
    }

    /// Starts a third party's program from sealed memory, if the SHA-512 of
    /// its image is the one the verifier wrote after it.
    pub(super) fn endorse(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        memory: u64,
        len: u64,
        options: u64,
    ) -> Result<u64, Error> {
        let (Object::Endorser, _) = self.check(call, handle, Rights::WRITE, "endorse")? else {
            return Err(Error::WrongObject);
        };
        let options = launch_options(call, options)?;
        let bytes = self.sealed_bytes(call, memory, len)?;
        let (image, declared) = bytes
            .split_last_chunk::<{ endorsed::HASH }>()
            .ok_or(Error::BadAddress)?;
        if adkos_sign::sha512(image) != *declared {
            let kind = "endorsed a program whose hash differs";
            self.audit(call, kind, format_args!("{kind}"));
            return Err(Error::AccessDenied);
        }
        let endorsement = Endorsement {
            by: call.id,
            image: *declared,
        };
        let image = Image::Loaded(Arc::from(image));
        self.launch(call, image, options, Some(endorsement))
    }

    /// The first `len` bytes of sealed memory, which hold an image and its
    /// hash, read through a mapping of its own.
    fn sealed_bytes(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        len: u64,
    ) -> Result<Vec<u8>, Error> {
        let (Object::Memory { id }, _) = self.check(call, handle, Rights::READ, "endorse")? else {
            return Err(Error::WrongObject);
        };
        let memory = self.memory(id)?;
        if !memory.sealed {
            return Err(Error::AccessDenied);
        }
        if len <= endorsed::HASH as u64
            || len > MAX_ENDORSED_IMAGE
            || len.div_ceil(PAGE_BYTES) > memory.frames.len() as u64
        {
            return Err(Error::BadAddress);
        }
        let address = self.map_frames(call, id, false, FOREVER)?;
        let bytes = usize::try_from(len)
            .ok()
            .and_then(|len| call.user.read(address, len));
        self.unmap(call, address)?;
        bytes.ok_or(Error::BadAddress)
    }

    /// The message that gives a program its arguments, or `None` without any.
    /// They may hold a secret, so every copy made here is wiped when freed.
    fn arguments(
        call: &mut Call<'_, impl UserAccess>,
        (address, len): (u64, u64),
    ) -> Result<Option<Message>, Error> {
        if len == 0 {
            return Ok(None);
        }
        if len > adkos_protocols::process::MAX_ARGUMENTS as u64 {
            return Err(Error::BadAddress);
        }
        let text = read_message(call, address, len)?;
        let text = core::str::from_utf8(&text).map_err(|_| Error::BadAddress)?;
        let event = Event::Arguments(ArgumentsEvent::default().with_text(Text(text)));
        let mut message = Message::slot();
        encode_into(&event, &mut message.bytes)?;
        message.rights = Rights::PROTOCOL;
        Ok(Some(message))
    }

    fn lendable(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        asked: adkos_abi::Quota,
        moved: usize,
    ) -> Result<Quota, Error> {
        let free = call.user.stats().available / LAUNCH_SHARE;
        let caller = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        let remaining = caller.budget.saturating_sub(caller.used);
        let spare = caller
            .handles
            .with(|handles| handles.spare())
            .saturating_add(moved)
            .saturating_sub(2) as u64;
        let quota = Quota {
            pages: if asked.memory == 0 {
                (remaining / LAUNCH_SHARE).min(free)
            } else {
                asked.memory / PAGE_BYTES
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
            let kind = "exceeded its quota";
            self.audit(call, kind, format_args!("{kind}"));
            return Err(Error::NoMemory);
        }
        Ok(quota)
    }

    /// The page tables the caller lends a program it lends `pages` to: the
    /// same part of its own share, or more for a small program, which maps
    /// many small ranges, but then at most half of what the caller has left;
    /// never less than [`LEAST_TABLES`].
    fn lendable_tables(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        pages: u64,
    ) -> Result<u64, Error> {
        let tables = call.user.tables();
        let held = call.user.held();
        self.admit(call.id, held, tables);
        let caller = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        let remaining = caller.spare_tables();
        let part = u128::from(caller.table_budget)
            .saturating_mul(pages.into())
            .checked_div(caller.budget.into())
            .and_then(|part| u64::try_from(part).ok())
            .unwrap_or(0);
        if remaining < LEAST_TABLES {
            let kind = "exceeded its quota";
            self.audit(call, kind, format_args!("{kind}"));
            return Err(Error::NoMemory);
        }
        let small = (pages / 4).min(MOST_SMALL_TABLES).min(remaining / 2);
        Ok(part.max(small).clamp(LEAST_TABLES, remaining))
    }

    fn launch(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        image: Image,
        options: Launch,
        endorsed: Option<Endorsement>,
    ) -> Result<u64, Error> {
        let arguments = Self::arguments(call, options.arguments)?;
        let limit = self.processes.get(call.id).map_or(0, |caller| {
            caller.handles.with(|handles| handles.limit()) as u64
        });
        if options.handles.1 >= limit {
            return Err(Error::BadAddress);
        }
        let moved = words(call, options.handles.0, options.handles.1)?;
        for (index, &handle) in moved.iter().enumerate() {
            if moved.iter().take(index).any(|&earlier| earlier == handle) {
                return Err(Error::AccessDenied);
            }
            self.check(call, handle, Rights::TRANSFER, "transfer")?;
        }
        let start = Start {
            parent: u32::try_from(moved.len()).map_err(|_| Error::BadAddress)?,
            arguments: u32::try_from(options.arguments.1).map_err(|_| Error::BadAddress)?,
        };
        let quota = self.lendable(call, options.quota, moved.len())?;
        let tables = self.lendable_tables(call, quota.pages)?;
        let id = (FIRST_LAUNCHED..MAX_PROCESSES)
            .find(|id| !self.processes.contains_key(*id) && !self.finished.contains_key(id))
            .ok_or(Error::NoMemory)?;
        if !self.create(id, quota) {
            return Err(Error::NoMemory);
        }
        self.limit_tables(id, tables);
        let Some((caller, child)) = self.processes.pair_mut(call.id, id) else {
            self.processes.remove(id);
            return Err(Error::BadHandle);
        };
        child.quiet = caller.quiet.shared();
        child.endorsed = endorsed;
        for &handle in &moved {
            if let Some(taken) = caller.handles.with(|handles| handles.take(handle)) {
                child.handles.with(|handles| handles.insert(taken));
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
            .with(|handles| handles.lend(usize::try_from(quota.handles).unwrap_or(usize::MAX)));
        caller.lent_tables = caller.lent_tables.saturating_add(tables);
        caller.lend_messages(lent.messages);
        caller.programs = caller.programs.saturating_sub(lent.programs);
        let owner = (call.id, caller.serial);
        let [parent, channel] = self.channel();
        let both = Rights::READ.with(Rights::WRITE);
        self.grant(id, channel, both);
        self.retain(channel);
        if let (Some(message), Object::Channel { id, end }) = (arguments, channel) {
            self.with_channel(id, |channel| channel.inbox_mut(end).push_back(message));
        }
        let record = Exit {
            child: Some(id),
            report: None,
            references: 1,
            watchers: BTreeSet::new(),
        };
        let exit = store(&mut self.exits, record);
        let process = Object::Process { id: exit };
        let watch = self.grant(call.id, process, Rights::ALL.without(Rights::MAP));
        let talk = self.grant(call.id, parent, both.with(Rights::TRANSFER));
        self.launched.insert(
            id,
            Launched {
                channel,
                exit,
                parent: owner,
                lent,
                tables,
            },
        );
        if let (Some(watch), Some(talk)) = (watch, talk)
            && call.user.start(id, image, start.word())
        {
            for &handle in &moved {
                self.forget_lost(call.id, handle);
            }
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
            #[expect(
                clippy::let_underscore_must_use,
                reason = "it was granted just before, so it closes"
            )]
            let _ = self.close(call, handle);
        }
        if let Some((caller, child)) = self.processes.pair_mut(call.id, id) {
            for (slot, &handle) in moved.iter().enumerate() {
                if let Some(taken) = child.handles.with(|handles| handles.take(slot as u64)) {
                    caller.handles.with(|handles| handles.place(handle, taken));
                }
            }
        }
        self.finish(id, UserRun::default());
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
            self.stop_waiting(child);
            self.wakes.push(child);
        }
        Ok(0)
    }

    pub(super) fn exit(&self, id: usize) -> Option<&Exit> {
        self.exits.get(id)?.as_ref()
    }

    pub(super) fn report(&mut self, exit: usize, run: &UserRun) {
        let bytes = encode(&ended(run)).unwrap_or_default();
        if let Some(Some(entry)) = self.exits.get_mut(exit) {
            entry.child = None;
            entry.report = Some(bytes);
            self.notify(Object::Process { id: exit });
            self.signal(Object::Process { id: exit }, wait_set::READABLE);
        }
    }

    pub(super) fn repay(&mut self, (id, serial): Owner, lent: Quota) {
        let Some(process) = self
            .processes
            .get_mut(id)
            .filter(|process| process.serial == serial)
        else {
            return;
        };
        process.used = process.used.saturating_sub(lent.pages);
        process.lent = process.lent.saturating_sub(lent.pages);
        process
            .handles
            .with(|handles| handles.repay(usize::try_from(lent.handles).unwrap_or(usize::MAX)));
        process.messages = process.messages.saturating_add(lent.messages);
        process.programs = process.programs.saturating_add(lent.programs);
        self.feed(id);
        self.pressure_changed(id);
    }

    /// Gives `tables` page tables a program was lent back to its parent.
    pub(super) fn repay_tables(&mut self, (id, serial): Owner, tables: u64) {
        if let Some(process) = self
            .processes
            .get_mut(id)
            .filter(|process| process.serial == serial)
        {
            process.lent_tables = process.lent_tables.saturating_sub(tables);
            self.pressure_changed(id);
        }
    }

    /// Charges to `parent` what the ending process `id` still has out: messages
    /// not yet received, the handles in them and shared memory not yet freed.
    /// Returns that amount, which stays out of the parent's budget.
    pub(super) fn hand_over(&mut self, id: u32, parent: Owner) -> Quota {
        let mut kept = Quota::default();
        let Some(serial) = self.processes.get(id).map(|process| process.serial) else {
            return kept;
        };
        let child = Some((id, serial));
        let messages = self
            .channels
            .iter_mut()
            .flatten()
            .flat_map(|channel| channel.get_mut().inbox.iter_mut().flatten());
        for message in messages.filter(|message| message.sender == child) {
            message.sender = Some(parent);
            kept.messages = kept.messages.saturating_add(1);
            kept.handles = kept.handles.saturating_add(message.handles.len() as u64);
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
        let Some((id, serial)) = message.sender else {
            return;
        };
        if let Some(sender) = self
            .processes
            .get_mut(id)
            .filter(|process| process.serial == serial)
        {
            sender.messages = sender.messages.saturating_add(1);
            sender.unread = sender.unread.saturating_sub(1);
            sender
                .handles
                .with(|handles| handles.repay(message.handles.len()));
            self.feed(id);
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
    let (words, _) = bytes.as_chunks::<8>();
    Ok(words.iter().copied().map(le::u64).collect())
}

/// How a program ended, for whoever holds its process handle. Where it failed
/// is told from its start, so that it names the same instruction in every
/// run, whose layouts differ.
fn ended(run: &UserRun) -> Event<'static> {
    let killed = match run.outcome {
        Some(UserOutcome::Exited(code)) => {
            return Event::Exited(ExitedEvent::default().with_code(code));
        }
        Some(UserOutcome::Killed(killed)) => killed,
        None => Killed {
            cause: Cause::NotStarted,
            fault: "not-started",
            code: 0,
            at: None,
            address: None,
        },
    };
    let at = killed.at.and_then(|at| at.checked_sub(run.code));
    let name = Some(killed.fault).filter(|name| name.len() <= MAX_FAULT);
    let fault = Fault::default()
        .with_cause(killed.cause)
        .with_name(Text(name.unwrap_or_default()))
        .with_code(killed.code)
        .with_at(at.filter(|&at| at < run.size))
        .with_address(killed.address);
    Event::Killed(KilledEvent::default().with_fault(fault))
}

fn encode(event: &Event<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    encode_into(event, &mut bytes)?;
    bytes.shrink_to_fit();
    Ok(bytes)
}

/// Replaces what `bytes` holds with `event`. A slot's bytes have room for
/// it, so they stay where they are.
fn encode_into(event: &Event<'_>, bytes: &mut Vec<u8>) -> Result<(), Error> {
    bytes.clear();
    bytes.resize(MAX_MESSAGE, 0);
    let (len, _) = event
        .encode(adkos_protocols::process::SINCE, bytes, &mut [])
        .map_err(|_| Error::BadAddress)?;
    bytes.truncate(len);
    Ok(())
}
