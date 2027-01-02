//! Wait sets: what a process watches is registered once, and collecting
//! costs by the sources that became ready, not by those registered.
//!
//! A source lists the registrations that watch it, and a set lists its
//! registrations with something to report. Each is in that list once however
//! often its source signals, so a flood of signals takes no memory. Every
//! list is a tree that gives its room back, so ending a registration costs
//! little and leaves nothing behind.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::lock::Locks;

use super::launch::read_options;
use super::{
    CHANNEL_DEPTH, Call, Error, Object, Owner, Rights, System, UserAccess, peer, store, wait_set,
};
use wait_set::{CLOSED, Event, LEVEL, MAX_EVENTS, MAX_WATCHES, READABLE, Registration, WRITABLE};

/// A registration as its source and its process list it: the wait set and
/// its number there.
pub(super) type Watcher = (usize, u64);

#[derive(Debug)]
struct Watch {
    object: Object,
    asked: Registration,
    /// The signals to report that came since the last report.
    pending: u64,
    /// Its turn among those of its set with something to report.
    turn: Option<u64>,
}

#[derive(Debug)]
pub(super) struct WaitSet {
    owner: Owner,
    /// Boxed, because a tree takes room for eleven even to hold one.
    watches: BTreeMap<u64, Box<Watch>>,
    /// The registrations with something to report, by turn.
    ready: BTreeMap<u64, u64>,
    /// The interrupts watched and by whom, which the kernel looks at when
    /// the set is collected.
    interrupts: BTreeSet<(u32, u64)>,
    /// How many registrations it ever had, and how many turns it gave.
    given: (u64, u64),
}

impl WaitSet {
    const fn new(owner: Owner) -> Self {
        Self {
            owner,
            watches: BTreeMap::new(),
            ready: BTreeMap::new(),
            interrupts: BTreeSet::new(),
            given: (0, 0),
        }
    }

    /// Adds `watch` and returns its number, which is never used again and
    /// never zero.
    fn add(&mut self, watch: Watch) -> u64 {
        self.given.0 = self.given.0.saturating_add(1);
        let number = self.given.0;
        if let Object::Interrupt { number: line } = watch.object {
            self.interrupts.insert((line, number));
        }
        self.watches.insert(number, Box::new(watch));
        number
    }

    /// Ends registration `number`, with what it had to report.
    fn remove(&mut self, number: u64) -> Option<Watch> {
        let watch = self.watches.remove(&number)?;
        if let Object::Interrupt { number: line } = watch.object {
            self.interrupts.remove(&(line, number));
        }
        if let Some(turn) = watch.turn {
            self.ready.remove(&turn);
        }
        Some(*watch)
    }

    /// Notes `signals` for registration `number`, and tells whether it has
    /// any to report.
    fn note(&mut self, number: u64, signals: u64) -> bool {
        let Some(watch) = self.watches.get_mut(&number) else {
            return false;
        };
        watch.pending |= signals & (watch.asked.signals | CLOSED);
        if watch.pending == 0 {
            return false;
        }
        if watch.turn.is_none() {
            self.given.1 = self.given.1.saturating_add(1);
            watch.turn = Some(self.given.1);
            self.ready.insert(self.given.1, number);
        }
        true
    }
}

impl<L: Locks> System<L> {
    pub(super) fn wait_set(&mut self, call: &mut Call<'_, impl UserAccess>) -> Result<u64, Error> {
        let serial = self.processes.get(call.id).ok_or(Error::BadHandle)?.serial;
        let id = store(&mut self.wait_sets, WaitSet::new((call.id, serial)));
        let rights = Rights::READ.with(Rights::WRITE);
        let granted = self.grant(call.id, Object::WaitSet { id }, rights);
        if granted.is_none() {
            self.drop_set(id);
        }
        granted.ok_or(Error::NoMemory)
    }

    pub(super) fn register_source(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        options: u64,
    ) -> Result<u64, Error> {
        let id = self.check_set(call, handle, Rights::WRITE, "register")?;
        let asked = Registration::decode(&read_options(call, options)?)?;
        let object = self.watchable(call, asked)?;
        if asked.signals & WRITABLE != 0 && !matches!(object, Object::Channel { .. }) {
            return Err(Error::WrongObject);
        }
        if asked.mode == LEVEL && matches!(object, Object::Interrupt { .. }) {
            return Err(Error::BadCall);
        }
        if self.watches_of(call.id, object) >= MAX_WATCHES {
            return Err(Error::NoMemory);
        }
        let process = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        if !process.handles.with(|handles| handles.lend(1)) {
            return Err(Error::NoMemory);
        }
        let watch = Watch {
            object,
            asked,
            pending: 0,
            turn: None,
        };
        let number = self.set(id).ok_or(Error::BadHandle)?.add(watch);
        self.list((object, asked.point), (id, number));
        if let Object::Pressure { id, .. } = object {
            self.pressure_changed(id);
        }
        if let Some(process) = self.processes.get_mut(call.id) {
            process.registered.insert((asked.handle, id, number));
        }
        let now = self.signals(call.id, object, asked.point);
        self.mark((id, number), now);
        self.starve(call.id, (id, number));
        Ok(number)
    }

    /// The object `asked` names, which its handle must allow to watch. Only a
    /// timeline has points to wait for.
    fn watchable(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        asked: Registration,
    ) -> Result<Object, Error> {
        let needed = needed(asked.signals);
        match self.check(call, asked.handle, needed, "watch")?.0 {
            timeline @ Object::Timeline { .. } => Ok(timeline),
            _ if asked.point != 0 => Err(Error::WrongObject),
            _ => self.waitable(call, asked.handle, needed),
        }
    }

    /// Lists `watcher` at its source.
    fn list(&mut self, (object, point): (Object, u64), watcher: Watcher) {
        if let Object::Timeline { id, .. } = object {
            self.with_timeline_watchers(id, |listed| listed.insert((point, watcher)));
        } else {
            self.with_watchers(object, |listed| listed.insert(watcher));
        }
    }

    /// Takes `watcher` off the list of its source.
    fn unlist(&mut self, (object, point): (Object, u64), watcher: Watcher) {
        if let Object::Timeline { id, .. } = object {
            self.with_timeline_watchers(id, |listed| listed.remove(&(point, watcher)));
        } else {
            self.with_watchers(object, |listed| listed.remove(&watcher));
        }
    }

    /// Every registration that watches `object`.
    fn listed(&mut self, object: Object) -> Option<Vec<Watcher>> {
        if let Object::Timeline { id, .. } = object {
            let watchers = |&(_, watcher): &(u64, Watcher)| watcher;
            self.with_timeline_watchers(id, |listed| listed.iter().map(watchers).collect())
        } else {
            self.with_watchers(object, |listed| listed.iter().copied().collect())
        }
    }

    /// How many registrations of process `owner` watch `object`. An
    /// interrupt has no list of them, since nobody else pays for them.
    fn watches_of(&mut self, owner: u32, object: Object) -> usize {
        self.listed(object).map_or(0, |watchers| {
            let mine = |&(id, _): &Watcher| self.set(id).is_some_and(|set| set.owner.0 == owner);
            watchers.iter().map(mine).filter(|&mine| mine).count()
        })
    }

    pub(super) fn unregister_source(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        number: u64,
    ) -> Result<u64, Error> {
        let id = self.check_set(call, handle, Rights::WRITE, "unregister")?;
        if self.end_watch((id, number)) {
            Ok(0)
        } else {
            Err(Error::NotFound)
        }
    }

    /// Writes the events of a set at `address`, or makes the caller wait for
    /// one and returns `None`. An event leaves the set once it is written.
    pub(super) fn collect_events(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        (address, room): (u64, u64),
        deadline: u64,
    ) -> Result<Option<u64>, Error> {
        let id = self.check_set(call, handle, Rights::READ, "collect")?;
        let room = u32::try_from(room).map_err(|_| Error::BadCall)?;
        if room == 0 {
            return Err(Error::BadCall);
        }
        self.stop_waiting(call.id);
        self.poll_interrupts(call, id);
        let mut written = 0_u64;
        let ready = self.set(id).map_or(0, |set| set.ready.len());
        for _ in 0..ready {
            if written >= u64::from(room).min(MAX_EVENTS as u64) {
                break;
            }
            let Some(event) = self.next_event(call.id, id) else {
                continue;
            };
            let words = event.words().map(u64::to_le_bytes);
            let at = address.saturating_add(written.saturating_mul(size_of_val(&words) as u64));
            if !call.user.write(at, words.as_flattened()) {
                self.mark((id, event.registration), event.signals);
                return if written == 0 {
                    Err(Error::BadAddress)
                } else {
                    Ok(Some(written))
                };
            }
            written = written.saturating_add(1);
            self.repeat(id, event);
        }
        if written > 0 {
            return Ok(Some(written));
        }
        self.block(call, Vec::from([Object::WaitSet { id }]), deadline)?;
        Ok(None)
    }

    /// Takes the first registration of set `id` that has something to
    /// report, with those of its signals that still hold. `None` when none
    /// does any more.
    fn next_event(&mut self, owner: u32, id: usize) -> Option<Event> {
        let set = self.set(id)?;
        let (_, registration) = set.ready.pop_first()?;
        let watch = set.watches.get_mut(&registration)?;
        watch.turn = None;
        let pending = core::mem::take(&mut watch.pending);
        let (object, asked) = (watch.object, watch.asked);
        let holds = match object {
            Object::Interrupt { .. } => READABLE,
            _ => self.signals(owner, object, asked.point),
        };
        self.starve(owner, (id, registration));
        let signals = pending & holds;
        let value = match object {
            Object::Timeline { id, .. } => self.timeline_state(id).unwrap_or_default(),
            _ => 0,
        };
        (signals != 0).then_some(Event {
            key: asked.key,
            signals,
            value,
            registration,
        })
    }

    /// Lists the registration of `event` as ready again if it reports for as
    /// long as a signal lasts. Ends the one that asked to hear once of a
    /// point, which comes only once.
    fn repeat(&mut self, id: usize, event: Event) {
        let watcher = (id, event.registration);
        let Some(watch) = self.registration(watcher) else {
            return;
        };
        if watch.asked.mode == LEVEL {
            if let Some(set) = self.set(id) {
                set.note(event.registration, event.signals);
            }
        } else if matches!(watch.object, Object::Timeline { .. }) {
            self.end_watch(watcher);
        }
    }

    /// Looks at each interrupt set `id` watches, once, and tells all that
    /// watch it there.
    fn poll_interrupts(&mut self, call: &mut Call<'_, impl UserAccess>, id: usize) {
        let Some(set) = self.set(id) else {
            return;
        };
        let watched = core::mem::take(&mut set.interrupts);
        let mut last = None;
        for &(line, registration) in &watched {
            let came = match last {
                Some((looked, came)) if looked == line => came,
                _ => call.user.interrupted(line),
            };
            last = Some((line, came));
            if came {
                set.note(registration, READABLE);
            }
        }
        set.interrupts = watched;
    }

    /// The signals that hold for `object` now, as process `owner` sees it
    /// when it waits for `point`. An interrupt has none: looking at one takes
    /// it.
    pub(super) fn signals(&self, owner: u32, object: Object, point: u64) -> u64 {
        let when = |holds, signal| if holds { signal } else { 0 };
        match object {
            Object::Channel { id, end } => {
                let sender = self.processes.get(owner);
                self.with_channel(id, |channel| {
                    let closed = channel.peer_closed(end);
                    let room = sender.is_some_and(|sender| {
                        !closed && sender.may_queue(channel.queued(end, (owner, sender.serial)))
                    });
                    when(!channel.inbox(end).is_empty(), READABLE)
                        | when(room, WRITABLE)
                        | when(closed, CLOSED)
                })
                .unwrap_or(CLOSED)
            }
            Object::Process { id } => self
                .exit(id)
                .map_or(CLOSED, |exit| when(exit.report.is_some(), READABLE)),
            Object::Pressure { id, serial } => {
                let gone = self.level((id, serial)).is_none();
                when(gone, CLOSED) | when(!gone && self.raised(owner, (id, serial)), READABLE)
            }
            Object::Timeline { id, .. } => self.timeline_signals(id, point),
            _ => 0,
        }
    }

    /// Tells every registration that watches `object` of `signals`.
    pub(super) fn signal(&mut self, object: Object, signals: u64) {
        self.signal_to(object, signals, None);
    }

    /// Tells the registrations that watch `object` of `signals`, only those
    /// of `owner` if one is given.
    fn signal_to(&mut self, object: Object, signals: u64, owner: Option<Owner>) {
        let Some(watchers) = self
            .with_watchers(object, core::mem::take)
            .filter(|watchers| !watchers.is_empty())
        else {
            return;
        };
        for &watcher in &watchers {
            let told = owner.is_none() || self.set(watcher.0).map(|set| set.owner) == owner;
            if told {
                self.mark(watcher, signals);
            }
        }
        self.with_watchers(object, |listed| *listed = watchers);
    }

    /// Notes `signals` for a registration and wakes its process if that
    /// waits on the set.
    pub(super) fn mark(&mut self, (id, registration): Watcher, signals: u64) {
        let Some(set) = self.set(id) else {
            return;
        };
        let (owner, _) = set.owner;
        if set.note(registration, signals)
            && self
                .waiting
                .get(&owner)
                .is_some_and(|objects| objects.contains(&Object::WaitSet { id }))
        {
            self.stop_waiting(owner);
            self.wakes.push(owner);
        }
    }

    /// Signals that `end` of channel `id` has room again, if it had none for
    /// `sender` until one of its messages was received.
    pub(super) fn signal_room(&mut self, (id, end): (usize, usize), sender: Owner) {
        let watched = Object::Channel { id, end };
        let queued = self.with_channel(id, |channel| {
            (!channel.watchers_mut(end).is_empty()).then(|| channel.queued(end, sender))
        });
        let Some(Some(queued)) = queued else {
            return;
        };
        if queued.saturating_add(1) == CHANNEL_DEPTH {
            self.signal_to(watched, WRITABLE, Some(sender));
        }
        if queued == 0 {
            self.uncrowd(watched, sender.0);
        }
    }

    /// Tells the registrations of process `id` that watch `object`, where
    /// none of its messages waits any more, that were refused because one did.
    fn uncrowd(&mut self, object: Object, id: u32) {
        let listed = self.with_watchers(object, |watchers| watchers.clone());
        for watcher in listed.unwrap_or_default() {
            let process = self.processes.get_mut(id);
            if process.is_some_and(|process| process.crowded.remove(&watcher)) {
                self.mark(watcher, WRITABLE);
            }
        }
    }

    /// Remembers this registration of process `id` until it has messages to
    /// send there, if it cannot for want of them.
    fn starve(&mut self, id: u32, watcher: Watcher) {
        let Some(Object::Channel { id: channel, end }) =
            self.registration(watcher).map(|watch| watch.object)
        else {
            return;
        };
        let Some(serial) = self.processes.get(id).map(|process| process.serial) else {
            return;
        };
        let queued = self.with_channel(channel, |channel| channel.queued(end, (id, serial)));
        let (Some(queued), Some(process)) = (queued, self.processes.get_mut(id)) else {
            return;
        };
        if process.may_queue(queued) {
            return;
        }
        if queued == 0 {
            process.starved.insert(watcher);
        } else if queued < CHANNEL_DEPTH {
            process.crowded.insert(watcher);
        }
    }

    /// Remembers, as [`Self::starve`], for each registration of process `id`
    /// through `handle`, where a send was just refused.
    pub(super) fn starve_handle(&mut self, id: u32, handle: u64) {
        for watcher in self.registered(id, handle) {
            self.starve(id, watcher);
        }
    }

    /// Tells the registrations that waited for process `id` to have messages
    /// to send that it has enough for them.
    pub(super) fn feed(&mut self, id: u32) {
        let Some(process) = self
            .processes
            .get_mut(id)
            .filter(|process| process.messages > 0)
        else {
            return;
        };
        let mut fed = core::mem::take(&mut process.starved);
        if process.messages > process.unread {
            fed.append(&mut process.crowded);
        }
        for watcher in fed {
            self.mark(watcher, WRITABLE);
        }
    }

    /// Notes the memory pressure of process `id`, whose use or budget may
    /// have changed, and if it is higher than before signals it to those
    /// that watch it and last read a lower one. Nothing is noted while none
    /// watches it, so a registration asks for this once it is listed.
    pub(super) fn pressure_changed(&mut self, id: u32) {
        let watched = self
            .processes
            .get(id)
            .filter(|process| !process.watchers.is_empty());
        let Some(serial) = watched.map(|process| process.serial) else {
            return;
        };
        let target = (id, serial);
        let level = self.level(target).unwrap_or_default();
        let Some(process) = self.processes.get_mut(id) else {
            return;
        };
        if level <= core::mem::replace(&mut process.level, level) {
            return;
        }
        for watcher in process.watchers.clone() {
            let owner = self.set(watcher.0).map(|set| set.owner.0);
            if owner.is_some_and(|owner| self.raised(owner, target)) {
                self.mark(watcher, READABLE);
            }
        }
    }

    /// Ends the registrations through `handle` that its process may no
    /// longer make: the handle is gone or lost a right they need.
    pub(super) fn forget_lost(&mut self, id: u32, handle: u64) {
        let watchers = self.registered(id, handle);
        if watchers.is_empty() {
            return;
        }
        let rights = self
            .processes
            .get(id)
            .and_then(|process| process.handles.with(|handles| handles.get(handle)))
            .map(|(_, rights)| rights);
        for watcher in watchers {
            let asked = self
                .registration(watcher)
                .map_or(0, |watch| watch.asked.signals);
            let kept = rights.is_some_and(|rights| rights.contains(needed(asked)));
            if !kept {
                self.end_watch(watcher);
            }
        }
    }

    /// Ends the registrations of process `id` whose handles are gone.
    pub(super) fn forget_expired(&mut self, id: u32) {
        let handles = self.processes.get(id).map(|process| {
            let mut handles: Vec<u64> = process.registered.iter().map(|&(at, ..)| at).collect();
            handles.dedup();
            handles
        });
        for handle in handles.unwrap_or_default() {
            self.forget_lost(id, handle);
        }
    }

    /// The registrations of process `id` through `handle`.
    fn registered(&self, id: u32, handle: u64) -> Vec<Watcher> {
        self.processes.get(id).map_or_default(|process| {
            process
                .registered
                .range((handle, 0, 0)..=(handle, usize::MAX, u64::MAX))
                .map(|&(_, set, number)| (set, number))
                .collect()
        })
    }

    /// Frees wait set `id` with every registration in it.
    pub(super) fn drop_set(&mut self, id: usize) {
        while let Some(&number) = self
            .set(id)
            .and_then(|set| set.watches.first_key_value())
            .map(|(number, _)| number)
        {
            self.end_watch((id, number));
        }
        if let Some(slot) = self.wait_sets.get_mut(id) {
            *slot = None;
        }
    }

    /// Ends one registration, if it stands: takes it off its set, its source
    /// and its process, which gets its quota back.
    fn end_watch(&mut self, watcher: Watcher) -> bool {
        let Some(set) = self.set(watcher.0) else {
            return false;
        };
        let (owner, serial) = set.owner;
        let Some(watch) = set.remove(watcher.1) else {
            return false;
        };
        self.unlist((watch.object, watch.asked.point), watcher);
        if let Some(process) = self
            .processes
            .get_mut(owner)
            .filter(|process| process.serial == serial)
        {
            process.handles.with(|handles| handles.repay(1));
            process.starved.remove(&watcher);
            process.crowded.remove(&watcher);
            process
                .registered
                .remove(&(watch.asked.handle, watcher.0, watcher.1));
        }
        true
    }

    fn set(&mut self, id: usize) -> Option<&mut WaitSet> {
        self.wait_sets.get_mut(id)?.as_mut()
    }

    fn registration(&mut self, (id, number): Watcher) -> Option<&mut Watch> {
        self.set(id)?.watches.get_mut(&number).map(Box::as_mut)
    }

    fn check_set(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        right: Rights,
        operation: &str,
    ) -> Result<usize, Error> {
        match self.check(call, handle, right, operation)? {
            (Object::WaitSet { id }, _) => Ok(id),
            _ => Err(Error::WrongObject),
        }
    }

    /// Runs `work` on the list of registrations that watch `object`, unless
    /// it is gone or is an interrupt, which a set polls.
    pub(super) fn with_watchers<R>(
        &mut self,
        object: Object,
        work: impl FnOnce(&mut BTreeSet<Watcher>) -> R,
    ) -> Option<R> {
        match object {
            Object::Channel { id, end } => {
                self.with_channel(id, |channel| work(channel.watchers_mut(end)))
            }
            Object::Process { id } => {
                let exit = self.exits.get_mut(id)?.as_mut()?;
                Some(work(&mut exit.watchers))
            }
            Object::Pressure { id, serial } => {
                let process = self.processes.get_mut(id)?;
                (process.serial == serial).then(|| work(&mut process.watchers))
            }
            _ => None,
        }
    }

    /// Whether the lists of registrations agree: each source and each
    /// process lists exactly those that stand, each set lists as ready
    /// exactly those marked so, and no process sleeps on a set with a
    /// registration that holds and reports for as long as it does.
    #[cfg(test)]
    pub(super) fn wait_sets_agree(&mut self) -> bool {
        let mut standing = Vec::new();
        for (id, set) in self.wait_sets.iter().enumerate() {
            for (&number, watch) in set.iter().flat_map(|set| &set.watches) {
                let set = set.as_ref().unwrap();
                let marked = watch.turn.map(|turn| set.ready.get(&turn));
                if marked.is_some() != (watch.pending != 0) || marked == Some(None) {
                    return false;
                }
                standing.push((set.owner.0, watch.asked, watch.object, (id, number)));
            }
            let turns = set.iter().flat_map(|set| set.watches.values());
            let marked = turns.filter(|watch| watch.turn.is_some()).count();
            if set.as_ref().is_some_and(|set| set.ready.len() != marked) {
                return false;
            }
        }
        for &(owner, asked, object, watcher) in &standing {
            let listed = self
                .listed(object)
                .map(|watchers| watchers.contains(&watcher));
            let held = self.processes.get(owner).and_then(|process| {
                let named = (asked.handle, watcher.0, watcher.1);
                let held = process.handles.with(|handles| handles.get(asked.handle));
                (process.registered.contains(&named) && held?.0 == object).then_some(())
            });
            let asleep = self
                .waiting
                .get(&owner)
                .is_some_and(|objects| objects.contains(&Object::WaitSet { id: watcher.0 }));
            let holds = self.signals(owner, object, asked.point) & (asked.signals | CLOSED) != 0;
            if held.is_none() || listed == Some(false) || (asleep && holds && asked.mode == LEVEL) {
                return false;
            }
        }
        let registered = self.processes.values();
        let registered: usize = registered.map(|process| process.registered.len()).sum();
        registered == standing.len()
    }
}

/// The rights a handle must have for `signals` to be watched through it.
const fn needed(signals: u64) -> Rights {
    let read = if signals & READABLE != 0 {
        Rights::READ
    } else {
        Rights::NONE
    };
    if signals & WRITABLE != 0 {
        read.with(Rights::WRITE)
    } else {
        read
    }
}

impl super::Channel {
    /// How many messages of `sender` wait to be received from `end`.
    pub(super) fn queued(&self, end: usize, sender: Owner) -> usize {
        self.inbox(peer(end))
            .iter()
            .filter(|message| message.sender == Some(sender))
            .count()
    }
}
