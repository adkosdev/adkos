//! Wait sets: what a process watches is registered once, and collecting
//! costs by the sources that became ready, not by those registered.
//!
//! A source lists the registrations that watch it, and a set lists its
//! registrations with something to report. Each is in that list once however
//! often its source signals, so a flood of signals takes no memory.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::lock::Locks;
use crate::speculation::index_within;

use super::launch::read_options;
use super::{
    CHANNEL_DEPTH, Call, Error, Object, Owner, Rights, System, UserAccess, peer, pressure, store,
    wait_set,
};
use wait_set::{CLOSED, Event, LEVEL, MAX_EVENTS, READABLE, Registration, WRITABLE};

/// A registration as its source and its process list it: the wait set and
/// the place in it.
pub(super) type Watcher = (usize, usize);

/// Generations stay below 31 bits, so a registration's number, with its
/// generation in the high half, is never in the error range.
const GENERATIONS: u32 = 1 << 31;

#[derive(Debug)]
struct Watch {
    object: Object,
    asked: Registration,
    /// The signals to report that came since the last report.
    pending: u64,
    /// Whether its set lists it as ready.
    queued: bool,
    /// The memory pressure last signalled, so that one level is one signal.
    told: u64,
}

#[derive(Debug, Default)]
struct Place {
    generation: u32,
    watch: Option<Watch>,
}

#[derive(Debug)]
pub(super) struct WaitSet {
    owner: u32,
    places: Vec<Place>,
    vacant: Vec<usize>,
    /// The places with something to report, each once, longest waiting first.
    ready: VecDeque<usize>,
    /// The places that watch an interrupt, which the kernel looks at when
    /// the set is collected.
    interrupts: Vec<usize>,
}

impl WaitSet {
    const fn new(owner: u32) -> Self {
        Self {
            owner,
            places: Vec::new(),
            vacant: Vec::new(),
            ready: VecDeque::new(),
            interrupts: Vec::new(),
        }
    }

    fn watch(&mut self, place: usize) -> Option<&mut Watch> {
        self.places.get_mut(place)?.watch.as_mut()
    }

    /// The place that registration `number` names, if it still stands.
    fn find(&self, number: u64) -> Option<usize> {
        let place = index_within(number & u64::from(u32::MAX), self.places.len())?;
        self.places
            .get(place)
            .filter(|found| found.watch.is_some() && u64::from(found.generation) == number >> 32)
            .map(|_| place)
    }

    /// Adds `watch` and returns its place and its number.
    fn add(&mut self, watch: Watch) -> (usize, u64) {
        let place = self.vacant.pop().unwrap_or_else(|| {
            self.places.push(Place::default());
            self.places.len().saturating_sub(1)
        });
        if matches!(watch.object, Object::Interrupt { .. }) {
            self.interrupts.push(place);
        }
        let mut generation = 0;
        if let Some(empty) = self.places.get_mut(place) {
            empty.watch = Some(watch);
            generation = empty.generation;
        }
        (place, u64::from(generation) << 32 | place as u64)
    }

    /// Ends the registration at `place`, with what it had to report.
    fn remove(&mut self, place: usize) -> Option<Watch> {
        let found = self.places.get_mut(place)?;
        let watch = found.watch.take()?;
        found.generation = found.generation.wrapping_add(1) % GENERATIONS;
        self.vacant.push(place);
        self.interrupts.retain(|listed| *listed != place);
        if watch.queued {
            self.ready.retain(|listed| *listed != place);
        }
        Some(watch)
    }

    #[cfg(test)]
    pub(super) fn set_generation(&mut self, place: usize, generation: u32) {
        self.places[place].generation = generation;
    }

    /// Notes `signals` at `place`, and tells whether it has any to report.
    fn mark(&mut self, place: usize, signals: u64) -> bool {
        let Some(watch) = self.watch(place) else {
            return false;
        };
        watch.pending |= signals & (watch.asked.signals | CLOSED);
        if watch.pending == 0 {
            return false;
        }
        if !core::mem::replace(&mut watch.queued, true) {
            self.ready.push_back(place);
        }
        true
    }
}

impl<L: Locks> System<L> {
    pub(super) fn wait_set(&mut self, call: &mut Call<'_, impl UserAccess>) -> Result<u64, Error> {
        let id = store(&mut self.wait_sets, WaitSet::new(call.id));
        let rights = Rights::READ.with(Rights::WRITE);
        let granted = self.grant(call.id, Object::WaitSet { id }, rights);
        if granted.is_none() {
            self.drop_set(id);
        }
        granted.ok_or(Error::NoMemory)
    }

    pub(super) fn watch_source(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        options: u64,
    ) -> Result<u64, Error> {
        let set = self.check_set(call, handle, Rights::WRITE, "register")?;
        let asked = Registration::decode(&read_options(call, options)?)?;
        let object = self.waitable(call, asked.handle, needed(asked.signals))?;
        if asked.signals & WRITABLE != 0 && !matches!(object, Object::Channel { .. }) {
            return Err(Error::WrongObject);
        }
        let process = self.processes.get(call.id).ok_or(Error::BadHandle)?;
        if !process.handles.with(|handles| handles.lend(1)) {
            return Err(Error::NoMemory);
        }
        let watch = Watch {
            object,
            asked,
            pending: 0,
            queued: false,
            told: pressure::NONE,
        };
        let (place, number) = self.set(set).ok_or(Error::BadHandle)?.add(watch);
        self.with_watchers(object, |watchers| watchers.push((set, place)));
        if let Some(process) = self.processes.get_mut(call.id) {
            let registered = process.registered.entry(asked.handle).or_default();
            registered.push((set, place));
        }
        let now = self.signals(call.id, object);
        self.mark((set, place), now);
        Ok(number)
    }

    pub(super) fn unwatch_source(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        number: u64,
    ) -> Result<u64, Error> {
        let set = self.check_set(call, handle, Rights::WRITE, "unregister")?;
        let place = self.set(set).and_then(|found| found.find(number));
        self.end_watch((set, place.ok_or(Error::NotFound)?));
        Ok(0)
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
            let Some((place, event)) = self.next_event(call.id, id) else {
                continue;
            };
            let words = event.words().map(u64::to_le_bytes);
            let at = address.saturating_add(written.saturating_mul(size_of_val(&words) as u64));
            if !call.user.write(at, words.as_flattened()) {
                self.mark((id, place), event.signals);
                return if written == 0 {
                    Err(Error::BadAddress)
                } else {
                    Ok(Some(written))
                };
            }
            written = written.saturating_add(1);
            self.repeat(id, place, event.signals);
        }
        if written > 0 {
            return Ok(Some(written));
        }
        self.block(call, Vec::from([Object::WaitSet { id }]), deadline)?;
        Ok(None)
    }

    /// Takes the first ready place off set `id`, with what it reports: the
    /// signals noted that still hold. `None` when none does any more.
    fn next_event(&mut self, owner: u32, id: usize) -> Option<(usize, Event)> {
        let set = self.set(id)?;
        let place = set.ready.pop_front()?;
        let watch = set.watch(place)?;
        watch.queued = false;
        let pending = core::mem::take(&mut watch.pending);
        let (object, key) = (watch.object, watch.asked.key);
        let holds = match object {
            Object::Interrupt { .. } => READABLE,
            _ => self.signals(owner, object),
        };
        let signals = pending & holds;
        (signals != 0).then_some((
            place,
            Event {
                key,
                signals,
                value: 0,
            },
        ))
    }

    /// Lists `place` as ready again if it reports for as long as a signal
    /// lasts. An interrupt is over once it is reported.
    fn repeat(&mut self, id: usize, place: usize, signals: u64) {
        if let Some(set) = self.set(id)
            && set.watch(place).is_some_and(|watch| {
                watch.asked.mode == LEVEL && !matches!(watch.object, Object::Interrupt { .. })
            })
        {
            set.mark(place, signals);
        }
    }

    fn poll_interrupts(&mut self, call: &mut Call<'_, impl UserAccess>, id: usize) {
        let Some(set) = self.set(id) else {
            return;
        };
        for index in 0..set.interrupts.len() {
            let Some(&place) = set.interrupts.get(index) else {
                continue;
            };
            if let Some(Object::Interrupt { number }) = set.watch(place).map(|watch| watch.object)
                && call.user.interrupted(number)
            {
                set.mark(place, READABLE);
            }
        }
    }

    /// The signals that hold for `object` now, as process `owner` sees it.
    /// An interrupt has none: looking at one takes it.
    fn signals(&self, owner: u32, object: Object) -> u64 {
        let when = |holds, signal| if holds { signal } else { 0 };
        match object {
            Object::Channel { id, end } => {
                let sender = self
                    .processes
                    .get(owner)
                    .map(|process| ((owner, process.serial), process.messages));
                self.with_channel(id, |channel| {
                    let closed = channel.peer_closed(end);
                    let room = sender.is_some_and(|(sender, messages)| {
                        messages > 0 && !closed && channel.queued(end, sender) < CHANNEL_DEPTH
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
            _ => 0,
        }
    }

    /// Tells every registration that watches `object` of `signals`.
    pub(super) fn signal(&mut self, object: Object, signals: u64) {
        let Some(watchers) = self
            .with_watchers(object, core::mem::take)
            .filter(|watchers| !watchers.is_empty())
        else {
            return;
        };
        for &watcher in &watchers {
            self.mark(watcher, signals);
        }
        self.with_watchers(object, |listed| *listed = watchers);
    }

    /// Notes `signals` for a registration and wakes its process if that
    /// waits on the set.
    fn mark(&mut self, (id, place): Watcher, signals: u64) {
        let Some(set) = self.set(id) else {
            return;
        };
        let owner = set.owner;
        if set.mark(place, signals)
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
        let room = self.with_channel(id, |channel| {
            !channel.watchers_mut(end).is_empty()
                && channel.queued(end, sender).saturating_add(1) == CHANNEL_DEPTH
        });
        if room == Some(true) {
            self.signal(Object::Channel { id, end }, WRITABLE);
        }
    }

    /// Remembers that process `id` could not send at `end`, if a wait set
    /// watches it, to signal it when the process may send again.
    pub(super) fn starve(&mut self, id: u32, (channel, end): (usize, usize)) {
        let watched = self.with_channel(channel, |found| !found.watchers_mut(end).is_empty());
        if watched == Some(true)
            && let Some(process) = self.processes.get_mut(id)
            && process.messages == 0
        {
            process.starved.insert((channel, end));
        }
    }

    /// Signals each registration that watches a memory pressure higher than
    /// both the one it was last told and the one its process last read.
    pub(super) fn signal_pressure(&mut self) {
        let watched = self
            .processes
            .iter_mut()
            .filter(|(_, process)| !process.watchers.is_empty())
            .map(|(id, process)| ((id, process.serial), process.watchers.clone()))
            .collect::<Vec<_>>();
        for (target, watchers) in watched {
            let Some(level) = self.level(target) else {
                continue;
            };
            for (id, place) in watchers {
                let Some(set) = self.set(id) else {
                    continue;
                };
                let owner = set.owner;
                let told = set
                    .watch(place)
                    .map_or(level, |watch| core::mem::replace(&mut watch.told, level));
                if level > told && self.raised(owner, target) {
                    self.mark((id, place), READABLE);
                }
            }
        }
    }

    /// Ends the registrations through `handle` that its process may no
    /// longer make: the handle is gone or lost a right they need.
    pub(super) fn forget_lost(&mut self, id: u32, handle: u64) {
        let Some(process) = self.processes.get(id) else {
            return;
        };
        let Some(watchers) = process.registered.get(&handle).cloned() else {
            return;
        };
        let rights = process
            .handles
            .with(|handles| handles.get(handle))
            .map(|(_, rights)| rights);
        for (set, place) in watchers {
            let asked = self
                .set(set)
                .and_then(|found| found.watch(place))
                .map_or(0, |watch| watch.asked.signals);
            let kept = rights.is_some_and(|rights| rights.contains(needed(asked)));
            if !kept {
                self.end_watch((set, place));
            }
        }
    }

    /// Ends the registrations of process `id` whose handles are gone.
    pub(super) fn forget_expired(&mut self, id: u32) {
        let handles = self
            .processes
            .get(id)
            .map(|process| process.registered.keys().copied().collect::<Vec<_>>());
        for handle in handles.unwrap_or_default() {
            self.forget_lost(id, handle);
        }
    }

    /// Frees wait set `id` with every registration in it.
    pub(super) fn drop_set(&mut self, id: usize) {
        let places = self.set(id).map_or(0, |set| set.places.len());
        for place in 0..places {
            self.end_watch((id, place));
        }
        if let Some(slot) = self.wait_sets.get_mut(id) {
            *slot = None;
        }
    }

    /// Ends one registration: takes it off its set, its source and its
    /// process, which gets its quota back.
    fn end_watch(&mut self, watcher: Watcher) {
        let Some(set) = self.set(watcher.0) else {
            return;
        };
        let owner = set.owner;
        let Some(watch) = set.remove(watcher.1) else {
            return;
        };
        self.with_watchers(watch.object, |listed| listed.retain(|at| *at != watcher));
        let Some(process) = self.processes.get_mut(owner) else {
            return;
        };
        process.handles.with(|handles| handles.repay(1));
        if let Some(registered) = process.registered.get_mut(&watch.asked.handle) {
            registered.retain(|at| *at != watcher);
            if registered.is_empty() {
                process.registered.remove(&watch.asked.handle);
            }
        }
    }

    fn set(&mut self, id: usize) -> Option<&mut WaitSet> {
        self.wait_sets.get_mut(id)?.as_mut()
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
    fn with_watchers<R>(
        &mut self,
        object: Object,
        work: impl FnOnce(&mut Vec<Watcher>) -> R,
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
    /// process lists exactly those that stand, and each set lists as ready,
    /// once, exactly those marked so.
    #[cfg(test)]
    pub(super) fn wait_sets_agree(&mut self) -> bool {
        let mut standing = 0_usize;
        for id in 0..self.wait_sets.len() {
            let places = self.set(id).map_or(0, |set| set.places.len());
            let mut queued = 0;
            for place in 0..places {
                let Some(set) = self.set(id) else { continue };
                let (owner, listed) = (set.owner, set.ready.iter().filter(|at| **at == place));
                let listed = listed.count();
                let Some(watch) = set.watch(place) else {
                    if listed != 0 {
                        return false;
                    }
                    continue;
                };
                let (object, handle) = (watch.object, watch.asked.handle);
                if listed != usize::from(watch.queued) || watch.queued != (watch.pending != 0) {
                    return false;
                }
                standing = standing.saturating_add(1);
                queued = usize::saturating_add(queued, listed);
                let times =
                    |list: &Vec<Watcher>| list.iter().filter(|at| **at == (id, place)).count();
                let at_source = self.with_watchers(object, |list| times(list));
                let at_process = self.processes.get(owner).and_then(|process| {
                    let held = process.handles.with(|handles| handles.get(handle));
                    (held?.0 == object).then(|| process.registered.get(&handle).map_or(0, times))
                });
                let polled = matches!(object, Object::Interrupt { .. });
                if at_process != Some(1) || (at_source != Some(1) && !polled && at_source.is_some())
                {
                    return false;
                }
            }
            if self.set(id).is_some_and(|set| set.ready.len() != queued) {
                return false;
            }
        }
        let registered = self
            .processes
            .values()
            .flat_map(|process| process.registered.values().map(Vec::len))
            .sum::<usize>();
        registered == standing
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
