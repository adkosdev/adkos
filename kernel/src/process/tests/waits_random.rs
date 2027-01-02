//! Random calls of three processes around one wait set. After each call the
//! test looks at what changed, and from that alone decides what the set must
//! report, what it may, and when its process must wake.

use super::waits::{Waiting, event_address};
use super::*;
use adkos_abi::wait_set::{CLOSED, EDGE, Event, READABLE, Registration, WRITABLE};

const SEEDS: u64 = if cfg!(miri) { 1 } else { 300 };
const STEPS: usize = if cfg!(miri) { 40 } else { 1_000 };

/// A registration of `B`, as the test follows it.
struct Followed {
    number: u64,
    object: Object,
    asked: Registration,
    /// What held after the last step.
    held: u64,
    /// How many messages waited then, or how high the pressure was.
    height: u64,
    /// Signals that came and must be reported if they still hold.
    due: u64,
    /// Signals that may be reported.
    may: u64,
    /// Whether a send was refused since there was last room.
    refused: bool,
}

struct Watched {
    waiting: Waiting,
    random: u64,
    followed: Vec<Followed>,
    launcher: u64,
    child: Option<u32>,
    /// `A`'s end of the other channel, until it closes it.
    peer: Option<u64>,
    /// The handles `B` watches: its end of the channel with `A`, the
    /// pressure of `A` and its own, then those that change: another channel,
    /// and its child's process, channel and pressure.
    handles: [u64; 7],
    /// How many bytes the child allocated.
    allocated: u64,
    asleep: bool,
}

impl Watched {
    fn new(seed: u64) -> Self {
        let mut waiting = Waiting::new();
        let archive = adkos_initrd::archive(&[("hello", b"xyz")]).unwrap();
        waiting.system.programs(crate::tests::keep(archive), None);
        for id in [A, B] {
            let process = waiting.system.processes.get_mut(id).unwrap();
            (process.budget, process.table_budget) = (300, 1 << 20);
        }
        let own = &mut waiting.system.processes.get_mut(B).unwrap().messages;
        *own = if seed.is_multiple_of(2) { 6 } else { 64 };
        waiting.system.supervise(A, None, u8::MAX);
        let serial = waiting.system.processes[A].serial;
        let pressure = Object::Pressure { id: A, serial };
        let of_a = waiting.system.grant(B, pressure, Rights::READ);
        let launcher = waiting.system.grant(B, Object::Launcher, Rights::ALL);
        let own = waiting.b(call::PRESSURE, [NO_HANDLE, 0, 0, 0]);
        let (theirs, other) = waiting.channel();
        let mut new = Self {
            waiting,
            random: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            followed: Vec::new(),
            launcher: launcher.unwrap(),
            child: None,
            peer: Some(theirs),
            handles: [0, of_a.unwrap(), own, other, 0, 0, 0],
            allocated: 0,
            asleep: false,
        };
        new.launch();
        new
    }

    fn below(&mut self, limit: usize) -> usize {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        let number = (self.random >> 11) as usize;
        number.checked_rem(limit).unwrap()
    }

    fn launch(&mut self) {
        let quota = Quota {
            pages: 101,
            messages: self.waiting.system.processes[B].messages.min(2),
            ..Quota::default()
        };
        let options = Launch {
            quota: lending(quota),
            ..Launch::default()
        };
        let user = &mut self.waiting.user;
        user.memory.insert(0x2000, b"hello".to_vec());
        user.memory.insert(0x2400, options.encode().to_vec());
        let started = self.b(call::SPAWN, [self.launcher, 0x2000, 5, 0x2400]);
        let (process, channel) = split(started);
        let pressure = self.b(call::PRESSURE, [process, 0, 0, 0]);
        self.handles[4..].copy_from_slice(&[process, channel, pressure]);
        self.child = self.waiting.user.started.last().map(|started| started.0);
        self.allocated = 0;
    }

    fn b(&mut self, number: u64, arguments: [u64; 4]) -> u64 {
        self.waiting.b(number, arguments)
    }

    fn object(&self, handle: u64) -> Object {
        let handles = &self.waiting.system.processes[B].handles;
        handles.with(|handles| handles.get(handle)).unwrap().0
    }

    /// What holds for `object`, and its messages or its pressure.
    fn look(&self, object: Object) -> (u64, u64) {
        let system = &self.waiting.system;
        let height = match object {
            Object::Channel { id, end } => {
                system.with_channel(id, |channel| channel.inbox(end).len() as u64)
            }
            Object::Pressure { id, serial } => system.level((id, serial)),
            _ => None,
        };
        (system.signals(B, object), height.unwrap_or_default())
    }

    fn send(&mut self, handle: u64) {
        let sent = self.b(call::SEND, [handle, 0x2000, 1, 0]);
        if sent == Error::WouldBlock.code() {
            let object = self.object(handle);
            let watching = self.followed.iter_mut();
            for watch in watching.filter(|watch| watch.object == object) {
                watch.refused = true;
            }
        }
    }

    fn register(&mut self) {
        let index = self.below(self.handles.len());
        let handle = self.handles[index];
        let object = self.object(handle);
        let any = if matches!(object, Object::Channel { .. }) {
            3
        } else {
            1
        };
        let asked = Registration {
            handle,
            key: self.random,
            signals: (self.below(any) as u64).saturating_add(1),
            mode: self.below(2) as u64,
        };
        let number = self
            .waiting
            .register(handle, asked.key, asked.signals, asked.mode);
        if Error::decode(number).is_err() {
            return;
        }
        let (held, height) = self.look(object);
        self.followed.push(Followed {
            number,
            object,
            asked,
            held,
            height,
            due: held & (asked.signals | CLOSED),
            may: held,
            refused: true,
        });
    }

    fn unregister(&mut self) {
        if self.followed.is_empty() {
            return;
        }
        let index = self.below(self.followed.len());
        let ended = self.followed.swap_remove(index);
        assert_eq!(self.waiting.unregister(ended.number), 0);
        let absent = Error::NotFound.code();
        assert_eq!(self.waiting.unregister(ended.number), absent);
    }

    fn close(&mut self, handle: u64) {
        assert_eq!(self.b(call::CLOSE, [handle, 0, 0, 0]), 0);
        self.followed.retain(|watch| watch.asked.handle != handle);
    }

    /// The child ends, if it had not.
    fn end_child(&mut self) {
        if let Some(child) = self.child.take() {
            let run = crate::UserRun::default();
            self.waiting.system.finish(child, run);
        }
    }

    /// `B` closes what it holds of its last child and launches another.
    fn relaunch(&mut self) {
        self.end_child();
        self.settle();
        let [.., process, channel, pressure] = self.handles;
        for handle in [process, channel, pressure] {
            self.close(handle);
        }
        self.launch();
    }

    /// `A` closes the other channel, if it had not.
    fn hang_up(&mut self) {
        if let Some(end) = self.peer.take() {
            let closed = self.waiting.call(A, call::CLOSE, [end, 0, 0, 0]);
            assert_eq!(closed, 0);
        }
    }

    /// `B` closes the other channel, and both get another.
    fn reconnect(&mut self) {
        self.close(self.handles[3]);
        self.hang_up();
        let (theirs, ours) = self.waiting.channel();
        (self.peer, self.handles[3]) = (Some(theirs), ours);
    }

    fn step(&mut self) {
        let send = [1, 0x2000, 1, 0];
        match self.below(if self.asleep { 12 } else { 21 }) {
            0 | 1 => drop(self.waiting.call(A, call::SEND, send)),
            2 => {
                if let Some(child) = self.child {
                    let send = [0, 0x2000, 1, 0];
                    self.waiting.call(child, call::SEND, send);
                }
            }
            3 | 4 => {
                let receive = [1, 0x3000, 64, 0];
                self.waiting.call(A, call::RECEIVE, receive);
            }
            5 | 6 => self.allocate(),
            7 => {
                assert!(self.waiting.system.restart(A, true).is_some());
                self.peer = None;
                self.settle();
                let held = self.below(300) as u64;
                self.waiting.system.admit(A, held, 0);
            }
            8 => self.hang_up(),
            9 => self.end_child(),
            10 => {
                self.waiting.call(A, call::DISCARD, [1, 0, 0, 0]);
            }
            11 if self.asleep => {
                self.waiting.system.stop_waiting(B);
                self.asleep = false;
            }
            11 => self.relaunch(),
            12 => self.reconnect(),
            13 => {
                let index = self.below(self.handles.len());
                let receive = [self.handles[index], 0x3000, 64, 0];
                self.b(call::RECEIVE, receive);
            }
            14 => (0..17).for_each(|_| self.send(0)),
            15 => self.send(self.handles[3]),
            16 | 17 => self.register(),
            18 => self.unregister(),
            _ => self.collect(),
        }
    }

    /// The child allocates, or frees what it allocated.
    fn allocate(&mut self) {
        let Some(child) = self.child else {
            return;
        };
        let bytes = (self.below(100) as u64)
            .saturating_add(1)
            .saturating_mul(PAGE_BYTES);
        let freed = core::mem::take(&mut self.allocated);
        if freed > 0 {
            let free = [0x9000_0000, freed, 0, 0];
            self.waiting.call(child, call::FREE, free);
        } else {
            let allocate = [bytes, 0, 0, 0];
            let result = self.waiting.call(child, call::ALLOCATE, allocate);
            self.allocated = Error::decode(result).map_or(0, |_| bytes);
        }
    }

    /// Works out what the last call made due, and checks that it woke `B`.
    fn settle(&mut self) {
        let mut due = false;
        for index in 0..self.followed.len() {
            let (holds, height) = self.look(self.followed[index].object);
            let watch = &mut self.followed[index];
            let rose = holds & !watch.held;
            let room = watch.refused && rose & WRITABLE != 0;
            let came = height > watch.height || rose & READABLE != 0;
            let new = rose & CLOSED
                | if came { holds & READABLE } else { 0 }
                | if room { WRITABLE } else { 0 };
            watch.due |= new & (watch.asked.signals | CLOSED);
            watch.may |= new | WRITABLE;
            watch.refused &= holds & WRITABLE == 0;
            (watch.held, watch.height) = (holds, height);
            due |= watch.due & holds != 0;
        }
        let woken = self.waiting.system.wakes().contains(&B);
        assert!(!self.asleep || woken || !due, "B sleeps on what is due");
        self.asleep &= !woken;
    }

    fn collect(&mut self) {
        let outcome = self.waiting.enter(64, FOREVER);
        let count = match outcome {
            Outcome::Return(count) => Error::decode(count).unwrap(),
            _ => 0,
        };
        self.asleep = count == 0;
        let mut events: BTreeMap<u64, Event> = (0..count)
            .map(|index| Event::decode(words(&self.waiting.user, event_address(index))))
            .map(|event| (event.registration, event))
            .collect();
        assert_eq!(events.len() as u64, count, "one event for each");
        for watch in &mut self.followed {
            let event = events.remove(&watch.number).unwrap_or_default();
            let asked = watch.asked.signals | CLOSED;
            let (due, may) = if watch.asked.mode == EDGE {
                (watch.due & watch.held, watch.may & watch.held & asked)
            } else {
                (watch.held & asked, watch.held & asked)
            };
            assert_eq!(due & !event.signals, 0, "missed for {:?}", watch.object);
            assert_eq!(event.signals & !may, 0, "false for {:?}", watch.object);
            assert!(event.signals == 0 || event.key == watch.asked.key);
            (watch.due, watch.may) = (0, 0);
        }
        assert!(events.is_empty(), "nobody registered {events:?}");
    }
}

#[test]
fn a_set_reports_what_changed_and_nothing_else() {
    for seed in 1..=SEEDS {
        let mut watched = Watched::new(seed);
        for _ in 0..STEPS {
            watched.step();
            watched.settle();
        }
    }
}
