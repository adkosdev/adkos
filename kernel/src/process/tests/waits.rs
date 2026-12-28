use adkos_abi::wait_set::{
    CLOSED, EDGE, Event, LEVEL, MAX_EVENTS, READABLE, Registration, WRITABLE,
};

use super::*;

const EVENTS_AT: u64 = 0x8000;
const NEXT_EVENT: u64 = Event::WORDS as u64 * 8;

/// Where event `index` of a call is written.
const fn event_address(index: u64) -> u64 {
    index.saturating_mul(NEXT_EVENT).saturating_add(EVENTS_AT)
}

const BOTH: u64 = READABLE | WRITABLE;

/// Process `B`'s wait set beside the rest of the system.
struct Waiting {
    system: System,
    user: User,
    set: u64,
}

impl Waiting {
    /// `A` holds one end of a channel as handle 1 and `B` the other as 0.
    fn new() -> Self {
        let (system, user) = connected();
        let mut new = Self {
            system,
            user,
            set: 0,
        };
        new.set = new.b(call::WAIT_SET, [0; 4]);
        new
    }

    fn call(&mut self, id: u32, number: u64, arguments: [u64; 4]) -> u64 {
        let result = call(&mut self.system, &mut self.user, id, number, arguments);
        assert!(self.system.wait_sets_agree(), "after call {number}");
        result
    }

    fn b(&mut self, number: u64, arguments: [u64; 4]) -> u64 {
        self.call(B, number, arguments)
    }

    fn register(&mut self, handle: u64, key: u64, signals: u64, mode: u64) -> u64 {
        let asked = Registration {
            handle,
            key,
            signals,
            mode,
        };
        store(&mut self.user, 0x7000, &asked.words());
        self.b(call::REGISTER, [self.set, 0x7000, 0, 0])
    }

    fn unregister(&mut self, number: u64) -> u64 {
        self.b(call::UNREGISTER, [self.set, number, 0, 0])
    }

    fn enter(&mut self, room: u64, deadline: u64) -> Outcome {
        let arguments = [self.set, EVENTS_AT, room, deadline];
        let outcome = self.system.run(B, &mut self.user, call::COLLECT, arguments);
        assert!(self.system.wait_sets_agree());
        outcome
    }

    /// The keys and signals reported now; none when `B` would wait.
    fn collect(&mut self, room: u64) -> Vec<(u64, u64)> {
        match self.enter(room, 0) {
            Outcome::Return(count) if Error::decode(count).is_ok() => (0..count)
                .map(|index| {
                    let words = words(&self.user, event_address(index));
                    assert_eq!(words[2..], [0, 0]);
                    let event = Event::decode(words);
                    (event.key, event.signals)
                })
                .collect(),
            outcome => {
                assert_eq!(outcome, Outcome::Return(Error::TimedOut.code()));
                Vec::new()
            }
        }
    }

    fn send(&mut self) -> u64 {
        self.call(A, call::SEND, [1, 0x2000, 1, NO_HANDLE])
    }

    fn receive(&mut self, id: u32, handle: u64) -> u64 {
        self.call(id, call::RECEIVE, [handle, 0x3000, 64, 0x3100])
    }

    /// The handles `B` may still take.
    fn spare(&self) -> usize {
        self.system.processes[B]
            .handles
            .with(|handles| handles.spare())
    }

    /// Another channel, whose ends `A` and `B` hold.
    fn channel(&mut self) -> (u64, u64) {
        let [a, b] = self.system.channel();
        let rights = Rights::READ.with(Rights::WRITE).with(Rights::TRANSFER);
        let ends = (
            self.system.grant(A, a, rights),
            self.system.grant(B, b, rights),
        );
        (ends.0.unwrap(), ends.1.unwrap())
    }
}

#[test]
fn an_edge_is_reported_once_for_each_time_it_comes() {
    let mut waiting = Waiting::new();
    waiting.register(0, 7, READABLE, EDGE);
    assert_eq!(waiting.collect(4), []);
    waiting.send();
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
    assert_eq!(waiting.collect(4), []);
    waiting.send();
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
}

#[test]
fn a_level_is_reported_until_it_ends() {
    let mut waiting = Waiting::new();
    waiting.register(0, 7, READABLE, LEVEL);
    waiting.send();
    for _ in 0..3 {
        assert_eq!(waiting.collect(4), [(7, READABLE)]);
    }
    assert_eq!(waiting.receive(B, 0), 1);
    assert_eq!(waiting.collect(4), []);
    waiting.send();
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
}

#[test]
fn what_is_ready_when_registered_is_reported() {
    let mut waiting = Waiting::new();
    waiting.send();
    waiting.register(0, 1, READABLE, EDGE);
    waiting.register(0, 2, BOTH, EDGE);
    waiting.register(0, 3, WRITABLE, EDGE);
    assert_eq!(
        waiting.collect(4),
        [(1, READABLE), (2, BOTH), (3, WRITABLE)]
    );
}

#[test]
fn many_signals_with_nobody_waiting_are_one_event() {
    let mut waiting = Waiting::new();
    waiting.register(0, 7, READABLE, EDGE);
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(waiting.send(), 1);
    }
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn a_signal_that_no_longer_holds_is_not_reported() {
    let mut waiting = Waiting::new();
    waiting.register(0, 7, READABLE, EDGE);
    waiting.send();
    assert_eq!(waiting.receive(B, 0), 1);
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn a_closed_peer_is_reported_though_nobody_asked() {
    for signals in [READABLE, WRITABLE] {
        let mut waiting = Waiting::new();
        waiting.register(0, 7, signals, LEVEL);
        waiting.collect(4);
        waiting.call(A, call::CLOSE, [1, 0, 0, 0]);
        assert_eq!(waiting.collect(4), [(7, CLOSED)]);
        waiting.register(0, 8, signals, EDGE);
        assert_eq!(waiting.collect(4), [(7, CLOSED), (8, CLOSED)]);
        assert_eq!(waiting.collect(4), [(7, CLOSED)]);
    }
}

#[test]
fn a_registration_that_ended_reports_nothing_and_its_number_names_nothing() {
    let mut waiting = Waiting::new();
    let first = waiting.register(0, 7, READABLE, EDGE);
    waiting.send();
    assert_eq!(waiting.unregister(first), 0);
    assert_eq!(waiting.collect(4), []);
    let second = waiting.register(0, 7, READABLE, EDGE);
    assert_ne!(first, second);
    for gone in [first, second + 1, second + (1 << 32), u64::MAX, 1 << 63] {
        assert_eq!(waiting.unregister(gone), Error::NotFound.code());
    }
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
    assert_eq!(waiting.unregister(second), 0);
    assert_eq!(waiting.unregister(second), Error::NotFound.code());
}

#[test]
fn a_number_never_reaches_the_errors() {
    let mut waiting = Waiting::new();
    let Object::WaitSet { id } = waiting.system.processes[B]
        .handles
        .with(|handles| handles.get(waiting.set))
        .unwrap()
        .0
    else {
        panic!("a wait set");
    };
    let first = waiting.register(0, 7, READABLE, EDGE);
    assert_eq!(waiting.unregister(first), 0);
    waiting.system.wait_sets[id]
        .as_mut()
        .unwrap()
        .set_generation(0, (1 << 31) - 1);
    let last = waiting.register(0, 7, READABLE, EDGE);
    assert_eq!(last, ((1 << 31) - 1) << 32);
    assert_eq!(waiting.unregister(last), 0);
    assert_eq!(waiting.register(0, 7, READABLE, EDGE), 0);
}

/// Every way a handle ends or loses a right its registration needs.
#[test]
fn a_registration_ends_with_its_handle() {
    let watched = |end: &dyn Fn(&mut Waiting, u64) -> u64| {
        let mut waiting = Waiting::new();
        let (theirs, handle) = waiting.channel();
        let before = waiting.spare();
        waiting.register(handle, 7, BOTH, LEVEL);
        waiting.register(handle, 8, BOTH, EDGE);
        assert_eq!(waiting.spare(), before - 2);
        assert_eq!(waiting.collect(4), [(7, WRITABLE), (8, WRITABLE)]);
        assert_eq!(end(&mut waiting, handle), 0);
        assert!(waiting.system.wait_sets_agree());
        waiting.call(A, call::SEND, [theirs, 0x2000, 1, NO_HANDLE]);
        assert_eq!(waiting.collect(4), []);
        assert!(waiting.spare() >= before);
        assert!(waiting.system.processes[B].registered.is_empty());
    };
    watched(&|waiting, handle| waiting.b(call::CLOSE, [handle, 0, 0, 0]));
    watched(&|waiting, handle| waiting.b(call::SEND, [0, 0x2000, 0, handle]));
    for left in [rights::READ, rights::WRITE, 0] {
        watched(&move |waiting, handle| waiting.b(call::NARROW, [handle, left, FOREVER, 0]));
    }
    watched(&|waiting, handle| {
        let both = rights::READ | rights::WRITE;
        assert_eq!(waiting.b(call::NARROW, [handle, both, 200, 0]), 0);
        assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
        waiting.user.now = 200;
        0
    });
}

#[test]
fn a_launch_takes_the_registrations_of_what_it_moves_only_if_it_starts() {
    let mut waiting = Waiting::new();
    let archive = adkos_initrd::archive(&[("hello", b"xyz")]).unwrap();
    waiting.system.programs(crate::tests::keep(archive), None);
    let launcher = waiting
        .system
        .grant(B, Object::Launcher, Rights::ALL)
        .unwrap();
    let (_, handle) = waiting.channel();
    waiting.register(handle, 7, WRITABLE, LEVEL);
    let options = Launch {
        handles: (0x2700, 1),
        ..Launch::default()
    };
    store(&mut waiting.user, 0x2700, &[handle]);
    waiting
        .user
        .memory
        .insert(0x2400, options.encode().to_vec());
    waiting.user.memory.insert(0x2000, b"hello".to_vec());
    let spawn = [launcher, 0x2000, 5, 0x2400];
    waiting.user.refuse = true;
    assert_eq!(waiting.b(call::SPAWN, spawn), Error::NoMemory.code());
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    waiting.user.refuse = false;
    assert!(Error::decode(waiting.b(call::SPAWN, spawn)).is_ok());
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn a_signal_wakes_the_process_that_waits_on_its_set_and_no_other() {
    let mut waiting = Waiting::new();
    waiting.register(0, 7, READABLE, EDGE);
    assert_eq!(waiting.enter(4, 500), Outcome::Block(500));
    waiting.send();
    waiting.send();
    assert_eq!(waiting.system.wakes(), [B]);
    assert_eq!(waiting.enter(4, 500), Outcome::Return(1));
    waiting.send();
    assert_eq!(waiting.system.wakes(), []);
    let first = waiting.set;
    waiting.set = waiting.b(call::WAIT_SET, [0; 4]);
    assert_eq!(waiting.enter(4, FOREVER), Outcome::Block(FOREVER));
    waiting.send();
    assert_eq!(waiting.system.wakes(), []);
    waiting.set = first;
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
}

#[test]
fn a_full_channel_is_writable_again_once_one_message_is_received() {
    let mut waiting = Waiting::new();
    waiting.register(0, 7, WRITABLE, EDGE);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    let send = [0, 0x2000, 1, NO_HANDLE];
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(waiting.b(call::SEND, send), 1);
    }
    assert_eq!(waiting.b(call::SEND, send), Error::WouldBlock.code());
    assert_eq!(waiting.enter(4, FOREVER), Outcome::Block(FOREVER));
    assert_eq!(waiting.receive(A, 1), 1);
    assert_eq!(waiting.system.wakes(), [B]);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    assert_eq!(waiting.receive(A, 1), 1);
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn a_sender_out_of_messages_hears_when_it_may_send_again() {
    let mut waiting = Waiting::new();
    let (_, other) = waiting.channel();
    waiting.register(other, 7, WRITABLE, EDGE);
    waiting.register(other, 8, READABLE, EDGE);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    assert_eq!(waiting.b(call::SEND, [0, 0x2000, 1, NO_HANDLE]), 1);
    let messages = core::mem::take(&mut waiting.system.processes.get_mut(B).unwrap().messages);
    let send = [other, 0x2000, 1, NO_HANDLE];
    assert_eq!(waiting.b(call::SEND, send), Error::WouldBlock.code());
    assert_eq!(waiting.collect(4), []);
    waiting.receive(A, 1);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    assert!(waiting.system.processes[B].starved.is_empty());
    assert_eq!(waiting.b(call::SEND, send), 1);
    waiting.system.processes.get_mut(B).unwrap().messages = messages;
}

#[test]
fn a_full_set_reports_in_the_order_things_came_and_leaves_none_behind() {
    let mut waiting = Waiting::new();
    let ends: Vec<_> = (0..=MAX_EVENTS).map(|_| waiting.channel()).collect();
    for (key, &(_, handle)) in (0..).zip(&ends) {
        waiting.register(handle, key, READABLE, LEVEL);
    }
    waiting.system.processes.get_mut(A).unwrap().messages = 100;
    for &(theirs, _) in ends.iter().rev() {
        let sent = waiting.call(A, call::SEND, [theirs, 0x2000, 1, NO_HANDLE]);
        assert_eq!(sent, 1);
    }
    let last = MAX_EVENTS as u64;
    assert_eq!(waiting.collect(2), [(last, READABLE), (last - 1, READABLE)]);
    let most: Vec<u64> = waiting
        .collect(u64::from(u32::MAX))
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    let expected: Vec<u64> = (0..last - 1).rev().chain([last]).collect();
    assert_eq!(most, expected);
}

#[test]
fn an_event_that_cannot_be_written_stays() {
    let mut waiting = Waiting::new();
    waiting.register(0, 7, READABLE, EDGE);
    waiting.register(0, 8, WRITABLE, EDGE);
    waiting.send();
    waiting.user.unwritable_from = Some(EVENTS_AT);
    let refused = Outcome::Return(Error::BadAddress.code());
    assert_eq!(waiting.enter(4, 0), refused);
    waiting.user.unwritable_from = Some(EVENTS_AT + NEXT_EVENT);
    let left = waiting.collect(4);
    assert_eq!(left.len(), 1);
    waiting.user.unwritable_from = None;
    let rest = waiting.collect(4);
    assert_eq!(rest.len(), 1);
    assert_ne!(left, rest);
}

#[test]
fn an_interrupt_is_reported_once_in_either_mode() {
    let mut waiting = Waiting::new();
    let line = Object::Interrupt { number: 5 };
    let handle = waiting.system.grant(B, line, Rights::READ).unwrap();
    for mode in [EDGE, LEVEL] {
        let number = waiting.register(handle, 7, READABLE, mode);
        assert_eq!(waiting.collect(4), []);
        waiting.user.interrupts = vec![4, 5];
        assert_eq!(waiting.collect(4), [(7, READABLE)]);
        assert_eq!(waiting.collect(4), []);
        assert_eq!(waiting.unregister(number), 0);
        waiting.user.interrupts = vec![5];
        assert_eq!(waiting.collect(4), []);
        assert_eq!(waiting.user.interrupts, [5]);
        waiting.user.interrupts.clear();
    }
}

#[test]
fn a_childs_end_and_its_memory_pressure_are_reported() {
    let mut waiting = Waiting::new();
    let archive = adkos_initrd::archive(&[("hello", b"xyz")]).unwrap();
    waiting.system.programs(crate::tests::keep(archive), None);
    let launcher = waiting
        .system
        .grant(B, Object::Launcher, Rights::ALL)
        .unwrap();
    waiting.user.memory.insert(0x2000, b"hello".to_vec());
    let options = Launch {
        quota: Quota {
            pages: 101,
            ..Quota::default()
        },
        ..Launch::default()
    };
    waiting
        .user
        .memory
        .insert(0x2400, options.encode().to_vec());
    let (process, _) = split(waiting.b(call::SPAWN, [launcher, 0x2000, 5, 0x2400]));
    let child = waiting.user.started[0].0;
    let level = waiting.b(call::PRESSURE, [process, 0, 0, 0]);
    waiting.register(process, 1, READABLE, EDGE);
    waiting.register(level, 2, READABLE, EDGE);
    assert_eq!(waiting.enter(4, FOREVER), Outcome::Block(FOREVER));
    waiting.call(child, call::ALLOCATE, [80, 0, 0, 0]);
    assert_eq!(waiting.system.wakes(), [B]);
    assert_eq!(waiting.collect(4), [(2, READABLE)]);
    waiting.call(child, call::ALLOCATE, [1, 0, 0, 0]);
    assert_eq!(waiting.collect(4), []);
    waiting.receive(B, level);
    waiting.call(child, call::ALLOCATE, [15, 0, 0, 0]);
    assert_eq!(waiting.collect(4), [(2, READABLE)]);
    waiting.system.finish(child, crate::UserRun::default());
    let mut events = waiting.collect(4);
    events.sort_unstable();
    assert_eq!(events, [(1, READABLE), (2, CLOSED)]);
}

#[test]
fn only_what_can_be_waited_for_is_registered() {
    let mut waiting = Waiting::new();
    let memory = waiting.b(call::SHARE, [1, 0, 0, 0]);
    let own = waiting.b(call::PRESSURE, [NO_HANDLE, 0, 0, 0]);
    let set = waiting.set;
    let before = waiting.spare();
    for (handle, signals, error) in [
        (memory, READABLE, Error::WrongObject),
        (set, READABLE, Error::WrongObject),
        (own, WRITABLE, Error::AccessDenied),
        (99, READABLE, Error::BadHandle),
        (0, 0, Error::BadCall),
        (0, CLOSED, Error::BadCall),
        (0, 1 << 40, Error::BadCall),
    ] {
        let refused = waiting.register(handle, 1, signals, EDGE);
        assert_eq!(refused, error.code(), "{handle} {signals}");
    }
    assert_eq!(waiting.register(0, 1, READABLE, 2), Error::BadCall.code());
    let [end, _] = waiting.system.channel();
    let reader = waiting.system.grant(B, end, Rights::READ).unwrap();
    let writer = waiting.system.grant(B, end, Rights::WRITE).unwrap();
    for (handle, signals) in [(reader, WRITABLE), (writer, READABLE), (reader, BOTH)] {
        let refused = waiting.register(handle, 1, signals, EDGE);
        assert_eq!(refused, Error::AccessDenied.code());
    }
    let wide = Rights::ALL;
    let level = waiting.system.processes[B]
        .handles
        .with(|handles| handles.get(own))
        .unwrap()
        .0;
    let own = waiting.system.grant(B, level, wide).unwrap();
    assert_eq!(
        waiting.register(own, 1, WRITABLE, EDGE),
        Error::WrongObject.code()
    );
    assert_eq!(waiting.spare(), before - 3);
    waiting.set = 0;
    assert_eq!(
        waiting.register(0, 1, READABLE, EDGE),
        Error::WrongObject.code()
    );
    assert_eq!(waiting.unregister(0), Error::WrongObject.code());
    let refused = Outcome::Return(Error::WrongObject.code());
    assert_eq!(waiting.enter(1, 0), refused);
}

#[test]
fn collecting_needs_room_and_no_unknown_option() {
    let mut waiting = Waiting::new();
    waiting.register(0, 7, WRITABLE, EDGE);
    for room in [0, 1 << 32, 1 + (1 << 63), u64::MAX] {
        let refused = Outcome::Return(Error::BadCall.code());
        assert_eq!(waiting.enter(room, 0), refused);
    }
    assert_eq!(waiting.collect(1), [(7, WRITABLE)]);
}

#[test]
fn a_registration_takes_a_handle_of_the_quota_and_a_set_gives_all_back() {
    let mut waiting = Waiting::new();
    let before = waiting.spare();
    for _ in 0..before {
        assert!(Error::decode(waiting.register(0, 1, READABLE, EDGE)).is_ok());
    }
    assert_eq!(
        waiting.register(0, 1, READABLE, EDGE),
        Error::NoMemory.code()
    );
    assert_eq!(waiting.b(call::WAIT_SET, [0; 4]), Error::NoMemory.code());
    let set = waiting.set;
    assert_eq!(waiting.b(call::CLOSE, [set, 0, 0, 0]), 0);
    assert_eq!(waiting.spare(), before + 1);
    assert!(waiting.system.wait_sets.iter().all(Option::is_none));
    waiting.send();
}

#[test]
fn a_set_ends_with_its_run() {
    for restarts in [0, 1] {
        let mut waiting = Waiting::new();
        waiting.register(0, 7, READABLE, EDGE);
        let before = waiting.spare();
        waiting.system.supervise(B, None, 1);
        if restarts == 0 {
            waiting.system.finish(B, crate::UserRun::default());
        } else {
            assert!(waiting.system.restart(B, true).is_some());
            assert_eq!(waiting.spare(), before + 2);
        }
        assert!(waiting.system.wait_sets_agree());
        assert!(waiting.system.wait_sets.iter().all(Option::is_none));
        waiting.send();
        assert_eq!(waiting.system.wakes(), []);
    }
}
