use adkos_abi::wait_set::{
    CLOSED, EDGE, Event, LEVEL, MAX_EVENTS, MAX_WATCHES, READABLE, Registration, WRITABLE,
};

use super::*;

const EVENTS_AT: u64 = 0x8000;
const NEXT_EVENT: u64 = Event::WORDS as u64 * 8;

/// Where event `index` of a call is written.
pub(super) const fn event_address(index: u64) -> u64 {
    index.saturating_mul(NEXT_EVENT).saturating_add(EVENTS_AT)
}

const BOTH: u64 = READABLE | WRITABLE;

/// Process `B`'s wait set beside the rest of the system.
pub(super) struct Waiting {
    pub(super) system: System,
    pub(super) user: User,
    set: u64,
    /// The handle of the program [`child`] started.
    child: u64,
}

impl Waiting {
    /// `A` holds one end of a channel as handle 1 and `B` the other as 0.
    pub(super) fn new() -> Self {
        let (system, user) = connected();
        let mut new = Self {
            system,
            user,
            set: 0,
            child: 0,
        };
        new.set = new.b(call::WAIT_SET, [0; 4]);
        new
    }

    pub(super) fn call(&mut self, id: u32, number: u64, arguments: [u64; 4]) -> u64 {
        let result = call(&mut self.system, &mut self.user, id, number, arguments);
        assert!(self.system.wait_sets_agree(), "after call {number}");
        result
    }

    pub(super) fn b(&mut self, number: u64, arguments: [u64; 4]) -> u64 {
        self.call(B, number, arguments)
    }

    pub(super) fn register(&mut self, handle: u64, key: u64, signals: u64, mode: u64) -> u64 {
        let asked = Registration {
            handle,
            key,
            signals,
            mode,
        };
        store(&mut self.user, 0x7000, &asked.words());
        self.b(call::REGISTER, [self.set, 0x7000, 0, 0])
    }

    pub(super) fn unregister(&mut self, number: u64) -> u64 {
        self.b(call::UNREGISTER, [self.set, number, 0, 0])
    }

    pub(super) fn enter(&mut self, room: u64, deadline: u64) -> Outcome {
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
                    let event = Event::decode(words);
                    assert_eq!(event.value, 0);
                    assert!(event.registration > 0);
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
        self.call(A, call::SEND, [1, 0x2000, 1, 0])
    }

    fn receive(&mut self, id: u32, handle: u64) -> u64 {
        self.call(
            id,
            call::RECEIVE,
            [handle, 0x3000, message::word(64, 1), 0x3100],
        )
    }

    /// `id` sends an empty message with the handle `carried`.
    fn carry(&mut self, id: u32, handle: u64, carried: u64) -> u64 {
        store(&mut self.user, 0x3200, &[carried]);
        self.call(
            id,
            call::SEND,
            [handle, 0x2000, message::word(0, 1), 0x3200],
        )
    }

    /// The handles `B` may still take.
    fn spare(&self) -> usize {
        self.system.processes[B]
            .handles
            .with(|handles| handles.spare())
    }

    /// Another channel, whose ends `A` and `B` hold.
    pub(super) fn channel(&mut self) -> (u64, u64) {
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
    for gone in [0, first, second + 1, second + (1 << 32), u64::MAX] {
        assert_eq!(waiting.unregister(gone), Error::NotFound.code());
    }
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
    assert_eq!(waiting.unregister(second), 0);
    assert_eq!(waiting.unregister(second), Error::NotFound.code());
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
        waiting.call(A, call::SEND, [theirs, 0x2000, 1, 0]);
        assert_eq!(waiting.collect(4), []);
        assert!(waiting.spare() >= before);
        assert!(waiting.system.processes[B].registered.is_empty());
    };
    watched(&|waiting, handle| waiting.b(call::CLOSE, [handle, 0, 0, 0]));
    watched(&|waiting, handle| waiting.carry(B, 0, handle));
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
    let send = [0, 0x2000, 1, 0];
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
    assert_eq!(waiting.b(call::SEND, [0, 0x2000, 1, 0]), 1);
    let messages = core::mem::take(&mut waiting.system.processes.get_mut(B).unwrap().messages);
    let send = [other, 0x2000, 1, 0];
    assert_eq!(waiting.b(call::SEND, send), Error::WouldBlock.code());
    assert_eq!(waiting.collect(4), []);
    waiting.receive(A, 1);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    assert!(waiting.system.processes[B].starved.is_empty());
    assert_eq!(waiting.b(call::SEND, send), 1);
    waiting.system.processes.get_mut(B).unwrap().messages = messages;
}

/// `B` with 2 messages left and 4 unread, one of them on a channel it
/// watches, where it was refused another, and two on channel 0.
fn crowded() -> (Waiting, [u64; 4]) {
    let mut waiting = Waiting::new();
    let (theirs, other) = waiting.channel();
    let (_, third) = waiting.channel();
    waiting.system.processes.get_mut(B).unwrap().messages = 6;
    waiting.register(other, 7, WRITABLE, EDGE);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    let send = [other, 0x2000, 1, 0];
    assert_eq!(waiting.b(call::SEND, send), 1);
    for channel in [0, 0, third] {
        assert_eq!(waiting.b(call::SEND, [channel, 0x2000, 1, 0]), 1);
    }
    assert_eq!(waiting.b(call::SEND, send), Error::WouldBlock.code());
    assert_eq!(waiting.enter(4, FOREVER), Outcome::Block(FOREVER));
    (waiting, [theirs, 0x3000, 64, 0])
}

#[test]
fn a_sender_with_too_much_unread_hears_when_its_channel_is_read_empty() {
    let (mut waiting, read) = crowded();
    waiting.system.processes.get_mut(B).unwrap().messages = 0;
    assert_eq!(waiting.call(A, call::RECEIVE, read), 1);
    assert_eq!(waiting.system.wakes(), [B]);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    assert!(waiting.system.processes[B].crowded.is_empty());
}

#[test]
fn a_sender_with_too_much_unread_hears_when_other_channels_are_read() {
    let (mut waiting, _) = crowded();
    assert_eq!(waiting.receive(A, 1), 1);
    assert_eq!(waiting.system.wakes(), [], "as many wait as it has left");
    assert_eq!(waiting.receive(A, 1), 1);
    assert_eq!(waiting.system.wakes(), [B]);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    assert!(waiting.system.processes[B].crowded.is_empty());
}

#[test]
fn a_sender_to_a_full_channel_sleeps_while_only_others_are_read() {
    let mut waiting = Waiting::new();
    let (theirs, other) = waiting.channel();
    waiting.register(0, 7, WRITABLE, EDGE);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    assert_eq!(waiting.b(call::SEND, [other, 0x2000, 1, 0]), 1);
    let send = [0, 0x2000, 1, 0];
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(waiting.b(call::SEND, send), 1);
    }
    assert_eq!(waiting.b(call::SEND, send), Error::WouldBlock.code());
    assert_eq!(waiting.enter(4, FOREVER), Outcome::Block(FOREVER));
    let read = [theirs, 0x3000, 64, 0];
    assert_eq!(waiting.call(A, call::RECEIVE, read), 1);
    assert_eq!(waiting.system.wakes(), []);
    assert_eq!(waiting.receive(A, 1), 1);
    assert_eq!(waiting.system.wakes(), [B]);
}

#[test]
#[cfg_attr(miri, ignore = "watches 65 channels, minutes under Miri")]
fn a_full_set_reports_in_the_order_things_came_and_leaves_none_behind() {
    let mut waiting = Waiting::new();
    let ends: Vec<_> = (0..=MAX_EVENTS).map(|_| waiting.channel()).collect();
    for (key, &(_, handle)) in (0..).zip(&ends) {
        waiting.register(handle, key, READABLE, LEVEL);
    }
    waiting.system.processes.get_mut(A).unwrap().messages = 100;
    for &(theirs, _) in ends.iter().rev() {
        let sent = waiting.call(A, call::SEND, [theirs, 0x2000, 1, 0]);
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
fn an_interrupt_is_reported_once_and_does_not_last() {
    let mut waiting = Waiting::new();
    let line = Object::Interrupt { number: 5 };
    let handle = waiting.system.grant(B, line, Rights::READ).unwrap();
    let lasting = waiting.register(handle, 7, READABLE, LEVEL);
    assert_eq!(lasting, Error::BadCall.code());
    let number = waiting.register(handle, 7, READABLE, EDGE);
    assert_eq!(waiting.collect(4), []);
    waiting.user.interrupts = vec![4, 5];
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
    assert_eq!(waiting.collect(4), []);
    assert_eq!(waiting.unregister(number), 0);
    waiting.user.interrupts = vec![5];
    assert_eq!(waiting.collect(4), []);
    assert_eq!(waiting.user.interrupts, [5]);
}

#[test]
fn a_childs_end_and_its_memory_pressure_are_reported() {
    let mut waiting = Waiting::new();
    let (child, level) = child(&mut waiting);
    let process = waiting.child;
    waiting.register(process, 1, READABLE, EDGE);
    waiting.register(level, 2, READABLE, EDGE);
    assert_eq!(waiting.enter(4, FOREVER), Outcome::Block(FOREVER));
    waiting.call(child, call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.system.wakes(), [B]);
    assert_eq!(waiting.collect(4), [(2, READABLE)]);
    waiting.call(child, call::ALLOCATE, [PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.collect(4), []);
    waiting.receive(B, level);
    waiting.call(child, call::ALLOCATE, [15 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.collect(4), [(2, READABLE)]);
    waiting.system.finish(child, crate::UserRun::default());
    let mut events = waiting.collect(4);
    events.sort_unstable();
    assert_eq!(events, [(1, READABLE), (2, CLOSED)]);
}

#[test]
fn only_what_can_be_waited_for_is_registered() {
    let mut waiting = Waiting::new();
    let memory = waiting.b(call::SHARE, [PAGE_BYTES, 0, 0, 0]);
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
    assert_eq!(waiting.register(reader, 1, READABLE, EDGE), 1);
    assert_eq!(waiting.register(writer, 1, WRITABLE, EDGE), 2);
    assert_eq!(waiting.unregister(1), 0);
    assert_eq!(waiting.unregister(2), 0);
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
    let ends: Vec<u64> = (0..8).map(|_| waiting.channel().1).collect();
    let quota = &waiting.system.processes[B].handles;
    quota.with(|handles| assert!(handles.lend(handles.spare() - 8)));
    let before = waiting.spare();
    for &end in &ends {
        assert!(Error::decode(waiting.register(end, 1, READABLE, EDGE)).is_ok());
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

fn hold_messages(waiting: &mut Waiting, count: u64) {
    waiting.system.processes.get_mut(B).unwrap().messages = count;
}

fn blocks(waiting: &mut Waiting) {
    assert_eq!(waiting.enter(4, FOREVER), Outcome::Block(FOREVER));
}

const SEND: [u64; 4] = [0, 0x2000, 1, 0];

#[test]
fn a_registration_after_the_refused_send_hears_of_new_messages() {
    let mut waiting = Waiting::new();
    let (_, other) = waiting.channel();
    hold_messages(&mut waiting, 1);
    assert_eq!(waiting.b(call::SEND, SEND), 1);
    let send = [other, 0x2000, 1, 0];
    assert_eq!(waiting.b(call::SEND, send), Error::WouldBlock.code());
    waiting.register(other, 7, WRITABLE, LEVEL);
    blocks(&mut waiting);
    assert_eq!(waiting.receive(A, 1), 1);
    assert_eq!(waiting.system.wakes(), [B], "B may send at 7 and is asleep");
}

#[test]
fn a_level_dropped_for_want_of_messages_comes_back_with_them() {
    let mut waiting = Waiting::new();
    let (_, other) = waiting.channel();
    waiting.register(other, 7, WRITABLE, LEVEL);
    hold_messages(&mut waiting, 1);
    assert_eq!(waiting.b(call::SEND, SEND), 1);
    blocks(&mut waiting);
    assert_eq!(waiting.receive(A, 1), 1);
    assert_eq!(waiting.system.wakes(), [B], "B may send at 7 and is asleep");
}

#[test]
fn every_starved_channel_hears_though_one_message_comes_at_a_time() {
    for mode in [EDGE, LEVEL] {
        let mut waiting = Waiting::new();
        let (_, x) = waiting.channel();
        let (theirs, y) = waiting.channel();
        waiting.register(x, 1, WRITABLE, mode);
        waiting.register(y, 2, WRITABLE, mode);
        assert_eq!(waiting.collect(4).len(), 2);
        hold_messages(&mut waiting, 1);
        assert_eq!(waiting.b(call::SEND, SEND), 1);
        for handle in [x, y] {
            let send = [handle, 0x2000, 1, 0];
            assert_eq!(waiting.b(call::SEND, send), Error::WouldBlock.code());
        }
        blocks(&mut waiting);
        assert_eq!(waiting.receive(A, 1), 1);
        assert_eq!(waiting.system.wakes(), [B]);
        let first = waiting.collect(1)[0].0;
        let sent = if first == 1 { x } else { y };
        assert_eq!(waiting.b(call::SEND, [sent, 0x2000, 1, 0]), 1);
        blocks(&mut waiting);
        let at = if sent == y { theirs } else { theirs - 1 };
        assert_eq!(waiting.receive(A, at), 1);
        assert_eq!(waiting.system.processes[B].messages, 1);
        assert_eq!(waiting.system.wakes(), [B], "mode {mode}");
    }
}

fn child(waiting: &mut Waiting) -> (u32, u64) {
    let archive = adkos_initrd::archive(&[("hello", b"xyz")]).unwrap();
    waiting.system.programs(crate::tests::keep(archive), None);
    let launcher = waiting
        .system
        .grant(B, Object::Launcher, Rights::ALL)
        .unwrap();
    waiting.user.memory.insert(0x2000, b"hello".to_vec());
    let options = Launch {
        quota: lending(Quota {
            pages: 101,
            ..Quota::default()
        }),
        ..Launch::default()
    };
    waiting
        .user
        .memory
        .insert(0x2400, options.encode().to_vec());
    let (process, _) = split(waiting.b(call::SPAWN, [launcher, 0x2000, 5, 0x2400]));
    waiting.child = process;
    let child = waiting.user.started[0].0;
    (child, waiting.b(call::PRESSURE, [process, 0, 0, 0]))
}

#[test]
fn a_pressure_that_falls_and_rises_again_is_reported_again() {
    for (mode, read) in [(LEVEL, false), (EDGE, false), (EDGE, true)] {
        let mut waiting = Waiting::new();
        let (child, level) = child(&mut waiting);
        waiting.register(level, 2, READABLE, mode);
        let take = |waiting: &mut Waiting| {
            assert_eq!(
                waiting.call(child, call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]),
                0x9000_0000
            );
        };
        take(&mut waiting);
        assert_eq!(waiting.collect(4), [(2, READABLE)]);
        if read {
            assert_eq!(waiting.receive(B, level), 8);
        }
        assert_eq!(
            waiting.call(child, call::FREE, [0x9000_0000, 80 * PAGE_BYTES, 0, 0]),
            0
        );
        if read {
            assert_eq!(waiting.receive(B, level), 8);
        }
        blocks(&mut waiting);
        take(&mut waiting);
        assert_eq!(waiting.system.wakes(), [B], "mode {mode} read {read}");
    }
}

#[test]
fn a_blocked_wait_hears_the_pressure_that_rose_again() {
    let mut waiting = Waiting::new();
    let (child, level) = child(&mut waiting);
    store(&mut waiting.user, 0x7000, &[level]);
    let wait = |waiting: &mut Waiting| {
        waiting
            .system
            .run(B, &mut waiting.user, call::WAIT, [0x7000, 1, FOREVER, 0])
    };
    waiting.call(child, call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(wait(&mut waiting), Outcome::Return(0));
    waiting.call(child, call::FREE, [0x9000_0000, 80 * PAGE_BYTES, 0, 0]);
    assert_eq!(wait(&mut waiting), Outcome::Block(FOREVER));
    waiting.call(child, call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.system.wakes(), [B]);
}

#[test]
fn a_pressure_reported_when_registered_is_not_reported_again() {
    let mut waiting = Waiting::new();
    let (child, level) = child(&mut waiting);
    waiting.call(child, call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    waiting.register(level, 2, READABLE, EDGE);
    assert_eq!(waiting.collect(4), [(2, READABLE)]);
    waiting.b(call::ALLOCATE, [PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.collect(4), [], "the level did not change");
}

#[test]
fn an_interrupt_watched_twice_tells_both() {
    let mut waiting = Waiting::new();
    let line = Object::Interrupt { number: 5 };
    let handle = waiting.system.grant(B, line, Rights::READ).unwrap();
    waiting.register(handle, 1, READABLE, EDGE);
    waiting.register(handle, 2, READABLE, EDGE);
    waiting.user.interrupts = vec![5];
    assert_eq!(waiting.collect(4), [(1, READABLE), (2, READABLE)]);
}

#[test]
fn new_messages_of_one_process_reach_no_channel_of_another() {
    let mut waiting = Waiting::new();
    let (first, second) = split(waiting.call(A, call::CHANNEL, [0; 4]));
    let set = waiting.call(A, call::WAIT_SET, [0; 4]);
    let asked = Registration {
        handle: first,
        key: 1,
        signals: WRITABLE,
        mode: EDGE,
    };
    store(&mut waiting.user, 0x7000, &asked.words());
    assert_eq!(waiting.call(A, call::REGISTER, [set, 0x7000, 0, 0]), 1);
    waiting.system.processes.get_mut(A).unwrap().messages = 1;
    assert_eq!(waiting.send(), 1);
    let refused = waiting.call(A, call::SEND, [first, 0x2000, 1, 0]);
    assert_eq!(refused, Error::WouldBlock.code());
    for handle in [first, second] {
        assert_eq!(waiting.call(A, call::CLOSE, [handle, 0, 0, 0]), 0);
    }
    let (near, _) = split(waiting.b(call::CHANNEL, [0; 4]));
    waiting.register(near, 9, WRITABLE, EDGE);
    assert_eq!(waiting.collect(4), [(9, WRITABLE)]);
    assert_eq!(waiting.collect(4), []);
    assert_eq!(waiting.receive(B, 0), 1);
    assert_eq!(
        waiting.collect(4),
        [],
        "B's own channel, which A never held"
    );
}

#[test]
fn room_for_a_former_holder_is_no_signal_for_the_next() {
    let mut waiting = Waiting::new();
    let (first, second) = split(waiting.b(call::CHANNEL, [0; 4]));
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(waiting.b(call::SEND, [first, 0x2000, 1, 0]), 1);
    }
    waiting.system.processes.get_mut(B).unwrap().messages = 5;
    assert_eq!(waiting.carry(B, 0, first), 0);
    waiting.receive(A, 1);
    let [moved] = words(&waiting.user, 0x3100);
    let set = waiting.call(A, call::WAIT_SET, [0; 4]);
    let asked = Registration {
        handle: moved,
        key: 1,
        signals: WRITABLE,
        mode: EDGE,
    };
    store(&mut waiting.user, 0x7000, &asked.words());
    waiting.call(A, call::REGISTER, [set, 0x7000, 0, 0]);
    let collect = |waiting: &mut Waiting| waiting.call(A, call::COLLECT, [set, EVENTS_AT, 4, 0]);
    assert_eq!(collect(&mut waiting), 1);
    assert_eq!(collect(&mut waiting), Error::TimedOut.code());
    assert_eq!(waiting.receive(B, second), 1);
    assert_eq!(
        collect(&mut waiting),
        Error::TimedOut.code(),
        "A never lacked room"
    );
}

#[test]
fn a_source_is_watched_by_few_registrations_of_each_process() {
    let mut waiting = Waiting::new();
    let first = waiting.set;
    let watched: Vec<u64> = (0..MAX_WATCHES)
        .map(|_| {
            waiting.set = waiting.b(call::WAIT_SET, [0; 4]);
            waiting.register(0, 1, READABLE, EDGE)
        })
        .collect();
    assert_eq!(watched, [1; MAX_WATCHES]);
    let spare = waiting.spare();
    let last = core::mem::replace(&mut waiting.set, first);
    let more = if cfg!(miri) { 10 } else { 1_000_000 };
    for _ in 0..more {
        let arguments = [first, 0x7000, 0, 0];
        let (system, user) = (&mut waiting.system, &mut waiting.user);
        assert_eq!(
            call(system, user, B, call::REGISTER, arguments),
            Error::NoMemory.code()
        );
    }
    assert_eq!(waiting.spare(), spare);
    waiting.b(call::CLOSE, [last, 0, 0, 0]);
    assert_eq!(waiting.register(0, 1, READABLE, EDGE), 1);
}

#[test]
fn ended_registrations_leave_nothing_behind() {
    let mut waiting = Waiting::new();
    let numbers: Vec<u64> = (0..MAX_WATCHES)
        .map(|_| waiting.register(0, 1, BOTH, LEVEL))
        .collect();
    waiting.system.processes.get_mut(B).unwrap().messages = 0;
    assert_eq!(waiting.collect(64), []);
    assert_eq!(waiting.system.processes[B].starved.len(), MAX_WATCHES);
    for number in numbers {
        assert_eq!(waiting.unregister(number), 0);
    }
    assert!(waiting.system.processes[B].starved.is_empty());
    let end = waiting.system.held(B)[0];
    assert_eq!(waiting.system.with_watchers(end, |all| all.len()), Some(0));
}

#[test]
fn a_full_channel_waits_for_room_and_not_for_messages() {
    let mut waiting = Waiting::new();
    let (theirs, other) = waiting.channel();
    waiting.register(0, 7, WRITABLE, EDGE);
    waiting.collect(4);
    assert_eq!(waiting.b(call::SEND, [other, 0x2000, 1, 0]), 1);
    while waiting.b(call::SEND, SEND) == 1 {}
    assert!(waiting.system.processes[B].starved.is_empty());
    waiting.receive(A, theirs);
    assert_eq!(waiting.collect(4), []);
    waiting.register(0, 8, WRITABLE, LEVEL);
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn quota_without_messages_keeps_the_starved_waiting() {
    let mut waiting = Waiting::new();
    hold_messages(&mut waiting, 0);
    waiting.register(0, 7, WRITABLE, EDGE);
    let owner = (B, waiting.system.processes[B].serial);
    let pages = Quota {
        pages: 1,
        ..Quota::default()
    };
    waiting.system.repay(owner, pages);
    assert_eq!(waiting.system.processes[B].starved.len(), 1);
    let messages = Quota {
        messages: 1,
        ..Quota::default()
    };
    waiting.system.repay(owner, messages);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
}

#[test]
fn a_pressure_no_higher_than_the_one_read_is_not_reported() {
    let mut waiting = Waiting::new();
    let (child, level) = child(&mut waiting);
    waiting.register(level, 2, READABLE, EDGE);
    waiting.call(child, call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.receive(B, level), 8);
    assert_eq!(waiting.collect(4), []);
    waiting.call(child, call::FREE, [0x9000_0000, 80 * PAGE_BYTES, 0, 0]);
    blocks(&mut waiting);
    waiting.call(child, call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.system.wakes(), []);
}

#[test]
fn the_pressure_of_an_ended_child_is_not_that_of_the_next_with_its_number() {
    let mut waiting = Waiting::new();
    let (first, old) = child(&mut waiting);
    let watched = waiting.register(old, 1, READABLE, EDGE);
    waiting.system.finish(first, crate::UserRun::default());
    assert_eq!(waiting.collect(4), [(1, CLOSED)]);
    waiting.user.started.clear();
    waiting.user.held = 0;
    let (second, new) = child(&mut waiting);
    assert_eq!(first, second);
    waiting.register(new, 2, READABLE, EDGE);
    waiting.call(second, call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.collect(4), [(2, READABLE)]);
    assert_eq!(waiting.unregister(watched), 0);
    waiting.call(second, call::ALLOCATE, [16 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.collect(4), [(2, READABLE)]);
}

#[test]
fn a_process_that_collects_is_awake_when_its_mapping_expires() {
    let mut waiting = Waiting::new();
    let memory = waiting.b(call::SHARE, [PAGE_BYTES, 0, 0, 0]);
    let brief = waiting.b(call::DUPLICATE, [memory, rights::ALL, 500, 0]);
    waiting.b(call::MAP, [brief, 0, 0x6000, 0]);
    assert_eq!(waiting.enter(4, FOREVER), Outcome::Block(500));
    assert_eq!(waiting.enter(4, 400), Outcome::Block(400));
}

#[test]
fn a_pressure_that_comes_back_after_a_restart_is_reported() {
    for (mode, looks) in [(LEVEL, true), (EDGE, false)] {
        let mut waiting = Waiting::new();
        let process = waiting.system.processes.get_mut(A).unwrap();
        (process.budget, process.table_budget) = (100, 100);
        let serial = process.serial;
        let pressure = Object::Pressure { id: A, serial };
        let handle = waiting.system.grant(B, pressure, Rights::READ).unwrap();
        waiting.register(handle, 1, READABLE, mode);
        waiting.system.supervise(A, None, 1);
        waiting.system.admit(A, 80, 0);
        assert_eq!(waiting.collect(4), [(1, READABLE)]);
        assert!(waiting.system.restart(A, true).is_some());
        if looks {
            assert_eq!(waiting.collect(4), []);
        }
        blocks(&mut waiting);
        waiting.system.admit(A, 80, 0);
        assert_eq!(waiting.system.wakes(), [B], "mode {mode}");
    }
}

#[test]
fn a_restarted_process_hears_the_pressure_its_last_run_read() {
    let mut waiting = Waiting::new();
    let process = waiting.system.processes.get_mut(B).unwrap();
    (process.budget, process.table_budget) = (100, 100);
    let serial = process.serial;
    let own = Object::Pressure { id: B, serial };
    let handle = waiting.system.grant(B, own, Rights::READ).unwrap();
    waiting.system.supervise(B, None, 1);
    waiting.b(call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.receive(B, handle), 8);
    assert!(waiting.system.restart(B, true).is_some());
    waiting.set = waiting.b(call::WAIT_SET, [0; 4]);
    waiting.b(call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    waiting.register(handle, 1, READABLE, LEVEL);
    assert_eq!(waiting.collect(4), [(1, READABLE)]);
}

#[test]
fn a_childs_end_that_leaves_the_pressure_as_it_was_reports_nothing() {
    let mut waiting = Waiting::new();
    let process = waiting.system.processes.get_mut(B).unwrap();
    (process.budget, process.table_budget) = (110, 1 << 20);
    let (child, _) = child(&mut waiting);
    let memory = waiting.call(child, call::SHARE, [90 * PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.carry(child, 0, memory), 0);
    let own = waiting.b(call::PRESSURE, [NO_HANDLE, 0, 0, 0]);
    waiting.register(own, 1, READABLE, EDGE);
    assert_eq!(waiting.collect(4), [(1, READABLE)]);
    waiting.system.finish(child, crate::UserRun::default());
    assert_eq!(waiting.system.processes[B].used, 90);
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn a_pressure_that_stays_at_its_level_is_not_reported_again() {
    let mut waiting = Waiting::new();
    let (child, level) = child(&mut waiting);
    waiting.call(child, call::ALLOCATE, [80 * PAGE_BYTES, 0, 0, 0]);
    waiting.register(level, 2, READABLE, EDGE);
    assert_eq!(waiting.collect(4), [(2, READABLE)]);
    waiting.call(child, call::ALLOCATE, [PAGE_BYTES, 0, 0, 0]);
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn an_interrupt_is_told_to_those_that_watch_its_line() {
    let mut waiting = Waiting::new();
    for number in [5, 6] {
        let line = Object::Interrupt { number };
        let handle = waiting.system.grant(B, line, Rights::READ).unwrap();
        waiting.register(handle, number.into(), READABLE, EDGE);
    }
    waiting.user.interrupts = vec![5];
    assert_eq!(waiting.collect(4), [(5, READABLE)]);
}

#[test]
fn a_pressure_there_before_the_first_look_is_reported_once() {
    let mut waiting = Waiting::new();
    let process = waiting.system.processes.get_mut(A).unwrap();
    (process.budget, process.table_budget) = (0, 100);
    let serial = process.serial;
    let pressure = Object::Pressure { id: A, serial };
    let handle = waiting.system.grant(B, pressure, Rights::READ).unwrap();
    waiting.register(handle, 1, READABLE, EDGE);
    assert_eq!(waiting.collect(4), [(1, READABLE)]);
    waiting.system.admit(A, 0, 0);
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn a_message_dropped_unread_makes_room_as_one_received_does() {
    let mut waiting = Waiting::new();
    waiting.register(0, 7, WRITABLE, EDGE);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
    while waiting.b(call::SEND, SEND) == 1 {}
    blocks(&mut waiting);
    assert_eq!(waiting.call(A, call::DISCARD, [1, 0, 0, 0]), 0);
    assert_eq!(waiting.system.wakes(), [B]);
    assert_eq!(waiting.collect(4), [(7, WRITABLE)]);
}

#[test]
fn a_message_with_several_handles_ends_what_watched_each() {
    let mut waiting = Waiting::new();
    let before = waiting.spare();
    let carried: Vec<u64> = (0..3).map(|_| waiting.channel().1).collect();
    for &handle in &carried {
        waiting.register(handle, handle, READABLE, EDGE);
    }
    store(&mut waiting.user, 0x3200, &carried);
    let sent = [0, 0x2000, message::word(0, 3), 0x3200];
    assert_eq!(waiting.b(call::SEND, sent), 0);
    assert_eq!(waiting.spare(), before - 3, "they count until they arrive");
    let received = [1, 0x3000, message::word(64, 3), 0x3100];
    assert!(Error::decode(waiting.call(A, call::RECEIVE, received)).is_ok());
    assert_eq!(waiting.spare(), before);
}

/// Gives B both ends of a channel, and returns them.
fn both_ends(waiting: &mut Waiting) -> (u64, u64) {
    let (theirs, near) = waiting.channel();
    assert_eq!(waiting.carry(A, 1, theirs), 0);
    waiting.receive(B, 0);
    let [far] = words::<1>(&waiting.user, 0x3100);
    (near, far)
}

#[test]
fn an_end_sent_where_nobody_can_receive_it_closes_at_once() {
    let mut waiting = Waiting::new();
    let (near, far) = both_ends(&mut waiting);
    waiting.register(near, 9, READABLE, LEVEL);
    assert_eq!(waiting.carry(B, near, far), 0);
    assert_eq!(waiting.collect(4), [(9, CLOSED)]);
    let sent = Error::decode(waiting.b(call::SEND, [near, 0x2000, 1, 0]));
    assert_eq!(sent, Err(Error::PeerClosed));
}

#[test]
fn two_ends_sent_through_each_other_close_at_once() {
    let mut waiting = Waiting::new();
    let (near, far) = both_ends(&mut waiting);
    let (other_near, other_far) = both_ends(&mut waiting);
    assert_eq!(waiting.carry(B, near, other_far), 0);
    assert_eq!(waiting.carry(B, other_near, far), 0);
    for end in [near, other_near] {
        let sent = Error::decode(waiting.b(call::SEND, [end, 0x2000, 1, 0]));
        assert_eq!(sent, Err(Error::PeerClosed));
    }
}

#[test]
fn a_message_too_long_is_refused_as_such_by_a_full_channel() {
    let mut waiting = Waiting::new();
    while waiting.b(call::SEND, SEND) == 1 {}
    let long = MAX_MESSAGE as u64 + 1;
    let sent = Error::decode(waiting.b(call::SEND, [0, 0x2000, long, 0]));
    assert_eq!(sent, Err(Error::BadAddress));
}
