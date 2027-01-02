use adkos_abi::timeline::{ADVANCE, FAIL, FAILED, MAX_VALUE};
use adkos_abi::wait_set::{CLOSED, EDGE, LEVEL, MAX_WATCHES, READABLE, Registration, WRITABLE};

use super::waits::{Waiting, event_address};
use super::*;

/// A timeline `A` signals and `B` waits for, beside the wait set of `B`.
struct Shared {
    waiting: Waiting,
    /// The handle of `A` that signals.
    signals: u64,
    /// The handle of `B` that waits.
    waits: u64,
}

impl Shared {
    fn new() -> Self {
        let mut waiting = Waiting::new();
        let (signals, waits) = split(waiting.call(A, call::TIMELINE, [0; 4]));
        let waits = give(&mut waiting, waits);
        Self {
            waiting,
            signals,
            waits,
        }
    }

    fn signal(&mut self, value: u64, mode: u64) -> u64 {
        let arguments = [self.signals, value, mode, 0];
        self.waiting.call(A, call::SIGNAL, arguments)
    }

    fn advance(&mut self, value: u64) {
        assert_eq!(self.signal(value, ADVANCE), 0);
    }

    fn reached(&mut self) -> u64 {
        self.waiting.b(call::REACHED, [self.waits, 0, 0, 0])
    }

    /// `B` waits for `point`, which is also the key.
    fn wait_for(&mut self, point: u64) -> u64 {
        self.watch(point, EDGE)
    }

    fn watch(&mut self, point: u64, mode: u64) -> u64 {
        self.waiting.watch(Registration {
            handle: self.waits,
            key: point,
            signals: READABLE,
            mode,
            point,
        })
    }

    fn events(&mut self) -> Vec<(u64, u64, u64)> {
        self.waiting.events(16)
    }

    fn close(&mut self, id: u32, handle: u64) {
        assert_eq!(self.waiting.call(id, call::CLOSE, [handle, 0, 0, 0]), 0);
    }

    fn duplicate(&mut self, id: u32, handle: u64, until: u64) -> u64 {
        let rights = self.waiting.system.processes[id]
            .handles
            .with(|handles| handles.get(handle))
            .unwrap()
            .1;
        let arguments = [handle, rights.0, until, 0];
        let copy = self.waiting.call(id, call::DUPLICATE, arguments);
        assert!(Error::decode(copy).is_ok());
        copy
    }

    fn freed(&self) -> bool {
        self.waiting.system.timelines.iter().all(Option::is_none)
    }
}

/// `A` sends `handle` to `B`, which receives it.
fn give(waiting: &mut Waiting, handle: u64) -> u64 {
    assert_eq!(waiting.call(A, call::SEND, [1, 0x2000, 1, handle]), 1);
    assert_eq!(waiting.b(call::RECEIVE, [0, 0x3000, 64, 0x3100]), 1);
    let [handle] = words(&waiting.user, 0x3100);
    handle
}

#[test]
fn a_timeline_only_goes_up_and_a_refused_signal_changes_nothing() {
    let mut shared = Shared::new();
    assert_eq!(shared.reached(), 0);
    let bad = Error::BadCall.code();
    assert_eq!(shared.signal(0, ADVANCE), bad);
    shared.advance(5);
    for (value, mode) in [
        (5, ADVANCE),
        (4, ADVANCE),
        (0, ADVANCE),
        (MAX_VALUE + 1, ADVANCE),
        (u64::MAX, ADVANCE),
        (6, FAIL),
        (6, 2),
        (0, 2),
        (6, u64::MAX),
    ] {
        assert_eq!(shared.signal(value, mode), bad, "{value} {mode}");
        assert_eq!(shared.reached(), 5);
    }
    shared.advance(6);
    shared.advance(MAX_VALUE);
    assert_eq!(shared.reached(), MAX_VALUE);
    assert_eq!(shared.signal(MAX_VALUE, ADVANCE), bad);
    assert_eq!(shared.signal(0, FAIL), 0);
    assert_eq!(shared.reached(), MAX_VALUE | FAILED);
}

#[test]
fn a_failure_is_for_good_and_keeps_the_points_reached() {
    let mut shared = Shared::new();
    shared.advance(3);
    assert!(Error::decode(shared.wait_for(4)).is_ok());
    assert_eq!(shared.events(), []);
    assert_eq!(shared.signal(0, FAIL), 0);
    let state = 3 | FAILED;
    assert_eq!(shared.reached(), state);
    assert_eq!(shared.events(), [(4, CLOSED, state)]);
    assert_eq!(shared.events(), []);
    let closed = Error::PeerClosed.code();
    assert_eq!(shared.signal(4, ADVANCE), closed);
    assert_eq!(shared.signal(0, FAIL), closed);
    assert_eq!(shared.reached(), state);
    assert!(Error::decode(shared.wait_for(3)).is_ok());
    assert!(Error::decode(shared.wait_for(5)).is_ok());
    let events = shared.events();
    assert_eq!(events, [(3, READABLE, state), (5, CLOSED, state)]);
}

#[test]
fn each_point_is_reported_once_when_it_is_reached() {
    let mut shared = Shared::new();
    for point in [9, 1, 4, 3, MAX_VALUE] {
        assert!(Error::decode(shared.wait_for(point)).is_ok());
    }
    shared.advance(3);
    let mut events = shared.events();
    events.sort_unstable();
    assert_eq!(events, [(1, READABLE, 3), (3, READABLE, 3)]);
    shared.advance(4);
    shared.advance(8);
    assert_eq!(shared.events(), [(4, READABLE, 8)]);
    shared.advance(MAX_VALUE);
    let mut events = shared.events();
    events.sort_unstable();
    let all = [(9, READABLE, MAX_VALUE), (MAX_VALUE, READABLE, MAX_VALUE)];
    assert_eq!(events, all);
    assert_eq!(shared.events(), []);
}

#[test]
fn a_point_reached_before_is_reported_at_once_and_for_as_long_as_asked() {
    let mut shared = Shared::new();
    shared.advance(2);
    let level = shared.watch(2, LEVEL);
    assert!(Error::decode(shared.watch(0, EDGE)).is_ok());
    assert_eq!(shared.events(), [(2, READABLE, 2), (0, READABLE, 2)]);
    assert_eq!(shared.events(), [(2, READABLE, 2)]);
    assert_eq!(shared.signal(0, FAIL), 0);
    assert_eq!(shared.events(), [(2, READABLE, 2 | FAILED)]);
    assert_eq!(shared.waiting.unregister(level), 0);
    assert_eq!(shared.events(), []);
}

#[test]
fn a_signal_wakes_only_those_whose_point_it_reaches() {
    let mut shared = Shared::new();
    shared.wait_for(10);
    assert_eq!(shared.waiting.enter(4, FOREVER), Outcome::Block(FOREVER));
    shared.advance(9);
    assert_eq!(shared.waiting.system.wakes(), []);
    shared.advance(10);
    assert_eq!(shared.waiting.system.wakes(), [B]);
    assert_eq!(shared.events(), [(10, READABLE, 10)]);
}

#[test]
fn the_end_of_the_last_signaller_wakes_those_that_wait() {
    let ends: [fn(&mut Shared); 4] = [
        |shared| shared.close(A, shared.signals),
        |shared| {
            let system = &mut shared.waiting.system;
            system.finish(A, crate::UserRun::default());
        },
        |shared| shared.waiting.system.remove(A),
        |shared| {
            shared.waiting.system.supervise(A, None, 1);
            assert!(shared.waiting.system.restart(A, true).is_some());
        },
    ];
    for (index, end) in ends.into_iter().enumerate() {
        let mut shared = Shared::new();
        shared.advance(1);
        shared.wait_for(2);
        assert_eq!(shared.waiting.enter(4, FOREVER), Outcome::Block(FOREVER));
        end(&mut shared);
        assert!(shared.waiting.system.wakes().contains(&B), "{index}");
        assert_eq!(shared.events(), [(2, CLOSED, 1 | FAILED)], "{index}");
        assert_eq!(shared.reached(), 1 | FAILED, "{index}");
        shared.close(B, shared.waits);
        assert!(shared.freed(), "{index}");
        assert_eq!(shared.events(), []);
    }
}

#[test]
fn a_timeline_lives_while_any_copy_can_signal_it() {
    let mut shared = Shared::new();
    shared.wait_for(1);
    let copy = shared.duplicate(A, shared.signals, FOREVER);
    shared.close(A, shared.signals);
    assert_eq!(shared.reached(), 0);
    let sent = shared.waiting.call(A, call::SEND, [1, 0x2000, 1, copy]);
    assert_eq!(sent, 1);
    assert_eq!(shared.reached(), 0, "one waits in a message");
    assert_eq!(shared.events(), []);
    let received = shared.waiting.b(call::RECEIVE, [0, 0x3000, 64, 0x3100]);
    assert_eq!(received, 1);
    let [signals] = words(&shared.waiting.user, 0x3100);
    assert_eq!(shared.waiting.b(call::SIGNAL, [signals, 1, ADVANCE, 0]), 0);
    assert_eq!(shared.events(), [(1, READABLE, 1)]);
    shared.close(B, signals);
    assert_eq!(shared.reached(), 1 | FAILED);
}

#[test]
fn a_signaller_in_a_message_nobody_can_receive_is_gone() {
    let mut shared = Shared::new();
    shared.wait_for(1);
    let (near, far) = split(shared.waiting.call(A, call::CHANNEL, [0; 4]));
    let send = [near, 0x2000, 1, shared.signals];
    assert_eq!(shared.waiting.call(A, call::SEND, send), 1);
    assert_eq!(shared.reached(), 0);
    shared.close(A, far);
    assert_eq!(shared.reached(), FAILED);
    assert_eq!(shared.events(), [(1, CLOSED, FAILED)]);

    let mut shared = Shared::new();
    let (near, far) = split(shared.waiting.call(A, call::CHANNEL, [0; 4]));
    for transfer in [shared.signals, far] {
        let send = [near, 0x2000, 1, transfer];
        assert_eq!(shared.waiting.call(A, call::SEND, send), 1);
    }
    shared.close(A, near);
    assert_eq!(shared.reached(), FAILED, "the channel held itself");
}

#[test]
fn a_timeline_fails_when_the_last_handle_that_signals_expires() {
    let mut shared = Shared::new();
    shared.wait_for(1);
    shared.duplicate(A, shared.signals, 500);
    shared.close(A, shared.signals);
    assert_eq!(shared.reached(), 0);
    shared.waiting.user.now = 410;
    assert_eq!(shared.events(), [(1, CLOSED, FAILED)]);
}

#[test]
fn a_waiting_handle_that_expires_ends_its_registrations_and_not_the_timeline() {
    let mut shared = Shared::new();
    let kept = shared.waits;
    shared.waits = shared.duplicate(B, kept, 500);
    shared.wait_for(1);
    shared.waits = kept;
    shared.waiting.user.now = 410;
    assert_eq!(shared.events(), []);
    shared.advance(1);
    assert_eq!(shared.events(), []);
    assert_eq!(shared.reached(), 1);
}

#[test]
fn signalling_goes_on_with_nobody_waiting_and_frees_all_at_the_end() {
    let mut shared = Shared::new();
    shared.wait_for(7);
    shared.close(B, shared.waits);
    shared.advance(7);
    assert_eq!(shared.events(), []);
    assert!(!shared.freed());
    shared.close(A, shared.signals);
    assert!(shared.freed());
}

#[test]
fn each_end_does_only_its_part() {
    let mut shared = Shared::new();
    let denied = Error::AccessDenied.code();
    let (signals, waits) = (shared.signals, shared.waits);
    let read = shared.waiting.call(A, call::REACHED, [signals, 0, 0, 0]);
    assert_eq!(read, denied);
    let signal = shared.waiting.b(call::SIGNAL, [waits, 1, ADVANCE, 0]);
    assert_eq!(signal, denied);
    for (number, id) in [(call::SIGNAL, A), (call::REACHED, B)] {
        let channel = u64::from(id == A);
        let mixed = shared.waiting.call(id, number, [channel, 0, 0, 0]);
        assert_eq!(mixed, Error::WrongObject.code());
        let absent = shared.waiting.call(id, number, [99, 0, 0, 0]);
        assert_eq!(absent, Error::BadHandle.code());
    }
    shared.waits = give(&mut shared.waiting, signals);
    assert_eq!(shared.wait_for(1), denied, "the end that signals");
    let writable = shared.waiting.register(shared.waits, 1, WRITABLE, EDGE);
    assert_eq!(writable, Error::WrongObject.code());
    let both = shared.waiting.register(waits, 1, READABLE | WRITABLE, EDGE);
    assert_eq!(both, denied);
    let list = shared.waiting.b(call::WAIT, [waits, 0, 0, 0]);
    assert!(Error::decode(list).is_err());
}

#[test]
fn only_a_timeline_has_points() {
    let mut shared = Shared::new();
    let serial = shared.waiting.system.processes[A].serial;
    let objects = [
        Object::Interrupt { number: 5 },
        Object::Pressure { id: A, serial },
        Object::Console,
        Object::Launcher,
    ];
    let mut handles: Vec<u64> = objects
        .into_iter()
        .map(|object| shared.waiting.system.grant(B, object, Rights::ALL).unwrap())
        .collect();
    let memory = shared.waiting.b(call::SHARE, [PAGE, 0, 0, 0]);
    handles.extend([0, memory]);
    let before = shared.waiting.spare();
    for handle in handles {
        for point in [1, MAX_VALUE] {
            let refused = shared.waiting.watch(Registration {
                handle,
                key: 1,
                signals: READABLE,
                mode: EDGE,
                point,
            });
            assert_eq!(refused, Error::WrongObject.code(), "{handle}");
        }
    }
    let refused = shared.wait_for(MAX_VALUE + 1);
    assert_eq!(refused, Error::BadCall.code());
    assert_eq!(shared.waiting.spare(), before);
}

#[test]
fn a_timeline_at_its_highest_value_can_still_fail() {
    for watched in [1, MAX_VALUE] {
        let mut shared = Shared::new();
        shared.watch(watched, LEVEL);
        shared.advance(MAX_VALUE);
        shared.close(A, shared.signals);
        let state = MAX_VALUE | FAILED;
        assert_eq!(shared.events(), [(watched, READABLE, state)]);
    }
}

#[test]
fn a_registration_ends_once_it_reported_its_point() {
    let mut shared = Shared::new();
    let free = shared.waiting.spare();
    let last = 100;
    for point in 1..=last {
        let number = shared.wait_for(point);
        assert_eq!(shared.waiting.spare(), free - 1);
        shared.advance(point);
        assert_eq!(shared.events(), [(point, READABLE, point)]);
        assert_eq!(shared.waiting.spare(), free);
        let ended = shared.waiting.unregister(number);
        assert_eq!(ended, Error::NotFound.code());
    }
    shared.wait_for(last + 1);
    shared.close(A, shared.signals);
    assert_eq!(shared.events(), [(last + 1, CLOSED, last | FAILED)]);
    assert_eq!(shared.waiting.spare(), free);
}

#[test]
fn a_point_that_could_not_be_written_is_reported_again() {
    let mut shared = Shared::new();
    shared.wait_for(1);
    shared.advance(1);
    shared.waiting.user.unwritable_from = Some(event_address(0));
    let failed = Outcome::Return(Error::BadAddress.code());
    assert_eq!(shared.waiting.enter(4, 0), failed);
    shared.waiting.user.unwritable_from = None;
    assert_eq!(shared.events(), [(1, READABLE, 1)]);
}

/// The count is of handles, not of rights, as the interface says.
#[test]
fn a_signalling_handle_without_its_right_still_counts() {
    let mut shared = Shared::new();
    shared.wait_for(1);
    let narrow = [shared.signals, 0, FOREVER, 0];
    assert_eq!(shared.waiting.call(A, call::NARROW, narrow), 0);
    assert_eq!(shared.signal(1, ADVANCE), Error::AccessDenied.code());
    assert_eq!(shared.events(), []);
    shared.close(A, shared.signals);
    assert_eq!(shared.events(), [(1, CLOSED, FAILED)]);
}

#[test]
fn a_timeline_is_watched_by_few_registrations_of_each_process() {
    let mut shared = Shared::new();
    for point in 1..=MAX_WATCHES as u64 {
        assert!(Error::decode(shared.wait_for(point)).is_ok());
    }
    assert_eq!(shared.wait_for(1), Error::NoMemory.code());
}

#[test]
fn a_timeline_without_room_for_both_handles_is_not_made() {
    let mut shared = Shared::new();
    while shared.waiting.spare() > 1 {
        shared.duplicate(B, shared.waits, FOREVER);
    }
    let live = |shared: &Shared| {
        let timelines = &shared.waiting.system.timelines;
        timelines.iter().flatten().count()
    };
    for _ in 0..3 {
        let refused = shared.waiting.b(call::TIMELINE, [0; 4]);
        assert_eq!(refused, Error::NoMemory.code());
        assert_eq!((live(&shared), shared.waiting.spare()), (1, 1));
    }
    shared.duplicate(B, shared.waits, FOREVER);
    let refused = shared.waiting.b(call::TIMELINE, [0; 4]);
    assert_eq!(refused, Error::NoMemory.code());
    assert_eq!(live(&shared), 1);
}

#[test]
fn a_million_points_leave_nothing_behind() {
    const POINTS: u64 = if cfg!(miri) { 100 } else { 1_000_000 };
    let mut shared = Shared::new();
    shared.watch(1, LEVEL);
    let free = shared.waiting.spare();
    for value in 1..=POINTS {
        shared.advance(value);
    }
    assert_eq!(shared.events(), [(1, READABLE, POINTS)]);
    assert_eq!(shared.waiting.spare(), free);
}

/// The handles that signal one timeline and the points `B` waits for, as the
/// test follows them.
struct Model {
    shared: Shared,
    random: u64,
    signallers: Vec<(u32, u64)>,
    value: u64,
    failed: bool,
    /// Each point waited for and its registration.
    points: Vec<(u64, u64)>,
}

impl Model {
    fn new(seed: u64) -> Self {
        let shared = Shared::new();
        Self {
            random: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            signallers: vec![(A, shared.signals)],
            shared,
            value: 0,
            failed: false,
            points: Vec::new(),
        }
    }

    fn below(&mut self, limit: usize) -> usize {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        let number = (self.random >> 11) as usize;
        number.checked_rem(limit).unwrap()
    }

    /// Copies, hands on or closes a handle that signals, or signals with it.
    fn use_signaller(&mut self, index: usize) {
        let (owner, handle) = self.signallers[index];
        match self.below(12) {
            0 | 1 if self.signallers.len() < 8 => {
                let copy = self.shared.duplicate(owner, handle, FOREVER);
                self.signallers.push((owner, copy));
            }
            2 if owner == A => {
                self.signallers[index] = (B, give(&mut self.shared.waiting, handle));
            }
            3 => {
                self.shared.close(owner, handle);
                self.signallers.swap_remove(index);
                self.failed |= self.signallers.is_empty();
            }
            4 if self.below(20) == 0 => {
                self.signal(self.signallers[index], (0, FAIL), !self.failed);
                self.failed = true;
            }
            _ => {
                let value = self
                    .value
                    .saturating_add(self.below(5) as u64)
                    .saturating_sub(1);
                let higher = value > self.value && !self.failed;
                self.signal(self.signallers[index], (value, ADVANCE), higher);
                if higher {
                    self.value = value;
                }
            }
        }
    }

    fn signal(&mut self, (id, handle): (u32, u64), (value, mode): (u64, u64), taken: bool) {
        let arguments = [handle, value, mode, 0];
        let result = self.shared.waiting.call(id, call::SIGNAL, arguments);
        assert_eq!(result == 0, taken, "{value} {mode}");
    }

    fn wait(&mut self) {
        let point = self
            .value
            .saturating_add(self.below(8) as u64)
            .saturating_sub(2);
        let number = self.shared.wait_for(point);
        assert!(Error::decode(number).is_ok());
        self.points.push((point, number));
    }

    /// Collects what the model says is due and ends what was reported.
    fn collect(&mut self) {
        let (value, failed) = (self.value, self.failed);
        let state = value | if failed { FAILED } else { 0 };
        assert_eq!(self.shared.reached(), state);
        let due = self
            .points
            .extract_if(.., |&mut (point, _)| point <= value || failed);
        let due: Vec<(u64, u64)> = due.collect();
        let mut expected: Vec<(u64, u64, u64)> = due
            .iter()
            .map(|&(point, _)| (point, if point <= value { READABLE } else { CLOSED }, state))
            .collect();
        let mut events = self.shared.events();
        events.sort_unstable();
        expected.sort_unstable();
        assert_eq!(events, expected);
        for (_, number) in due {
            let ended = self.shared.waiting.unregister(number);
            assert_eq!(ended, Error::NotFound.code());
        }
    }
}

#[test]
fn random_use_reports_each_point_as_the_model_does() {
    const SEEDS: u64 = if cfg!(miri) { 2 } else { 500 };
    const STEPS: usize = if cfg!(miri) { 40 } else { 400 };
    for seed in 1..=SEEDS {
        let mut model = Model::new(seed);
        for _ in 0..STEPS {
            match model.below(4) {
                0 if model.points.len() < MAX_WATCHES => model.wait(),
                1 => model.collect(),
                _ if !model.signallers.is_empty() => {
                    let index = model.below(model.signallers.len());
                    model.use_signaller(index);
                }
                _ => {}
            }
        }
        model.collect();
        for id in [A, B] {
            let system = &mut model.shared.waiting.system;
            system.finish(id, crate::UserRun::default());
        }
        assert!(model.shared.freed());
    }
}
