use super::waits::{Waiting, event_address};
use super::*;
use adkos_abi::wait_set::{EDGE, READABLE};

const LINE: u32 = 50;

/// `A` drives a device whose interrupt is [`LINE`].
struct Driver {
    system: System,
    user: User,
    line: u64,
}

impl Driver {
    fn new() -> Self {
        let (mut system, user) = connected();
        let object = Object::Interrupt { number: LINE };
        let line = system.grant(A, object, Rights::READ).unwrap();
        Self { system, user, line }
    }

    fn arrives(&mut self) {
        self.user.interrupts.push(LINE);
    }

    /// Whether a wait gives the interrupt now.
    fn given(&mut self) -> bool {
        let lines = [1, self.line];
        match wait(&mut self.system, &mut self.user, A, &lines, 300) {
            Outcome::Return(1) => true,
            outcome => {
                assert_eq!(outcome, Outcome::Block(300));
                self.system.stop_waiting(A);
                false
            }
        }
    }

    fn call(&mut self, number: u64, handle: u64) -> u64 {
        let arguments = [handle, 0, 0, 0];
        call(&mut self.system, &mut self.user, A, number, arguments)
    }

    fn confirm(&mut self) -> u64 {
        self.call(call::CONFIRM, self.line)
    }
}

#[test]
fn an_interrupt_is_given_once_until_it_is_confirmed() {
    let mut driver = Driver::new();
    assert!(!driver.given());
    driver.arrives();
    assert!(driver.given());
    assert!(!driver.given());
    driver.arrives();
    assert!(!driver.given(), "the one before is being served");
    assert_eq!(driver.user.interrupts, [LINE], "and this one is kept");
    assert_eq!(driver.confirm(), 0);
    assert!(driver.given());
    assert_eq!(driver.confirm(), 0);
    assert!(!driver.given());
    driver.arrives();
    assert!(driver.given());
}

#[test]
fn only_an_interrupt_given_by_a_wait_is_confirmed_and_once() {
    let mut driver = Driver::new();
    let absent = Error::NotFound.code();
    assert_eq!(driver.confirm(), absent);
    driver.arrives();
    assert_eq!(driver.confirm(), absent);
    assert!(driver.given());
    assert_eq!(driver.confirm(), 0);
    assert_eq!(driver.confirm(), absent);
    let mixed = driver.call(call::CONFIRM, 1);
    assert_eq!(mixed, Error::WrongObject.code());
    let forged = driver.call(call::CONFIRM, 99);
    assert_eq!(forged, Error::BadHandle.code());
    let none = driver
        .system
        .grant(A, Object::Interrupt { number: 7 }, Rights::NONE);
    let denied = driver.call(call::CONFIRM, none.unwrap());
    assert_eq!(denied, Error::AccessDenied.code());
}

#[test]
fn each_line_is_served_apart() {
    let mut driver = Driver::new();
    let other = Object::Interrupt { number: 51 };
    let other = driver.system.grant(A, other, Rights::READ).unwrap();
    driver.arrives();
    assert!(driver.given());
    driver.user.interrupts.push(51);
    let both = [driver.line, other];
    let given = wait(&mut driver.system, &mut driver.user, A, &both, 300);
    assert_eq!(given, Outcome::Return(1));
    assert_eq!(driver.call(call::CONFIRM, other), 0);
    assert!(!driver.given());
}

#[test]
fn a_driver_that_starts_again_serves_nothing_yet() {
    let mut driver = Driver::new();
    driver.system.supervise(A, None, 1);
    driver.arrives();
    assert!(driver.given());
    assert!(driver.system.restart(A, true).is_some());
    assert_eq!(driver.confirm(), Error::NotFound.code());
    driver.arrives();
    assert!(driver.given());
}

#[test]
fn nothing_stays_served_when_its_driver_is_gone() {
    let mut driver = Driver::new();
    driver.arrives();
    assert!(driver.given());
    assert_eq!(driver.call(call::CLOSE, driver.line), 0);
    assert!(driver.system.interrupts.is_empty());

    let mut driver = Driver::new();
    driver.arrives();
    assert!(driver.given());
    driver.system.finish(A, crate::UserRun::default());
    assert!(driver.system.interrupts.is_empty());
}

#[test]
fn a_wait_set_gives_the_next_interrupt_after_the_confirmation() {
    let mut waiting = Waiting::new();
    let object = Object::Interrupt { number: LINE };
    let line = waiting.system.grant(B, object, Rights::READ).unwrap();
    waiting.register(line, 7, READABLE, EDGE);
    waiting.user.interrupts = vec![LINE, LINE];
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
    assert_eq!(waiting.collect(4), []);
    assert_eq!(waiting.b(call::CONFIRM, [line, 0, 0, 0]), 0);
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
}

/// `B` watches [`LINE`] and another, and both arrived while it had room to
/// hear of one.
fn one_of_two() -> (Waiting, [u64; 2], [u64; 2]) {
    let mut waiting = Waiting::new();
    let lines = [LINE, 51].map(|number| {
        let object = Object::Interrupt { number };
        waiting.system.grant(B, object, Rights::READ).unwrap()
    });
    let numbers = lines.map(|line| waiting.register(line, line, READABLE, EDGE));
    waiting.user.interrupts = vec![LINE, 51];
    assert_eq!(waiting.collect(1), [(lines[0], READABLE)]);
    (waiting, lines, numbers)
}

#[test]
fn an_interrupt_nobody_heard_of_is_not_being_served() {
    let (mut waiting, [_, line], _) = one_of_two();
    let early = waiting.b(call::CONFIRM, [line, 0, 0, 0]);
    assert_eq!(early, Error::NotFound.code());
    assert_eq!(waiting.collect(1), [(line, READABLE)]);
    assert_eq!(waiting.b(call::CONFIRM, [line, 0, 0, 0]), 0);
}

#[test]
fn an_interrupt_outlives_the_registration_that_did_not_tell_of_it() {
    let (mut waiting, [_, line], [_, number]) = one_of_two();
    assert_eq!(waiting.unregister(number), 0);
    waiting.register(line, 9, READABLE, EDGE);
    assert_eq!(waiting.collect(4), [(9, READABLE)]);
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn an_interrupt_a_wait_set_did_not_tell_of_comes_with_a_plain_wait() {
    let (mut waiting, [_, line], _) = one_of_two();
    let Waiting { system, user, .. } = &mut waiting;
    let given = wait(system, user, B, &[line], 300);
    assert_eq!(given, Outcome::Return(0));
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn an_event_that_could_not_be_written_leaves_its_line_unserved() {
    let mut waiting = Waiting::new();
    let object = Object::Interrupt { number: LINE };
    let line = waiting.system.grant(B, object, Rights::READ).unwrap();
    waiting.register(line, 7, READABLE, EDGE);
    waiting.user.interrupts = vec![LINE];
    waiting.user.unwritable_from = Some(event_address(0));
    let refused = Outcome::Return(Error::BadAddress.code());
    assert_eq!(waiting.enter(4, 0), refused);
    waiting.user.unwritable_from = None;
    let unserved = waiting.b(call::CONFIRM, [line, 0, 0, 0]);
    assert_eq!(unserved, Error::NotFound.code());
    assert_eq!(waiting.collect(4), [(7, READABLE)]);
}

#[test]
fn one_interrupt_is_told_once_however_many_registrations_watch_it() {
    let mut waiting = Waiting::new();
    let object = Object::Interrupt { number: LINE };
    let line = waiting.system.grant(B, object, Rights::READ).unwrap();
    waiting.register(line, 7, READABLE, EDGE);
    waiting.register(line, 8, READABLE, EDGE);
    for _ in 0..3 {
        waiting.user.interrupts = vec![LINE];
        assert_eq!(waiting.collect(4).len(), 1);
        assert_eq!(waiting.collect(4), []);
        assert_eq!(waiting.b(call::CONFIRM, [line, 0, 0, 0]), 0);
        assert_eq!(waiting.collect(4), []);
    }
}

#[test]
fn a_registration_left_ready_tells_nothing_of_an_interrupt_already_served() {
    let mut waiting = Waiting::new();
    let object = Object::Interrupt { number: LINE };
    let line = waiting.system.grant(B, object, Rights::READ).unwrap();
    waiting.register(line, 7, READABLE, EDGE);
    waiting.register(line, 8, READABLE, EDGE);
    waiting.user.interrupts = vec![LINE];
    assert_eq!(waiting.collect(1), [(7, READABLE)]);
    assert_eq!(waiting.b(call::CONFIRM, [line, 0, 0, 0]), 0);
    assert_eq!(waiting.collect(1), []);
}

#[test]
fn interrupts_that_come_before_the_first_is_given_are_one() {
    let (mut waiting, [_, line], _) = one_of_two();
    waiting.user.interrupts = vec![51];
    assert_eq!(waiting.collect(4), [(line, READABLE)]);
    assert_eq!(waiting.b(call::CONFIRM, [line, 0, 0, 0]), 0);
    assert_eq!(waiting.collect(4), []);
}

#[test]
fn an_interrupt_found_but_not_given_goes_with_its_driver() {
    let (mut waiting, [_, line], _) = one_of_two();
    assert_eq!(waiting.b(call::CLOSE, [line, 0, 0, 0]), 0);
    assert!(!waiting.system.interrupts.contains_key(&51));

    let (mut waiting, ..) = one_of_two();
    waiting.system.finish(B, crate::UserRun::default());
    assert!(waiting.system.interrupts.is_empty());

    let (mut waiting, ..) = one_of_two();
    waiting.system.supervise(B, None, 1);
    assert!(waiting.system.restart(B, true).is_some());
    assert!(waiting.system.interrupts.is_empty());
}
