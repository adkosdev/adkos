use super::*;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ops::Range;

const TRANSLATED: u8 = 1 << 6;
const MOUSE_DISABLED: u8 = 1 << 5;

/// An 8042 as its data sheet describes it, whose keyboard and mouse send a
/// byte whenever they are on and a command arrives.
struct Fake {
    configuration: u8,
    waiting: VecDeque<u8>,
    /// Bytes already on their way, which arrive though their device is off.
    late: VecDeque<u8>,
    chatty: bool,
    expects_configuration: bool,
    writable: bool,
    commands: Vec<u8>,
    rests: usize,
    /// The calls that fail, counted from 1: one, or every one from the call at
    /// which the program is killed.
    fails: Range<usize>,
    calls: usize,
    stuck: Option<u8>,
}

impl Fake {
    fn new() -> Self {
        Self {
            configuration: TRANSLATED,
            waiting: VecDeque::new(),
            late: VecDeque::new(),
            chatty: false,
            expects_configuration: false,
            writable: true,
            commands: Vec::new(),
            rests: 0,
            fails: 0..0,
            calls: 0,
            stuck: None,
        }
    }

    fn call(&mut self) -> Result<(), Error> {
        self.calls = self.calls.saturating_add(1);
        if self.fails.contains(&self.calls) {
            return Err(Error::BadAddress);
        }
        Ok(())
    }

    fn devices_send(&mut self) {
        if self.chatty && self.configuration & KEYBOARD_DISABLED == 0 {
            self.waiting.push_back(0x9c);
        }
        if self.chatty && self.configuration & MOUSE_DISABLED == 0 {
            self.waiting.push_back(0x08);
        }
    }
}

impl Controller for Fake {
    fn status(&mut self) -> Result<u8, Error> {
        self.call()?;
        let ready = if self.waiting.is_empty() { 0 } else { READY };
        Ok(self.stuck.unwrap_or(ready))
    }

    fn read(&mut self) -> Result<u8, Error> {
        self.call()?;
        Ok(self.waiting.pop_front().unwrap_or(0))
    }

    fn command(&mut self, command: u8) -> Result<(), Error> {
        if !self.writable {
            return Err(Error::BadHandle);
        }
        self.call()?;
        self.commands.push(command);
        self.expects_configuration = false;
        self.devices_send();
        match command {
            READ_CONFIGURATION => {
                self.waiting.extend(self.late.pop_front());
                self.waiting.push_back(self.configuration);
            }
            WRITE_CONFIGURATION => self.expects_configuration = true,
            DISABLE_KEYBOARD => self.configuration |= KEYBOARD_DISABLED,
            ENABLE_KEYBOARD => self.configuration &= !KEYBOARD_DISABLED,
            DISABLE_MOUSE => self.configuration |= MOUSE_DISABLED,
            other => panic!("command {other:#x}"),
        }
        Ok(())
    }

    fn write(&mut self, byte: u8) -> Result<(), Error> {
        assert!(self.writable);
        self.call()?;
        assert!(core::mem::take(&mut self.expects_configuration));
        self.configuration = byte;
        Ok(())
    }

    fn rest(&mut self) {
        self.rests = self.rests.saturating_add(1);
    }

    fn give_up_writing(&mut self) {
        self.writable = false;
    }
}

const SET_UP: u8 = TRANSLATED | MOUSE_DISABLED | KEYBOARD_INTERRUPT;

#[test]
fn the_keyboard_interrupt_is_turned_on_and_writing_given_up() {
    for firmware in [TRANSLATED, SET_UP, TRANSLATED | KEYBOARD_DISABLED] {
        let mut controller = Fake::new();
        controller.configuration = firmware;
        assert!(set_up(&mut controller, true));
        assert_eq!(controller.configuration, SET_UP, "{firmware:#x}");
        assert!(!controller.writable);
        assert!(controller.waiting.is_empty());
    }
}

#[test]
fn an_interrupt_nobody_waits_for_is_left_alone_but_writing_is_given_up() {
    let mut controller = Fake::new();
    assert!(!set_up(&mut controller, false));
    assert_eq!(controller.commands, []);
    assert!(!controller.writable);
}

#[test]
fn no_key_or_mouse_byte_is_taken_for_the_configuration() {
    for waiting in [0, 1, WAITING - 4] {
        for late in [&[][..], &[0x9c], &[0x08, 0x9c]] {
            let mut controller = Fake::new();
            controller.chatty = true;
            controller.waiting = core::iter::repeat_n(0x9c, waiting).collect();
            controller.late = late.iter().copied().collect();
            assert!(set_up(&mut controller, true), "{waiting} {late:x?}");
            assert_eq!(controller.configuration, SET_UP, "{waiting} {late:x?}");
            assert!(controller.waiting.is_empty());
        }
    }
}

#[test]
fn a_run_after_a_restart_leaves_the_interrupt_on_and_polls() {
    let mut controller = Fake::new();
    assert!(set_up(&mut controller, true));
    let before = controller.commands.len();
    assert!(!set_up(&mut controller, true));
    assert_eq!(controller.commands.len(), before);
    assert_eq!(controller.configuration, SET_UP);
}

#[test]
fn a_run_killed_after_any_step_is_repaired_by_the_next() {
    let mut calls = 1;
    loop {
        let mut controller = Fake::new();
        controller.chatty = true;
        controller.fails = calls..usize::MAX;
        let done = enable_interrupt(&mut controller);
        if controller.calls < calls {
            assert!(done);
            break;
        }
        controller.fails = 0..0;
        assert!(set_up(&mut controller, true), "call {calls}");
        assert_eq!(controller.configuration, SET_UP, "call {calls}");
        calls = calls.saturating_add(1);
    }
    assert!(calls > 10);
}

#[test]
fn a_failure_at_any_step_leaves_the_keyboard_on_and_writing_given_up() {
    let mut calls = 1;
    loop {
        let mut controller = Fake::new();
        controller.fails = calls..calls.saturating_add(1);
        let on = set_up(&mut controller, true);
        assert!(!controller.writable, "call {calls}");
        if controller.calls < calls {
            assert!(on);
            break;
        }
        assert!(!on, "call {calls}");
        assert_eq!(controller.configuration & KEYBOARD_DISABLED, 0);
        calls = calls.saturating_add(1);
    }
    assert!(calls > 10);
}

#[test]
fn a_controller_that_never_settles_is_given_up_after_a_while() {
    for (stuck, commands) in [(BUSY, 0), (READY, 3), (0, 4)] {
        let mut controller = Fake::new();
        controller.stuck = Some(stuck);
        assert!(!set_up(&mut controller, true), "{stuck:#x}");
        assert!(!controller.writable);
        assert!(controller.rests <= LOOKS, "{stuck:#x}");
        assert_eq!(controller.commands.len(), commands, "{stuck:#x}");
    }
}

#[test]
fn a_configuration_that_changes_at_every_read_is_not_written() {
    let mut controller = Fake::new();
    controller.late = (0..=u8::MAX).collect();
    assert!(!set_up(&mut controller, true));
    assert!(!controller.commands.contains(&WRITE_CONFIGURATION));
    let reads = |command: &&u8| **command == READ_CONFIGURATION;
    assert_eq!(controller.commands.iter().filter(reads).count(), READS);
}
