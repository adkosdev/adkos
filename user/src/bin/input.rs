//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_console::STOP;
use adkos_user::keyboard_controller::{self, Controller, READY};
use adkos_user::{
    Error, FOREVER, confirm, deadline, input, port_in, port_out, release, sleep, wait_any,
};

adkos_user::entry!(main);

const KEYBOARD_DATA: u64 = 0;
const KEYBOARD_STATUS: u64 = 1;
/// Writes to the keyboard controller, only until [`keyboard_controller::set_up`] ends.
const KEYBOARD_DATA_OUT: u64 = 2;
const KEYBOARD_COMMAND: u64 = 3;
const SERIAL: u64 = 4;
const OUTPUT: u64 = 5;
const DATA: u64 = 0;
const LINE_STATUS: u64 = 5;
const AUXILIARY: u8 = 1 << 5;
const RELEASED: u8 = 1 << 7;
const ROWS: [(u8, &[u8], &[u8]); 5] = [
    (0x02, b"1234567890-=\x08", b"!@#$%^&*()_+\x08"),
    (0x10, b"qwertyuiop[]", b"QWERTYUIOP{}"),
    (0x1e, b"asdfghjkl;'`", b"ASDFGHJKL:\"~"),
    (0x2b, b"\\zxcvbnm,./", b"|ZXCVBNM<>?"),
    (0x39, b" ", b" "),
];
const ENTER: u8 = 0x1c;
const SHIFTS: [u8; 2] = [0x2a, 0x36];
const CONTROL: u8 = 0x1d;
const C: u8 = 0x2e;
const EXTENDED: u8 = 0xe0;
const EDITING: [(u8, &[u8]); 8] = [
    (ENTER, b"\n"),
    (0x48, b"\x1b[A"),
    (0x50, b"\x1b[B"),
    (0x4d, b"\x1b[C"),
    (0x4b, b"\x1b[D"),
    (0x47, b"\x1b[H"),
    (0x4f, b"\x1b[F"),
    (0x53, b"\x1b[3~"),
];
const PAUSE: u64 = 10;
const LINES: [u64; 2] = [6, 7];

struct Ports;

impl Controller for Ports {
    fn status(&mut self) -> Result<u8, Error> {
        port_in(KEYBOARD_STATUS, 0)
    }

    fn read(&mut self) -> Result<u8, Error> {
        port_in(KEYBOARD_DATA, 0)
    }

    fn command(&mut self, command: u8) -> Result<(), Error> {
        port_out(KEYBOARD_COMMAND, 0, command).map(drop)
    }

    fn write(&mut self, byte: u8) -> Result<(), Error> {
        port_out(KEYBOARD_DATA_OUT, 0, byte).map(drop)
    }

    fn rest(&mut self) {
        sleep(1);
    }

    fn give_up_writing(&mut self) {
        release(KEYBOARD_COMMAND);
        release(KEYBOARD_DATA_OUT);
    }
}

fn waiting() -> bool {
    let ready = |handle, offset| port_in(handle, offset).is_ok_and(|status| status & READY != 0);
    !ready(KEYBOARD_STATUS, 0) && !ready(SERIAL, LINE_STATUS)
}

/// The keyboard's state between scancodes: shift, left or right Ctrl held,
/// and an extended prefix waiting for its code.
#[derive(Default)]
struct Keyboard {
    shifted: bool,
    controls: [bool; 2],
    extended: bool,
}

/// The bytes a key sends, as a serial terminal would send them: the arrows,
/// home, end and delete of the extended scancodes as VT sequences.
fn translate(scancode: u8, shifted: bool, extended: bool) -> Option<&'static [u8]> {
    if extended {
        return EDITING
            .iter()
            .find(|&&(code, _)| code == scancode)
            .map(|&(_, bytes)| bytes);
    }
    if scancode == ENTER {
        return Some(b"\n");
    }
    ROWS.iter().find_map(|&(first, plain, shift)| {
        let index = usize::from(scancode.checked_sub(first)?);
        if shifted { shift } else { plain }.get(index..=index)
    })
}

fn keyboard(state: &mut Keyboard) -> Option<&'static [u8]> {
    let status = port_in(KEYBOARD_STATUS, 0).ok()?;
    if status & READY == 0 {
        return None;
    }
    let scancode = port_in(KEYBOARD_DATA, 0).ok()?;
    if status & AUXILIARY != 0 {
        return None;
    }
    if scancode == EXTENDED {
        state.extended = true;
        return None;
    }
    let extended = core::mem::take(&mut state.extended);
    let released = scancode & RELEASED != 0;
    if !extended && SHIFTS.contains(&(scancode & !RELEASED)) {
        state.shifted = !released;
        return None;
    }
    if scancode & !RELEASED == CONTROL {
        let [left, right] = &mut state.controls;
        *(if extended { right } else { left }) = !released;
        return None;
    }
    if released {
        return None;
    }
    if state.controls != [false; 2] {
        return (scancode == C && !extended).then_some(&[STOP]);
    }
    translate(scancode, state.shifted, extended)
}

fn serial() -> Option<u8> {
    if port_in(SERIAL, LINE_STATUS).ok()? & READY == 0 {
        return None;
    }
    match port_in(SERIAL, DATA).ok()? {
        b'\r' => Some(b'\n'),
        0x7f => Some(0x08),
        byte => Some(byte),
    }
}

fn main(argument: u64) -> u64 {
    let wanted = usize::try_from(argument).unwrap_or(0);
    let lines = LINES.get(..wanted).unwrap_or(&LINES);
    let has_keyboard = port_in(KEYBOARD_STATUS, 0).is_ok();
    let has_serial = port_in(SERIAL, LINE_STATUS).is_ok();
    let wanted = has_keyboard && !lines.is_empty();
    let set_up = keyboard_controller::set_up(&mut Ports, wanted);
    let every_source_interrupts = set_up == wanted
        && lines.len()
            == [has_keyboard, has_serial]
                .into_iter()
                .filter(|&has| has)
                .count();
    let mut state = Keyboard::default();
    let mut served = None;
    loop {
        let typed = keyboard(&mut state).unwrap_or_default();
        let received = serial();
        let keys = typed.iter().copied().chain(received);
        let mut idle = true;
        for key in keys {
            idle = false;
            if input::send(OUTPUT, key).is_err() {
                return 1;
            }
        }
        if idle && (!every_source_interrupts || waiting()) {
            let until = if every_source_interrupts {
                FOREVER
            } else {
                deadline(PAUSE)
            };
            if let Some(line) = served.take()
                && confirm(line).is_err()
            {
                return 2;
            }
            served = wait_any(lines, until)
                .ok()
                .and_then(|index| lines.get(index).copied());
        }
    }
}
