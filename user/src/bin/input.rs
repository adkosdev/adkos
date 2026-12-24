//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_console::STOP;
use adkos_user::{FOREVER, Patience, deadline, input, port_in, port_out, sleep, wait_any};

adkos_user::entry!(main);

const KEYBOARD: u64 = 0;
const SERIAL: u64 = 1;
const OUTPUT: u64 = 2;
const DATA: u64 = 0;
const STATUS: u64 = 4;
const LINE_STATUS: u64 = 5;
const READY: u8 = 1;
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
const LINES: [u64; 2] = [3, 4];
const COMMAND: u64 = 4;
const READ_CONFIGURATION: u8 = 0x20;
const WRITE_CONFIGURATION: u8 = 0x60;
const KEYBOARD_INTERRUPT: u8 = 1;
const BUSY: u8 = 1 << 1;
const SETTLE: u64 = 100;

fn settle(full: bool) -> Option<()> {
    let mut patience = Patience::new(SETTLE);
    loop {
        let status = port_in(KEYBOARD, STATUS).ok()?;
        let ready = if full {
            status & READY != 0
        } else {
            status & BUSY == 0
        };
        if ready {
            return Some(());
        }
        if patience.ran_out() {
            return None;
        }
        sleep(1);
    }
}

fn enable_keyboard_interrupt() -> Option<()> {
    settle(false)?;
    port_out(KEYBOARD, COMMAND, READ_CONFIGURATION).ok()?;
    settle(true)?;
    let configuration = port_in(KEYBOARD, DATA).ok()?;
    settle(false)?;
    port_out(KEYBOARD, COMMAND, WRITE_CONFIGURATION).ok()?;
    settle(false)?;
    port_out(KEYBOARD, DATA, configuration | KEYBOARD_INTERRUPT).ok()?;
    Some(())
}

fn waiting() -> bool {
    let ready = |handle, offset| port_in(handle, offset).is_ok_and(|status| status & READY != 0);
    !ready(KEYBOARD, STATUS) && !ready(SERIAL, LINE_STATUS)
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
    let status = port_in(KEYBOARD, STATUS).ok()?;
    if status & READY == 0 {
        return None;
    }
    let scancode = port_in(KEYBOARD, DATA).ok()?;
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
    let has_keyboard = port_in(KEYBOARD, STATUS).is_ok();
    let has_serial = port_in(SERIAL, LINE_STATUS).is_ok();
    if has_keyboard && !lines.is_empty() && enable_keyboard_interrupt().is_none() {
        return 2;
    }
    let every_source_interrupts = lines.len()
        == [has_keyboard, has_serial]
            .into_iter()
            .filter(|&has| has)
            .count();
    let mut state = Keyboard::default();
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
        if idle && waiting() {
            let until = if every_source_interrupts {
                FOREVER
            } else {
                deadline(PAUSE)
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a wait that ends early or fails only makes the loop poll the lines again sooner"
            )]
            let _ = wait_any(lines, until);
        }
    }
}
