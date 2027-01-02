//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_hid::{Press, Scancodes, Typed};
use adkos_user::keyboard_controller::{self, Controller, READY};
use adkos_user::{
    Error, FOREVER, Interrupts, deadline, driver, input, keys, port_in, port_out, release, sleep,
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

fn keyboard(state: &mut Scancodes) -> Option<Press> {
    let status = port_in(KEYBOARD_STATUS, 0).ok()?;
    if status & READY == 0 {
        return None;
    }
    let scancode = port_in(KEYBOARD_DATA, 0).ok()?;
    if status & AUXILIARY != 0 {
        return None;
    }
    state.press(scancode)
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
    let (interrupts, lines) = match driver::interrupts(!lines.is_empty(), lines) {
        Ok(Some(interrupts)) => (interrupts, lines),
        _ => (Interrupts::new(&[]), &[][..]),
    };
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
    let mut state = Scancodes::default();
    loop {
        let typed = keyboard(&mut state).map(Typed::Press);
        let received = serial().map(Typed::Byte);
        let keys = typed.into_iter().chain(received);
        let mut idle = true;
        for key in keys {
            idle = false;
            if input::send(OUTPUT, keys::event(key)).is_err() {
                return 1;
            }
        }
        if idle && (!every_source_interrupts || waiting()) {
            let until = if every_source_interrupts {
                FOREVER
            } else {
                deadline(PAUSE)
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a wait that ends early or fails only makes the loop poll the lines again sooner"
            )]
            let _ = interrupts.wait(&[], until);
        }
    }
}
