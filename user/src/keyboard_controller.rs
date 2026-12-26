//! Setting up the PS/2 keyboard controller: its keyboard interrupt turned on,
//! and the ports that write to it given up for good, since a command to it
//! can reset the machine.
//!
//! Attack: `mutants user/src/keyboard_controller.rs`

use crate::Error;

const READ_CONFIGURATION: u8 = 0x20;
const WRITE_CONFIGURATION: u8 = 0x60;
const DISABLE_MOUSE: u8 = 0xa7;
const DISABLE_KEYBOARD: u8 = 0xad;
const ENABLE_KEYBOARD: u8 = 0xae;
/// The status bit that says a byte waits to be read.
pub const READY: u8 = 1;
const BUSY: u8 = 1 << 1;
const KEYBOARD_INTERRUPT: u8 = 1;
const KEYBOARD_DISABLED: u8 = 1 << 4;
/// How often the status is read, a rest apart, before the controller counts
/// as stuck.
const LOOKS: usize = 100;
/// More bytes than a controller keeps waiting.
const WAITING: usize = 32;
/// How often the configuration is read for two answers in a row to agree.
const READS: usize = 8;

/// The controller's ports.
pub trait Controller {
    fn status(&mut self) -> Result<u8, Error>;
    /// Takes the byte that waits.
    fn read(&mut self) -> Result<u8, Error>;
    fn command(&mut self, command: u8) -> Result<(), Error>;
    fn write(&mut self, byte: u8) -> Result<(), Error>;
    /// Waits about a millisecond.
    fn rest(&mut self);
    /// Gives up [`Self::command`] and [`Self::write`] for good.
    fn give_up_writing(&mut self);
}

/// Turns the keyboard's interrupt on, if `wanted`, and gives up writing to
/// the controller, whether that worked or not; answers whether this run turned
/// it on. A run after a restart can no longer write, so it does not know and
/// answers no, as for a controller that does not answer: the caller then polls
/// the keyboard, which stays on.
pub fn set_up(controller: &mut impl Controller, wanted: bool) -> bool {
    let on = wanted && enable_interrupt(controller);
    controller.give_up_writing();
    on
}

fn enable_interrupt(controller: &mut impl Controller) -> bool {
    if settle(controller, false).is_none() {
        return false;
    }
    if controller.command(DISABLE_KEYBOARD).is_err() {
        return false;
    }
    let on = configure(controller).is_some();
    if !on {
        let _ = send(controller, ENABLE_KEYBOARD);
    }
    on
}

/// Sets the interrupt in the configuration while neither device can send, so
/// that no key or mouse byte is read as the configuration.
fn configure(controller: &mut impl Controller) -> Option<()> {
    send(controller, DISABLE_MOUSE)?;
    settle(controller, false)?;
    drain(controller)?;
    let configuration = configuration(controller)?;
    drain(controller)?;
    send(controller, WRITE_CONFIGURATION)?;
    settle(controller, false)?;
    let wanted = (configuration | KEYBOARD_INTERRUPT) & !KEYBOARD_DISABLED;
    controller.write(wanted).ok()
}

/// The configuration, once two answers in a row agree: a byte already on its
/// way when its device was turned off may come before the first.
fn configuration(controller: &mut impl Controller) -> Option<u8> {
    let mut last = None;
    for _ in 0..READS {
        send(controller, READ_CONFIGURATION)?;
        settle(controller, true)?;
        let answer = Some(controller.read().ok()?);
        if answer == last {
            return answer;
        }
        last = answer;
    }
    None
}

fn send(controller: &mut impl Controller, command: u8) -> Option<()> {
    settle(controller, false)?;
    controller.command(command).ok()
}

/// Waits until a byte can be read, if `full`, or until one can be written.
fn settle(controller: &mut impl Controller, full: bool) -> Option<()> {
    let (bit, settled) = if full { (READY, READY) } else { (BUSY, 0) };
    for _ in 0..LOOKS {
        if controller.status().ok()? & bit == settled {
            return Some(());
        }
        controller.rest();
    }
    None
}

/// Drops the bytes that wait.
fn drain(controller: &mut impl Controller) -> Option<()> {
    for _ in 0..WAITING {
        if controller.status().ok()? & READY == 0 {
            return Some(());
        }
        controller.read().ok()?;
    }
    None
}

#[cfg(test)]
mod tests;
