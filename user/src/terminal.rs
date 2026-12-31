//! The keys and the screen the shell talks to the person through.
//!
//! Attack: `mutants user/src/terminal.rs`

use alloc::format;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_console::{Editor, MAX_LINE, Missed};
use adkos_crypto::Secret;
use adkos_hid::Layout;
use adkos_shell::steps;
use zeroize::Zeroize;

use crate::keys::{Typed, Typing};
use crate::prompt::{self, Console, Keys, MAX_PRINTED, Printed, confirmed};
use crate::run_steps::{Followed, Running, follow};
use crate::{Error, FOREVER, MAX_MESSAGE, Text, files, protocol};

/// The most bytes that one byte of a line takes in the log: the two of `\u{f1}`
/// take six.
const ESCAPED: usize = 3;
const PROMPT: &[u8] = b"\x1b[33m> \x1b[0m";

/// What a terminal is made of.
pub trait Device {
    /// Waits for the next key.
    fn key(&self) -> Result<Typed, Error>;
    /// Drops the keys that wait.
    fn drop_keys(&self) -> Result<(), Error>;
    /// Writes a line to the log.
    fn log(&self, line: &[u8]) -> Result<(), Error>;
    /// Writes text to the screen.
    fn show(&self, text: &[u8]) -> Result<(), Error>;
}

/// A console on a device. Every line goes to the log and to the screen, until
/// the screen refuses one; without the log nothing is printed.
#[expect(
    missing_debug_implementations,
    reason = "it holds typed passwords, which are never printed"
)]
pub struct Terminal<D> {
    pub device: D,
    typing: Secret<Typing>,
    line: Printed,
    screen: bool,
}

impl<D: Device> Terminal<D> {
    pub fn new(device: D) -> Self {
        Self {
            device,
            typing: Secret::new(Typing::default()),
            line: Printed::default(),
            screen: true,
        }
    }

    /// Reads the keys as a keyboard with `layout` prints them from now on.
    pub fn set_layout(&mut self, layout: Layout) {
        self.typing.expose_mut().set_layout(layout);
    }

    /// Shows on the screen alone, before a secret, which layout the keys are
    /// read in: a serial line sends its bytes, which have none.
    fn show_layout(&mut self) {
        let name = self.typing.expose().layout().name();
        self.echo(format!("keyboard {name}, Tab changes it: ").as_bytes());
    }

    /// Shows that a line can be typed.
    pub fn prompt(&mut self) {
        self.echo(PROMPT);
    }

    /// Says why a line that lost what `missed` tells is refused, and drops the
    /// keys typed after it, however many: they may be a password or a yes for
    /// what it did not get to ask.
    pub fn refuse(&mut self, missed: Missed) -> fmt::Result {
        while let Err(error) = self.drop_pending() {
            if error != Error::TimedOut {
                return Err(fmt::Error);
            }
        }
        writeln!(self, "error: {}", prompt::refusal(missed))
    }

    /// Serves `program` until it ends or Ctrl+C kills it, and keeps the other
    /// keys typed meanwhile for the next line.
    pub fn follow<'r>(
        &mut self,
        program: &mut impl Running,
        reply: &'r mut [u8; MAX_MESSAGE],
    ) -> Followed<'r> {
        protocol::within(FOREVER, || follow(program, self.typing.expose_mut(), reply))
    }
}

impl<D: Device> Write for Terminal<D> {
    /// Prints each line that ends.
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.line.add(text, |line| {
            log(&self.device, core::str::from_utf8(line).unwrap_or_default())?;
            self.screen = self.screen && show_line(&self.device, line);
            Ok(())
        })
    }
}

/// Refuses the line of `editor` when it is a secret, which is not `shown`,
/// that not every keyboard can type.
fn plain(editor: &Editor, shown: bool) -> Result<(), Missed> {
    if shown || editor.line().is_ascii() {
        Ok(())
    } else {
        Err(Missed::Secret)
    }
}

/// Writes `line` to the log, which holds only ASCII, with any other character
/// as `\u{f1}`, so that the log tells one name from another.
fn log(device: &impl Device, line: &str) -> fmt::Result {
    let mut text = Secret::new(Vec::with_capacity(ESCAPED.saturating_mul(line.len())));
    for letter in line.chars() {
        let held = text.expose_mut();
        if letter.is_ascii() {
            held.extend(u8::try_from(letter));
        } else {
            held.extend(letter.escape_unicode().flat_map(u8::try_from));
        }
    }
    device.log(text.expose()).map_err(|_| fmt::Error)
}

/// Shows `line` in one write that also ends it, and says whether the screen
/// took it.
fn show_line(device: &impl Device, line: &[u8]) -> bool {
    let mut text = Secret::new([0; MAX_PRINTED + 1]);
    let held = text.expose_mut();
    for (place, byte) in held.iter_mut().zip(line.iter().chain(b"\n")) {
        *place = *byte;
    }
    held.get(..=line.len())
        .is_some_and(|line| device.show(line).is_ok())
}

impl<D: Device> Keys for Terminal<D> {
    fn next(&mut self) -> Option<u8> {
        let device = &self.device;
        self.typing.expose_mut().next_byte(|| device.key()).ok()
    }

    fn lost(&mut self) -> bool {
        let device = &self.device;
        self.typing.expose_mut().lost(|| device.key())
    }

    fn echo(&mut self, bytes: &[u8]) {
        self.screen = self.screen && self.device.show(bytes).is_ok();
    }

    fn change_layout(&mut self) {
        self.set_layout(self.typing.expose().layout().next());
        self.echo(b"\n");
        self.show_layout();
    }
}

impl<D: Device> Console for Terminal<D> {
    fn drop_pending(&mut self) -> Result<(), Error> {
        self.typing.expose_mut().zeroize();
        self.device.drop_keys()
    }

    fn ask<'l>(
        &mut self,
        line: &'l mut [u8; MAX_LINE],
        shown: bool,
    ) -> Result<&'l str, fmt::Error> {
        let mut editor = Editor::new();
        if !shown {
            self.show_layout();
        }
        while let Err(missed) = prompt::type_line(self, &mut editor, shown)
            .ok_or(fmt::Error)?
            .and_then(|()| plain(&editor, shown))
        {
            editor.finish(false);
            self.refuse(missed)?;
            writeln!(self, "type it again:")?;
            if !shown {
                self.show_layout();
            }
        }
        let typed = editor.line();
        let copied = line.get_mut(..typed.len()).ok_or(fmt::Error)?;
        copied.copy_from_slice(typed);
        Ok(core::str::from_utf8(copied).unwrap_or_default().trim())
    }
}

impl<D: Device> steps::Asks for Terminal<D> {
    fn confirmed(&mut self, question: &str) -> Result<bool, fmt::Error> {
        confirmed(question, self)
    }

    /// Writes `line` to the log alone: the screen already shows it.
    fn log(&mut self, line: fmt::Arguments<'_>) -> fmt::Result {
        let mut text = Text::<{ 2 * MAX_LINE }>::new();
        text.write_fmt(line)?;
        log(
            &self.device,
            core::str::from_utf8(text.as_bytes()).unwrap_or_default(),
        )
    }
}

impl<D: Device> steps::Person<files::Fault> for Terminal<D> {
    fn fault(&mut self, fault: files::Fault) -> fmt::Result {
        write!(self, "error: ")?;
        match fault {
            files::Fault::Failed(failure) => writeln!(self, "{}", files::explain(failure)),
            files::Fault::Status(code) => {
                writeln!(self, "the files service answered status {code:#x}")
            }
            files::Fault::Channel(Error::PeerClosed) => writeln!(
                self,
                "no storage: the files service has ended; its last line says why"
            ),
            files::Fault::Channel(error) => {
                writeln!(self, "the files service did not answer: {error:?}")
            }
        }
    }
}

#[cfg(test)]
mod tests;
