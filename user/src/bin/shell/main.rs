//! Attack: none, joins the libraries to what the kernel granted, with no logic

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

mod programs;
mod services;

use core::fmt::{self, Write};

use adkos_console::{Ahead, MAX_LINE};
use adkos_crypto::Secret;
use adkos_shell::Launch;
use adkos_shell::steps::Person;
use adkos_user::lending::Lent;
use adkos_user::prompt::{self, MAX_PRINTED, Printed, confirmed};
use adkos_user::shell_loop::{self, Shell};
use adkos_user::{
    Error, MAX_MESSAGE, Text as Line, file, input, query, run_steps, screen, wait, write,
};
use zeroize::Zeroize;

use programs::{Archive, Child, Foreground};
use services::{Accounts, Installs, Net, Storage};

adkos_user::entry!(main);

const INPUT: u64 = 0;
const CONSOLE: u64 = 1;
const NAMESPACE: u64 = 2;
const LAUNCHER: u64 = 3;
const FILES: u64 = 4;
const NET: u64 = 5;
const USERS: u64 = 6;
const SELFTEST: u64 = 7;
const SCREEN: u64 = 8;
const PROMPT: &[u8] = b"\x1b[33m> \x1b[0m";

struct Console {
    ahead: Secret<Ahead>,
    line: Printed,
    screen: bool,
}

impl Write for Console {
    /// Prints each line that ends to the log and the screen.
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.line.add(text, |line| {
            write(CONSOLE, line).map_err(|_| fmt::Error)?;
            self.screen = self.screen && show(line);
            Ok(())
        })
    }
}

impl prompt::Keys for Console {
    fn next(&mut self) -> Option<u8> {
        self.ahead
            .expose_mut()
            .next_key(|| input::receive(INPUT))
            .ok()
    }

    fn echo(&mut self, bytes: &[u8]) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the keys count all the same, and the next prompt finds out that the screen is gone"
        )]
        let _ = screen::text(SCREEN, bytes);
    }
}

impl prompt::Console for Console {
    fn drop_pending(&mut self) -> Result<(), Error> {
        self.ahead.expose_mut().zeroize();
        input::drop_pending(INPUT)
    }

    fn ask<'l>(
        &mut self,
        line: &'l mut [u8; MAX_LINE],
        shown: bool,
    ) -> Result<&'l str, fmt::Error> {
        let typed = prompt::read_line(self, line, shown).ok_or(fmt::Error)?;
        Ok(core::str::from_utf8(typed).unwrap_or_default().trim())
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "the console passes at most MAX_PRINTED bytes, one less than the buffer"
)]
fn show(line: &[u8]) -> bool {
    let mut text = [0; MAX_PRINTED + 1];
    text[..line.len()].copy_from_slice(line);
    text[line.len()] = b'\n';
    let shown = screen::text(SCREEN, &text[..=line.len()]).is_ok();
    text.zeroize();
    shown
}

impl Person<file::Fault> for Console {
    fn confirmed(&mut self, question: &str) -> Result<bool, fmt::Error> {
        confirmed(question, self)
    }

    /// Writes `line` to the console log alone: the screen already shows it.
    fn log(&mut self, line: fmt::Arguments<'_>) -> fmt::Result {
        let mut text = Line::<{ 2 * MAX_LINE }>::new();
        text.write_fmt(line)?;
        write(CONSOLE, text.as_bytes())
            .map(drop)
            .map_err(|_| fmt::Error)
    }

    fn fault(&mut self, fault: file::Fault) -> fmt::Result {
        shell_loop::say_fault(fault, self)
    }
}

impl Shell for Console {
    type Files = Storage;
    type Installer = Installs;
    type Network = Net;

    fn files(&self) -> Storage {
        Storage
    }

    fn installer(&self) -> Installs {
        Installs
    }

    fn network(&self) -> Net {
        Net
    }

    fn prompt(&mut self) -> bool {
        self.screen = self.screen && screen::text(SCREEN, PROMPT).is_ok();
        self.screen
    }

    fn wait_for_checks(&self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "checks that ended without a word are over too"
        )]
        let _ = wait(SELFTEST, &mut [0; 8]);
    }

    fn query<'r>(&self, path: &str, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r [u8], Error> {
        query(NAMESPACE, path, reply)
    }

    fn run(
        &mut self,
        launch: &Launch<'_>,
        user: Option<u64>,
        reply: &mut [u8; MAX_MESSAGE],
    ) -> fmt::Result {
        let child = match run_steps::start(&Archive, launch) {
            Ok(child) => child,
            Err(why) => return writeln!(self, "error: {why}"),
        };
        let mut program = Foreground {
            child,
            lent: Lent::new(Child(child.channel), launch.grant, user),
        };
        let followed = run_steps::follow(&mut program, self.ahead.expose_mut(), reply);
        child.close();
        followed.say(self)
    }
}

/// Its argument is the boot's mode.
fn main(mode: u64) -> u64 {
    let mut console = Console {
        ahead: Secret::new(Ahead::new()),
        line: Printed::default(),
        screen: true,
    };
    shell_loop::serve(mode, &mut console, Accounts) as u64
}
