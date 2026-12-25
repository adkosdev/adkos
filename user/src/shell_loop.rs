//! The loop in which the shell reads a line, runs the step it asks for and
//! forgets both.
//!
//! Attack: `mutants user/src/shell_loop.rs`

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_console::Editor;
use adkos_crypto::Secret;
use adkos_shell::asked::{Asked, asked};
use adkos_shell::danger::Care;
use adkos_shell::files::Place;
use adkos_shell::steps::{Entry, Failed, Files, Kind, LARGEST, Person, answer, deliver, on_file};
use adkos_shell::system::Query;
use adkos_shell::{Command, Echo, Launch, Verb};
use zeroize::Zeroize;

use crate::account_steps::{Unlocked, Users};
use crate::install_steps::{self, Installer};
use crate::net_steps::{self, Network};
use crate::prompt::{self, Console, Keys};
use crate::storage::whole;
use crate::{Error, MAX_MESSAGE, file, then_wiped};

/// The boot's modes in which the shell starts with something else than a
/// prompt. In any other, install mode or an unknown one, the disk and the
/// accounts stay closed.
const MODE_NORMAL: u64 = 0;
const MODE_TEST: u64 = 1;

/// The person at the console and what the shell reaches for them.
pub trait Shell: Console + Keys + Person<file::Fault> {
    type Files: Files<Fault = file::Fault>;
    type Installer: Installer;
    type Network: Network;
    fn files(&self) -> Self::Files;
    fn installer(&self) -> Self::Installer;
    fn network(&self) -> Self::Network;
    /// Shows that a line can be typed, and whether the screen still shows
    /// what is typed.
    fn prompt(&mut self) -> bool;
    /// Waits until the checks of test mode have shown their results and saved
    /// their report, or have stopped.
    fn wait_for_checks(&self);
    /// The kernel's records at `path`.
    fn query<'r>(&self, path: &str, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r [u8], Error>;
    /// Runs a program until it ends, lent the session `user` of the account
    /// the line grants it.
    fn run(
        &mut self,
        launch: &Launch<'_>,
        user: Option<u64>,
        reply: &mut [u8; MAX_MESSAGE],
    ) -> fmt::Result;
}

/// Why the shell ended, which is its exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// The console took no text before the first prompt.
    Start = 1,
    /// There are no more keys.
    Keys = 2,
    /// The console takes no more text.
    Console = 3,
}

/// Opens the disk, or shows that this is test mode, as the boot's `mode`
/// asks, and then runs the lines typed at `shell` until its keys or its
/// console fail. A line and what answered it are wiped before the next, as is
/// the stack that running it used, since both may hold a secret.
pub fn serve(mode: u64, shell: &mut impl Shell, users: impl Users) -> Stopped {
    let mut session = Unlocked::new(users);
    let started = match mode {
        MODE_NORMAL => then_wiped(|| session.open_disk(shell)),
        MODE_TEST => show_checks(shell),
        _ => Ok(()),
    };
    if started
        .and_then(|()| writeln!(shell, "shell ready, type help"))
        .is_err()
    {
        return Stopped::Start;
    }
    let mut reply = Secret::new([0; MAX_MESSAGE]);
    let mut here = Place::root();
    let mut editor = Editor::new();
    loop {
        let shown = shell.prompt();
        if prompt::type_line(shell, &mut editor, shown).is_none() {
            return Stopped::Keys;
        }
        let line = Secret::new(Vec::from(editor.line()));
        let text = core::str::from_utf8(line.expose()).unwrap_or_default();
        let echo = format!("{}", Echo(text));
        editor.finish(echo.split_whitespace().eq(text.split_whitespace()));
        let run = || {
            shell.log(format_args!("> {echo}"))?;
            execute(text, &mut here, &mut session, reply.expose_mut(), shell)
        };
        if !text.trim().is_empty() && then_wiped(run).is_err() {
            return Stopped::Console;
        }
        reply.expose_mut().zeroize();
    }
}

/// Says that this is test mode and waits for the checks to end.
fn show_checks(shell: &mut impl Shell) -> fmt::Result {
    writeln!(
        shell,
        "test mode, not secure: for diagnosis only; disks and accounts stay closed"
    )?;
    writeln!(shell, "running the checks")?;
    shell.wait_for_checks();
    Ok(())
}

/// Runs the step `line` asks for, or says why not.
fn execute(
    line: &str,
    here: &mut Place,
    session: &mut Unlocked<impl Users>,
    reply: &mut [u8; MAX_MESSAGE],
    shell: &mut impl Shell,
) -> fmt::Result {
    let asked = match asked(line, here) {
        Ok(asked) => asked,
        Err(refused) => return writeln!(shell, "error: {refused}"),
    };
    match asked {
        Asked::User(asked) => session.user(&asked.request, asked.care, reply, shell),
        Asked::OldUser(request, instead) => {
            session.user(&request, Care::default(), reply, shell)?;
            instead.map_or(Ok(()), |instead| writeln!(shell, "{instead}"))
        }
        Asked::Send(peer, text) => net_steps::send(&shell.network(), peer, text, shell),
        Asked::Names(found) => net_steps::names(&shell.network(), found, shell),
        Asked::Check => install_steps::check_machine(&shell.installer(), shell),
        Asked::Install(install) => install_steps::install_disk(&shell.installer(), &install, shell),
        Asked::Run(launch) => shell.run(&launch, session.of_grant(launch.grant), reply),
        Asked::Help(help) => write!(shell, "{help}"),
        Asked::Kernel(query) => ask_kernel(&query, here, reply, shell),
        Asked::File(request) => on_file(&shell.files(), &request, here, shell),
        Asked::Old(command, instead) => {
            write!(shell, "{instead}")?;
            match command {
                Ok(command) => old_command(&command, reply, shell),
                Err(refused) => writeln!(shell, "error: {refused}"),
            }
        }
    }
}

/// Runs `ls`, `get` or `help` on `proc`, `sys` or `dev`.
fn ask_kernel(
    asked: &Query<'_>,
    here: &Place,
    reply: &mut [u8; MAX_MESSAGE],
    shell: &mut impl Shell,
) -> fmt::Result {
    let path = format!("{}", asked.path());
    let records = match shell.query(&path, reply) {
        Ok(records) => core::str::from_utf8(records).unwrap_or_default(),
        Err(error) => return writeln!(shell, "error: {}", unanswered(error)),
    };
    deliver(
        &shell.files(),
        asked.save(),
        asked.care(),
        here,
        shell,
        |mut out| asked.answer(records, &mut out).map_err(Failed::Shown),
    )
}

/// Runs a line of the first spelling: on a file, on the disks or on the
/// kernel's records.
fn old_command(
    command: &Command<'_>,
    reply: &mut [u8; MAX_MESSAGE],
    shell: &mut impl Shell,
) -> fmt::Result {
    let file = command.file().filter(|_| command.verb != Verb::Help);
    let records = if let Some(path) = file {
        match answer(&shell.files(), command, path) {
            Ok(records) => records,
            Err(fault) => return shell.fault(fault),
        }
    } else if command.lists_disks() {
        match install_steps::disks(&shell.installer()) {
            Ok(records) => records,
            Err(_) => return writeln!(shell, "error: {}", install_steps::UNLISTED),
        }
    } else {
        match command.query().map(|path| shell.query(path, reply)) {
            None => String::new(),
            Some(Ok(records)) => String::from(core::str::from_utf8(records).unwrap_or_default()),
            Some(Err(error)) => return writeln!(shell, "error: {}", unanswered(error)),
        }
    };
    if command.verb == Verb::Get && file.is_some() {
        return records
            .lines()
            .try_for_each(|line| writeln!(shell, "{line}"));
    }
    match command.render(&records, shell) {
        Ok(()) => Ok(()),
        Err(adkos_shell::Error::Output) => Err(fmt::Error),
        Err(error) => writeln!(shell, "error: {error}"),
    }
}

/// An entry of a directory as the steps on files take it.
#[must_use]
pub fn entry<'a>(found: &file::Entry<'a>) -> Entry<'a> {
    Entry {
        name: found.name.0,
        kind: if found.kind == file::Kind::Directory {
            Kind::Directory
        } else {
            Kind::File
        },
        size: found.size,
    }
}

/// The whole of the file at `path`, `suffix` added to its name, up to
/// [`LARGEST`] bytes. `get` appends what a file holds from an offset on.
pub fn read(
    path: &str,
    suffix: &[u8],
    mut get: impl FnMut(&str, u64, &mut Vec<u8>) -> Result<usize, file::Fault>,
) -> Result<Vec<u8>, file::Fault> {
    let name = [path.as_bytes(), suffix].concat();
    let name = core::str::from_utf8(&name).map_err(|_| file::Fault::Channel(Error::BadAddress))?;
    whole(LARGEST, |offset, into| get(name, offset, into))?
        .ok_or(file::Fault::Channel(Error::NoMemory))
}

/// Says why the files service did not do what was asked.
pub fn say_fault(fault: file::Fault, console: &mut impl Write) -> fmt::Result {
    write!(console, "error: ")?;
    match fault {
        file::Fault::Failed(failure) => writeln!(console, "{}", file::explain(failure)),
        file::Fault::Status(code) => {
            writeln!(console, "the files service answered status {code:#x}")
        }
        file::Fault::Channel(Error::PeerClosed) => writeln!(
            console,
            "no storage: the files service has ended; its last line says why"
        ),
        file::Fault::Channel(error) => {
            writeln!(console, "the files service did not answer: {error:?}")
        }
    }
}

/// Why the kernel's namespace did not answer a query.
const fn unanswered(error: Error) -> &'static str {
    match error {
        Error::NotFound => {
            "the kernel has no such record; ls proc, ls sys and ls dev show what it has"
        }
        _ => "the kernel did not answer the query",
    }
}

#[cfg(test)]
mod tests;
