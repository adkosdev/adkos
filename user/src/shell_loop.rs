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
use adkos_shell::Echo;
use adkos_shell::asked::{Asked, asked};
use adkos_shell::clock;
use adkos_shell::disk;
use adkos_shell::files::Place;
use adkos_shell::home;
use adkos_shell::run::Launch;
use adkos_shell::steps::{Asks, Entry, Failed, Files, Kind, deliver, on_file};
use adkos_shell::system::Query;
use adkos_vault::phrase;
use zeroize::Zeroize;

use crate::account_steps::{self, Unlocked, Users};
use crate::install_steps::{self, Installer};
use crate::lending::Lent;
use crate::net_steps::{self, Network};
use crate::prompt::{self, Console as _};
use crate::protocol::{self, patience};
use crate::run_steps::{self, Program, Programs};
use crate::terminal::{Device, Terminal};
use crate::{Child, Error, MAX_MESSAGE, files, then_wiped};

/// The boot's modes in which the shell starts with something else than a
/// prompt. In any other, install mode or an unknown one, the disk and the
/// accounts stay closed.
const MODE_NORMAL: u64 = 0;
const MODE_TEST: u64 = 1;

/// The terminal's device and what the shell reaches besides.
pub trait Machine: Device + Programs {
    type Files: Files<Fault = files::Fault>;
    type Installer: Installer;
    type Network: Network;
    type Program: Program;
    fn files(&self) -> Self::Files;
    fn installer(&self) -> Self::Installer;
    fn network(&self) -> Self::Network;
    /// A program that was started, with the services lent to it.
    fn program(&self, child: Child) -> Self::Program;
    /// Waits until the checks of test mode have shown their results and saved
    /// their report, or have stopped.
    fn wait_for_checks(&self);
    /// The time of day in nanoseconds since 1970, if there is a time service.
    fn now(&self) -> Option<u64>;
    /// Nanoseconds since the start.
    fn clock(&self) -> u64;
    /// The kernel's records at `path`.
    fn query<'r>(&self, path: &str, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r [u8], Error>;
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
pub fn serve(mode: u64, shell: &mut Terminal<impl Machine>, users: impl Users) -> Stopped {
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
        shell.prompt();
        match prompt::type_line(shell, &mut editor, true) {
            None => return Stopped::Keys,
            Some(Ok(())) => {}
            Some(Err(missed)) => {
                if shell.refuse(prompt::refusal(missed)).is_err() {
                    return Stopped::Console;
                }
                continue;
            }
        }
        let line = Secret::new(Vec::from(editor.line()));
        let text = core::str::from_utf8(line.expose()).unwrap_or_default();
        let echo = Secret::new(format!("{}", Echo(text)));
        let echo = echo.expose();
        let whole = echo.split_whitespace().eq(text.split_whitespace());
        let words = !home::writes(text) && then_wiped(|| has_a_key(text, &here));
        editor.finish(whole && !words);
        if words {
            if shell.refuse(prompt::WORDS).is_err() {
                return Stopped::Console;
            }
            continue;
        }
        let run = || {
            shell.log(format_args!("> {echo}"))?;
            protocol::within(patience::LINE, || {
                execute(text, &mut here, &mut session, reply.expose_mut(), shell)
            })
        };
        if !text.trim().is_empty() && then_wiped(run).is_err() {
            return Stopped::Console;
        }
        reply.expose_mut().zeroize();
    }
}

/// Words in a row of the list of the recovery keys, which have 24, for which a
/// line that the shell takes is refused: one with three filters may have 13,
/// as `where`, `name`, `like` and `sort` are in the list.
const KEY_ROW: usize = 20;
/// The same for a line that the shell does not take, and so never runs.
const STRAY_ROW: usize = 6;

/// Whether `line` may hold the words of a recovery key or of the device
/// phrase, or a part of them, typed where a command goes.
fn has_a_key(line: &str, here: &Place) -> bool {
    phrase::has_row(line, KEY_ROW)
        || (phrase::has_row(line, STRAY_ROW) && asked(line, here).is_err())
}

/// Says that this is test mode and waits for the checks to end.
fn show_checks(shell: &mut Terminal<impl Machine>) -> fmt::Result {
    writeln!(
        shell,
        "test mode, not secure: for diagnosis only; disks and accounts stay closed"
    )?;
    writeln!(shell, "running the checks")?;
    shell.device.wait_for_checks();
    Ok(())
}

/// Runs the step `line` asks for, or says why not.
fn execute(
    line: &str,
    here: &mut Place,
    session: &mut Unlocked<impl Users>,
    reply: &mut [u8; MAX_MESSAGE],
    shell: &mut Terminal<impl Machine>,
) -> fmt::Result {
    let asked = match asked(line, here) {
        Ok(asked) => asked,
        Err(refused) => return writeln!(shell, "error: {refused}"),
    };
    match asked {
        Asked::User(asked) => session.user(&asked.request, asked.care, reply, shell),
        Asked::Home(request) => session.item(&request, reply, shell),
        Asked::Net(asked) => net_steps::on_net(&shell.device.network(), asked, shell),
        Asked::Disk(disk::Ask::Password) => session.disk_password(shell),
        Asked::Disk(disk::Ask::Recovery) => session.disk_recovery(shell),
        Asked::Disk(disk::Ask::Check) => {
            install_steps::check_machine(&shell.device.installer(), shell)
        }
        Asked::Disk(disk::Ask::Install(install)) => {
            install_steps::install_disk(&shell.device.installer(), &install, shell)
        }
        Asked::Disk(disk::Ask::Erase(erase)) => {
            install_steps::erase_disk(&shell.device.installer(), erase, shell)
        }
        Asked::Layout(layout) => {
            shell.set_layout(layout);
            writeln!(
                shell,
                "the keyboard layout is {} until the machine stops",
                layout.name()
            )
        }
        Asked::Time(nanoseconds) => {
            let at = shell.device.clock();
            session.set_time((nanoseconds, at), shell)
        }
        Asked::Run(launch) => run(&launch, session.of_grant(launch.grant), reply, shell),
        Asked::Help(help) => write!(shell, "{help}"),
        Asked::Records(query) => show_records(&query, session, here, reply, shell),
        Asked::File(request) => on_file(&shell.device.files(), &request, here, shell),
    }
}

/// Runs a program until it ends, or until Ctrl+C kills it, lent the session
/// `user` of the account the line names, if it is unlocked.
fn run(
    launch: &Launch<'_>,
    user: Option<u64>,
    reply: &mut [u8; MAX_MESSAGE],
    shell: &mut Terminal<impl Machine>,
) -> fmt::Result {
    let file = match run_steps::open_lent(&shell.device, launch.grant.as_ref()) {
        Ok(file) => file,
        Err(why) => return writeln!(shell, "error: {why}"),
    };
    let child = match run_steps::start(&shell.device, launch) {
        Ok(child) => child,
        Err(why) => {
            if let Some(file) = file {
                Programs::release(&shell.device, file);
            }
            return writeln!(shell, "error: {why}");
        }
    };
    let program = shell.device.program(child);
    let mut program = Lent::new(program, launch.grant.as_ref(), file, user);
    let followed = shell.follow(&mut program, reply);
    program.close();
    program.lender().close();
    followed.say(shell)
}

/// Runs `ls`, `get` or `help` on a kind with records.
fn show_records(
    asked: &Query<'_>,
    session: &Unlocked<impl Users>,
    here: &Place,
    reply: &mut [u8; MAX_MESSAGE],
    shell: &mut Terminal<impl Machine>,
) -> fmt::Result {
    let (held, listed, told);
    let records = if asked.on_disks() {
        held = install_steps::disks(&shell.device.installer());
        match &held {
            Ok(records) => records.as_str(),
            Err(_) => return writeln!(shell, "error: {}", install_steps::UNLISTED),
        }
    } else if asked.on_users() {
        listed = session.accounts();
        match &listed {
            Ok(records) => records.as_str(),
            Err(fault) => return account_steps::refused(*fault, shell),
        }
    } else {
        let path = format!("{}", asked.path());
        match shell.device.query(&path, reply) {
            Ok(records) => {
                let records = core::str::from_utf8(records).unwrap_or_default();
                if asked.on_sys() {
                    told = clock::with_now(records, || shell.device.now());
                    &told
                } else {
                    records
                }
            }
            Err(error) => return writeln!(shell, "error: {}", unanswered(error)),
        }
    };
    deliver(
        &shell.device.files(),
        asked.save(),
        asked.care(),
        here,
        shell,
        |mut out| asked.answer(records, &mut out).map_err(Failed::Shown),
    )
}

/// What `about` tells of the entry `name` as the steps on files take it.
#[must_use]
pub fn entry<'a>(name: &'a str, about: &files::About) -> Entry<'a> {
    Entry {
        name,
        kind: if about.kind == files::Kind::Directory {
            Kind::Directory
        } else {
            Kind::File
        },
        size: about.size,
        modified: about.modified,
    }
}

/// Hands `each` the entries that `gather` finds, in the order of the bytes of
/// their names, also when it fails.
pub fn sorted(
    gather: impl FnOnce(&mut Vec<(String, files::About)>) -> Result<(), files::Fault>,
    each: &mut dyn FnMut(Entry<'_>),
) -> Result<(), files::Fault> {
    let mut found = Vec::new();
    let gathered = gather(&mut found);
    found.sort_unstable_by(|(one, _), (other, _)| one.cmp(other));
    for (name, about) in &found {
        each(entry(name, about));
    }
    gathered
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
