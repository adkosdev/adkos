//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

mod file_steps;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_console::{Ahead, Editor, MAX_LINE};
use adkos_crypto::Secret;
use adkos_protocols::file::Request as FileRequest;
use adkos_protocols::install;
use adkos_wire as wire;

use adkos_shell::danger::Care;
use adkos_shell::files::{self, Place};
use adkos_shell::grammar;
use adkos_shell::help;
use adkos_shell::steps::{Failed, answer, deliver, on_file};
use adkos_shell::system::{self, Query};
use adkos_shell::users;
use adkos_shell::{
    Command, Echo, Launch, Verb, account, checks_the_machine, connection, install, launch, names,
};
use adkos_user::account_steps::{Unlocked, Users};
use adkos_user::client::Client;
use adkos_user::install_steps::{self, Installer};
use adkos_user::lending::{Lender, Lent};
use adkos_user::net_steps::{self, Network};
use adkos_user::prompt::{self, MAX_PRINTED, Printed, confirmed};
use adkos_user::run_steps::{self, Next, Programs, Running};
use adkos_user::{
    Ended, Error, FOREVER, MAX_MESSAGE, Options, Text as Line, account as accounts, channel, clock,
    duplicate, file, input, load, protocol, query, receive, release, rights, screen, send, sleep,
    socket, spawn, then_wiped, wait, wait_any, write,
};
use zeroize::Zeroize;

use file_steps::{Service, file_fault, read};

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
const LINE: usize = MAX_LINE;
const _: () = assert!(users::MAX_NAME == adkos_protocols::account::MAX_NAME);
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

    fn ask<'l>(&mut self, line: &'l mut [u8; LINE], shown: bool) -> Result<&'l str, fmt::Error> {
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

/// The install service, which takes the place of files in install mode.
struct Installs;

impl Installer for Installs {
    fn machine<'r>(&self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r str, Error> {
        query(NAMESPACE, "/sys/machine", reply)
            .map(|records| core::str::from_utf8(records).unwrap_or_default())
    }

    fn call<'b, T: wire::Wire<'b>>(
        &self,
        request: &install::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, protocol::Fault<install::Failure>> {
        protocol::ask(
            FILES,
            |bytes, handles| request.encode(protocol::CALL, install::SINCE, bytes, handles),
            (reply, slot),
            install::SINCE,
            install::Failure::from_value,
        )
    }
}

/// Why the kernel's namespace did not answer a query.
fn unanswered(error: Error) -> &'static str {
    match error {
        Error::NotFound => {
            "the kernel has no such record; ls proc, ls sys and ls dev show what it has"
        }
        _ => "the kernel did not answer the query",
    }
}

/// Runs a program in the foreground until it ends, or until Ctrl+C kills it.
fn run(
    launch: &Launch<'_>,
    unlocked: &Unlocked<Accounts>,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let child = match run_steps::start(&Archive, launch) {
        Ok(child) => child,
        Err(why) => return writeln!(console, "error: {why}"),
    };
    let user = unlocked.of_grant(launch.grant);
    let mut program = Foreground {
        child,
        lent: Lent::new(Child(child.channel), launch.grant, user),
    };
    let followed = run_steps::follow(&mut program, console.ahead.expose_mut(), reply);
    child.close();
    followed.say(console)
}

/// The boot archive and the files service, where programs come from.
struct Archive;

impl Programs for Archive {
    fn output(&self) -> Option<u64> {
        duplicate(CONSOLE, rights::ALL).ok()
    }

    fn release(&self, handle: u64) {
        release(handle);
    }

    fn read(&self, path: &str, suffix: &[u8]) -> Result<Vec<u8>, file::Fault> {
        read(path, suffix)
    }

    fn spawn(&self, name: &str, options: &Options<'_>) -> Result<adkos_user::Child, Error> {
        spawn(LAUNCHER, name, options)
    }

    fn load(&self, image: &[u8], options: &Options<'_>) -> Result<adkos_user::Child, Error> {
        load(LAUNCHER, image, options)
    }
}

/// The program that holds the console, and what it was lent.
struct Foreground<'g> {
    child: adkos_user::Child,
    lent: Lent<'g, Child>,
}

impl Running for Foreground<'_> {
    fn next(&mut self) -> Result<Next, Error> {
        let handles = [self.child.process, INPUT, self.child.channel];
        Ok(match wait_any(&handles, FOREVER)? {
            0 => Next::End,
            1 => Next::Key(input::receive(INPUT).ok()),
            _ => Next::Request,
        })
    }

    fn serve(&mut self, reply: &mut [u8; MAX_MESSAGE]) {
        let Ok((len, moved)) = receive(self.child.channel, reply) else {
            sleep(1);
            return;
        };
        let message = Secret::new(Vec::from(reply.get(..len).unwrap_or_default()));
        reply.zeroize();
        self.lent.serve(message.expose(), moved);
    }

    fn kill(&mut self) -> bool {
        self.child.kill().is_ok()
    }

    fn ended<'r>(&mut self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<Ended<'r>, Error> {
        self.child.ended(reply)
    }
}

/// The channel of a program the shell runs, and the services it lends it.
struct Child(u64);

impl Client for Child {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        send(self.0, message, handle).map(drop)
    }

    fn release(&self, handle: u64) {
        release(handle);
    }
}

impl Lender for Child {
    fn account<'b, T: wire::Wire<'b>>(
        &self,
        session: u64,
        request: &accounts::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, accounts::Fault> {
        accounts::call(session, request, reply, slot)
    }

    fn files<'b>(
        &self,
        request: &FileRequest<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(wire::Header, &'b [u8], Option<u64>), Error> {
        protocol::call(
            FILES,
            |bytes, handles| request.encode(protocol::CALL, file::SINCE, bytes, handles),
            reply,
        )
    }

    fn network(&self) -> Option<u64> {
        net_steps::share(&Net)
    }
}

/// The network service, on the shell's channel to it.
struct Net;

impl Network for Net {
    fn call<'b, T: wire::Wire<'b>>(
        &self,
        request: &socket::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, socket::Fault> {
        socket::call(NET, request, reply, slot)
    }

    fn clock(&self) -> u64 {
        clock()
    }

    fn channel(&self) -> Option<(u64, u64)> {
        channel().ok()
    }

    fn release(&self, handle: u64) {
        release(handle);
    }
}

/// Says that this is test mode and waits until `selftest` has shown every
/// check and saved its report, or has stopped.
fn wait_for_selftest(console: &mut Console) -> fmt::Result {
    writeln!(
        console,
        "test mode, not secure: for diagnosis only; disks and accounts stay closed"
    )?;
    writeln!(console, "running the checks")?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "checks that ended without a word are over too"
    )]
    let _ = wait(SELFTEST, &mut [0; 8]);
    Ok(())
}

/// Runs `line` when it is on an account, in the grammar or the first
/// spelling, which ends with a note of the line to type instead.
fn on_account(
    line: &str,
    session: &mut Unlocked<Accounts>,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> Option<fmt::Result> {
    match users::ask(line) {
        Some(Ok(asked)) => return Some(session.user(&asked.request, asked.care, reply, console)),
        Some(Err(refused)) => return Some(writeln!(console, "error: {refused}")),
        None => {}
    }
    Some(match account(line)? {
        Ok(request) => session
            .user(&request, Care::default(), reply, console)
            .and_then(|()| match users::old_form(line) {
                Some(instead) => writeln!(console, "{instead}"),
                None => Ok(()),
            }),
        Err(error) => not_followed(error, "/user/", console),
    })
}

/// The channel to the users service.
struct Accounts;

impl Users for Accounts {
    fn call<'b, T: wire::Wire<'b>>(
        &self,
        session: Option<u64>,
        request: &accounts::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, accounts::Fault> {
        accounts::call(session.unwrap_or(USERS), request, reply, slot)
    }

    fn end(&self, session: u64) {
        release(session);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a display that takes no text cannot be cleared, and the session is closed already"
        )]
        let _ = screen::text(SCREEN, b"\x1b[2J\x1b[H");
    }
}

/// The `help` a line asks for. A `help` line that does not follow the
/// grammar is refused here, so it never reaches the first spelling.
fn help_of(line: &str) -> Option<Result<help::Help, help::Refused>> {
    match grammar::Line::parse(line) {
        Ok(parsed) => help::ask(&parsed),
        Err(_) => (line.split_whitespace().next() == Some("help")).then_some(Err(help::Refused)),
    }
}

fn execute(
    line: &str,
    here: &mut Place,
    session: &mut Unlocked<Accounts>,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    if let Some(done) = on_account(line, session, reply, console) {
        return done;
    }
    match connection(line) {
        Some(Ok((peer, text))) => {
            return net_steps::send(&Net, peer, text, console);
        }
        Some(Err(error)) => return not_followed(error, "/net/tcp/", console),
        None => {}
    }
    match names(line) {
        Some(Ok(found)) => return net_steps::names(&Net, found, console),
        Some(Err(error)) => return not_followed(error, "/net/dns", console),
        None => {}
    }
    if checks_the_machine(line) {
        return install_steps::check_machine(&Installs, console);
    }
    match install(line) {
        Some(Ok(request)) => return install_steps::install_disk(&Installs, &request, console),
        Some(Err(error)) => return not_followed(error, "install disk", console),
        None => {}
    }
    match launch(line) {
        Some(Ok(launched)) => return run(&launched, session, reply, console),
        Some(Err(error)) => return not_followed(error, "run ", console),
        None => {}
    }
    if let Some(asked) = help_of(line) {
        return match asked {
            Ok(help) => write!(console, "{help}"),
            Err(refused) => writeln!(console, "error: {refused}"),
        };
    }
    if let Some(asked) = system::ask(line) {
        return match asked {
            Ok(asked) => ask_kernel(&asked, here, reply, console),
            Err(error) => writeln!(console, "error: {error}"),
        };
    }
    if let Some(asked) = files::ask(line, here) {
        return match asked {
            Ok(asked) => on_file(&Service, &asked, here, console),
            Err(error) => writeln!(console, "error: {error}"),
        };
    }
    if let Some(instead) = system::old_form(line) {
        writeln!(console, "note: type {instead}; the form with / goes away")?;
    }
    if let Some(instead) = files::old_form(line) {
        writeln!(
            console,
            "note: type {instead}; the form with /file goes away"
        )?;
    }
    let command = match Command::parse(line) {
        Ok(command) => command,
        Err(error) => return not_followed(error, "help", console),
    };
    let records = match command.file().filter(|_| command.verb != Verb::Help) {
        Some(path) => match answer(&Service, &command, path) {
            Ok(records) => records,
            Err(fault) => return file_fault(fault, console),
        },
        None if command.lists_disks() => match install_steps::disks(&Installs) {
            Ok(records) => records,
            Err(_) => {
                return writeln!(console, "error: {}", install_steps::UNLISTED);
            }
        },
        None => match command.query().map(|path| query(NAMESPACE, path, reply)) {
            None => String::new(),
            Some(Ok(records)) => String::from(core::str::from_utf8(records).unwrap_or_default()),
            Some(Err(error)) => return writeln!(console, "error: {}", unanswered(error)),
        },
    };
    let records = records.as_str();
    if command.verb == Verb::Get && command.file().is_some() {
        return records
            .lines()
            .try_for_each(|line| writeln!(console, "{line}"));
    }
    shown(command.render(records, console), console)
}

/// Runs `ls`, `get` or `help` on `proc`, `sys` or `dev` through the
/// namespace handle.
fn ask_kernel(
    asked: &Query<'_>,
    here: &Place,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let path = format!("{}", asked.path());
    let records = match query(NAMESPACE, &path, reply) {
        Ok(records) => core::str::from_utf8(records).unwrap_or_default(),
        Err(error) => return writeln!(console, "error: {}", unanswered(error)),
    };
    deliver(
        &Service,
        asked.save(),
        asked.care(),
        here,
        console,
        |mut out| asked.answer(records, &mut out).map_err(Failed::Shown),
    )
}

/// Passes on a failure to write to the console, and writes any other.
fn shown(result: Result<(), adkos_shell::Error>, console: &mut Console) -> fmt::Result {
    match result {
        Ok(()) => Ok(()),
        Err(adkos_shell::Error::Output) => Err(fmt::Error),
        Err(error) => writeln!(console, "error: {error}"),
    }
}

/// Writes why the first spelling's parser refused a line, with the form
/// the line's command takes.
fn not_followed(error: adkos_shell::Error, part: &str, console: &mut Console) -> fmt::Result {
    write!(console, "error: {error}")?;
    if error == adkos_shell::Error::BadArguments {
        for (index, form) in help::forms(part).enumerate() {
            write!(
                console,
                "{} {form}",
                if index == 0 { "; type" } else { " or" }
            )?;
        }
    }
    writeln!(console)
}

/// Its argument is the boot's mode: 0 to open the disk, 1 in test mode and
/// any other in install mode or for a disk of an unknown install mode, when
/// the disk and the accounts stay closed.
fn main(mode: u64) -> u64 {
    let mut console = Console {
        ahead: Secret::new(Ahead::new()),
        line: Printed::default(),
        screen: true,
    };
    let start = match mode {
        0 => then_wiped(|| Unlocked::new(Accounts).open_disk(&mut console)),
        1 => wait_for_selftest(&mut console),
        _ => Ok(()),
    };
    if start
        .and_then(|()| writeln!(console, "shell ready, type help"))
        .is_err()
    {
        return 1;
    }
    let mut reply = [0; MAX_MESSAGE];
    let mut session = Unlocked::new(Accounts);
    let mut here = Place::root();
    let mut editor = Editor::new();
    let mut line = [0; LINE];
    loop {
        console.screen = console.screen && screen::text(SCREEN, PROMPT).is_ok();
        let shown = console.screen;
        if prompt::type_line(&mut console, &mut editor, shown).is_none() {
            return 2;
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "the editor keeps a line within MAX_LINE, the buffer's length"
        )]
        let copied = &mut line[..editor.line().len()];
        copied.copy_from_slice(editor.line());
        let text = core::str::from_utf8(copied).unwrap_or_default();
        let echo = format!("{}", Echo(text));
        editor.finish(echo.split_whitespace().eq(text.split_whitespace()));
        let run = || {
            log(format_args!("> {echo}"))
                .and_then(|()| execute(text, &mut here, &mut session, &mut reply, &mut console))
        };
        if !text.trim().is_empty() && then_wiped(run).is_err() {
            return 3;
        }
        line.zeroize();
        reply.zeroize();
    }
}

/// Writes `line` to the console log alone: the screen already shows it.
fn log(line: fmt::Arguments<'_>) -> fmt::Result {
    let mut text = Line::<{ 2 * LINE }>::new();
    text.write_fmt(line)?;
    write(CONSOLE, text.as_bytes())
        .map(drop)
        .map_err(|_| fmt::Error)
}
