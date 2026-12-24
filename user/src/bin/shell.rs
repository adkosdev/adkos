//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

#![allow(clippy::disallowed_methods, reason = "moving to adkos-bytes")]
#![expect(clippy::let_underscore_must_use, reason = "drops not yet reasoned")]
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_console::{Editor, MAX_LINE, printable};
use adkos_crypto::Secret;
use adkos_protocols::file::Request as FileRequest;
use adkos_protocols::install;
use adkos_wire::{self as wire, Bytes, Text, status};

use adkos_shell::Escaped;
use adkos_shell::danger::{self, Care, Go, Level};
use adkos_shell::files::{self, Action, Place};
use adkos_shell::grammar::{self, Save};
use adkos_shell::help;
use adkos_shell::system::{self, Query};
use adkos_shell::users;
use adkos_shell::{
    Account, Command, Echo, Host, Install, InstallMode, Launch, Names, Peer, Request, Verb,
    account, checks_the_machine, connection, disk_record, install, launch, machine_problem, names,
};
use adkos_user::{
    Ended, Error, FOREVER, MAX_MESSAGE, Options, Quota, Text as Line, account as accounts, channel,
    clock, close, duplicate, file, input, load, protocol, query, receive, rights, screen, send,
    sleep, socket, spawn, then_wiped, wait, wait_any, write,
};
use zeroize::Zeroize;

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
const LARGEST: usize = 1 << 20;
const PATIENCE: u32 = 5000;
const UNLISTED: &str = "the install service did not list the disks";
const PAGES_PER_MIB: u64 = 256;
/// The most entries of one directory the shell reads, for `ls` and `cd`.
const MAX_LISTED: u32 = 4096;
const _: () = assert!(files::MAX_PATH == file::MAX_PATH);
const SECTOR: u64 = adkos_protocols::block::SECTOR as u64;

/// A buffer for a line typed at a secret prompt, wiped when dropped.
fn secret_line() -> Secret<[u8; LINE]> {
    Secret::unfilled()
}

/// A buffer for a reply that may carry a secret (a recovery key, a code or
/// an item's text), wiped when dropped.
fn wiped_reply() -> Secret<[u8; MAX_MESSAGE]> {
    Secret::unfilled()
}

struct Console {
    line: [u8; 2 * LINE],
    len: usize,
    cut: bool,
    screen: bool,
}

impl Write for Console {
    /// Ends a line at each `\n`; any other control character, which could
    /// move the cursor or clear the screen, is kept as `?`.
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for character in text.chars() {
            if character == '\n' {
                self.end_line()?;
            } else {
                self.push(printable(character));
            }
        }
        Ok(())
    }
}

impl Console {
    /// Adds `character` to the line; from the first one that does not fit,
    /// the rest of the line is cut.
    fn push(&mut self, character: char) {
        let mut buffer = [0; 4];
        let bytes = character.encode_utf8(&mut buffer).as_bytes();
        let end = self.len.saturating_add(bytes.len());
        match self.line.get_mut(self.len..end) {
            Some(slot) if !self.cut => {
                slot.copy_from_slice(bytes);
                self.len = end;
            }
            _ => self.cut = true,
        }
    }

    /// Writes the line to the log and the screen, then wipes it: it may
    /// hold a recovery key, a code or an item's text.
    fn end_line(&mut self) -> fmt::Result {
        #[expect(
            clippy::indexing_slicing,
            reason = "len only grows through push, so it stays within the line"
        )]
        let line = &self.line[..self.len];
        let written = write(CONSOLE, line).map_err(|_| fmt::Error);
        if written.is_ok() {
            self.screen = self.screen && show(line);
        }
        self.line.zeroize();
        self.len = 0;
        self.cut = false;
        written.map(drop)
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "the console passes at most 2 * LINE bytes, one less than the buffer"
)]
fn show(line: &[u8]) -> bool {
    let mut text = [0; 2 * LINE + 1];
    text[..line.len()].copy_from_slice(line);
    text[line.len()] = b'\n';
    let shown = screen::text(SCREEN, &text[..=line.len()]).is_ok();
    text.zeroize();
    shown
}

/// The records of `ls disk`, one per disk, which `install` answers in
/// install mode.
fn disks() -> Result<String, protocol::Fault<()>> {
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let answer = ask_disks(&mut reply, &mut slot)?;
    let mut records = String::new();
    for disk in answer.disks.as_slice() {
        let size = disk.sectors.saturating_mul(SECTOR);
        let _ = disk_record(
            &mut records,
            (disk.name.0, size),
            disk.serial.0,
            disk.own,
            disk.model.0,
        );
    }
    Ok(records)
}

fn ask_disks<'r>(
    reply: &'r mut [u8; MAX_MESSAGE],
    slot: &'r mut u64,
) -> Result<install::DisksResponse<'r>, protocol::Fault<()>> {
    let request = install::Request::Disks(install::DisksRequest::default());
    protocol::ask(
        FILES,
        |bytes, handles| request.encode(protocol::CALL, install::SINCE, bytes, handles),
        (reply, slot),
        install::SINCE,
        |_| None,
    )
}

/// The kernel's `sys/machine` record, which says whether the machine has
/// the TPM and the IOMMU the base requires.
fn machine(reply: &mut [u8; MAX_MESSAGE]) -> Result<&str, Error> {
    query(NAMESPACE, "/sys/machine", reply)
        .map(|records| core::str::from_utf8(records).unwrap_or_default())
}

/// `install disk`: stops on a machine without what its mode needs (see
/// [`machine_problem`]), shows the partitions `install` would write, and unless
/// `--dry` asks the person to type back what names the disk for good and
/// installs.
fn install_disk(request: &Install<'_>, console: &mut Console) -> fmt::Result {
    let mut reply = [0; MAX_MESSAGE];
    match machine(&mut reply).map(|records| machine_problem(records, request.mode)) {
        Ok(None) => {}
        Ok(Some(problem)) => return writeln!(console, "error: {problem}"),
        Err(error) => return writeln!(console, "error: {}", unread_machine(error)),
    }
    if let Err(fault) = ask_install(request, None, console) {
        return install_fault(fault, console);
    }
    if request.dry {
        return Ok(());
    }
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let Ok(listed) = ask_disks(&mut reply, &mut slot) else {
        return writeln!(console, "error: {UNLISTED}");
    };
    let Some(disk) = listed
        .disks
        .as_slice()
        .iter()
        .find(|disk| disk.name.0 == request.disk)
    else {
        return install_fault(protocol::Fault::Failed(install::Failure::NotFound), console);
    };
    let what = match (disk.serial.0.is_empty(), disk.model.0.is_empty()) {
        (false, _) => "the end of its serial number that ls disk shows",
        (true, false) => "its model as ls disk shows it",
        (true, true) => "its name",
    };
    let size = disk.sectors.saturating_mul(SECTOR);
    if let Some(warning) = request.mode.warning() {
        writeln!(console, "{warning}")?;
    }
    if input::drop_pending(INPUT).is_err() {
        return writeln!(console, "error: the keys typed before could not be dropped");
    }
    writeln!(
        console,
        "this erases {} ({size} bytes); to go on, type {what}:",
        request.disk
    )?;
    let mut typed = [0; LINE];
    let confirmation = ask_line(&mut typed, true)?;
    match ask_install(request, Some(confirmation), console) {
        Ok(()) => writeln!(console, "installed on {}", request.disk),
        Err(fault) => install_fault(fault, console),
    }
}

/// Writes why `install` refused a step.
fn install_fault(fault: protocol::Fault<install::Failure>, console: &mut Console) -> fmt::Result {
    match fault {
        protocol::Fault::Failed(failure) => {
            writeln!(console, "error: {}", adkos_user::install::explain(failure))
        }
        protocol::Fault::Status(_) => {
            writeln!(
                console,
                "error: only the install image installs; this one does not"
            )
        }
        protocol::Fault::Channel(error) => writeln!(
            console,
            "error: the install service could not be reached: {error:?}"
        ),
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

/// Why the kernel's machine record could not be read.
fn unread_machine(error: Error) -> &'static str {
    match error {
        Error::AccessDenied => {
            "the shell may not read sys machine, so it cannot tell whether adkos fits here"
        }
        Error::NotFound => {
            "the kernel has no sys machine record, so it cannot tell whether adkos fits here"
        }
        _ => "the kernel did not answer sys machine",
    }
}

/// Asks `install` to install as `request` says once `confirmation` names
/// the disk, or without one only for the partitions it would write, and
/// shows those.
fn ask_install(
    request: &Install<'_>,
    confirmation: Option<&str>,
    console: &mut Console,
) -> Result<(), protocol::Fault<install::Failure>> {
    let mode = match request.mode {
        InstallMode::Strict => install::Mode::Strict,
        InstallMode::NoIommu => install::Mode::NoIommu,
        InstallMode::UnprovenTpm => install::Mode::UnprovenTpm,
    };
    let call = install::Request::Install(
        install::InstallRequest::default()
            .with_name(Text(request.disk))
            .with_confirmation(Text(confirmation.unwrap_or_default()))
            .with_dry(confirmation.is_none())
            .with_mode(mode),
    );
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let planned: install::InstallResponse<'_> = protocol::ask(
        FILES,
        |bytes, handles| call.encode(protocol::CALL, install::SINCE, bytes, handles),
        (&mut reply, &mut slot),
        install::SINCE,
        install::Failure::from_value,
    )?;
    if confirmation.is_none() {
        for part in planned.partitions.as_slice() {
            let _ = writeln!(
                console,
                "kind={} first={} sectors={}",
                part.kind.0, part.first, part.sectors
            );
        }
    }
    Ok(())
}

/// What a file command answers: the records of a listing or the bytes of a file.
fn files(command: &Command<'_>, path: &str) -> Result<String, file::Fault> {
    let mut records = String::new();
    match command.verb {
        Verb::Help | Verb::Ls => records = listing(path)?,
        Verb::Get => {
            let bytes = read(path, b"")?;
            records = String::from_utf8(bytes).unwrap_or_default();
        }
        Verb::New => file::new(FILES, path, command.directory())?,
        Verb::Set => file::set(FILES, path, command.text().as_bytes())?,
        Verb::Remove => file::remove(FILES, path)?,
        Verb::Move => file::rename(FILES, path, command.text())?,
    }
    Ok(records)
}

/// The records of the entries of `path`, `name kind size`, or of the file
/// itself.
fn listing(path: &str) -> Result<String, file::Fault> {
    let mut records = String::new();
    each_entry(path, |entry| {
        let kind = if entry.kind == file::Kind::Directory {
            "dir"
        } else {
            "file"
        };
        let _ = writeln!(
            records,
            "name={} kind={kind} size={}",
            entry.name.0, entry.size
        );
    })?;
    Ok(records)
}

/// Calls `each` with every entry of `path`, page after page, up to
/// [`MAX_LISTED`] of them. A page that says more follow but holds no
/// entry is a bad answer, so a listing always ends.
fn each_entry(path: &str, mut each: impl FnMut(&file::Entry<'_>)) -> Result<(), file::Fault> {
    let mut start: u32 = 0;
    loop {
        let before = start;
        let more = file::list(FILES, path, start, |entry| {
            each(entry);
            start = start.saturating_add(1);
        })?;
        if !more {
            return Ok(());
        }
        if start == before {
            return Err(file::Fault::Channel(Error::BadCall));
        }
        if start > MAX_LISTED {
            return Err(file::Fault::Channel(Error::NoMemory));
        }
    }
}

/// The kind and size of the entry at `at`, from its parent's listing, or
/// `None` when there is none; the root is a directory.
fn entry_of(at: &Place) -> Result<Option<(file::Kind, u64)>, file::Fault> {
    if at.is_root() {
        return Ok(Some((file::Kind::Directory, 0)));
    }
    let mut found = None;
    each_entry(at.parent().as_str(), |entry| {
        if entry.name.0 == at.name() {
            found = Some((entry.kind, entry.size));
        }
    })?;
    Ok(found)
}

/// Whether `at` is a directory: the root, or an entry of its parent of
/// that kind.
fn is_directory(at: &Place) -> Result<bool, file::Fault> {
    Ok(matches!(entry_of(at)?, Some((file::Kind::Directory, _))))
}

/// Why a file step did not finish.
#[derive(Clone, Copy)]
enum Failed {
    Fault(file::Fault),
    /// Showing the answer failed: too many records, a filter after `count`,
    /// or the console itself.
    Shown(adkos_shell::Error),
    /// The file to write appeared after the person was asked.
    Exists,
    IsDirectory,
    NotText,
    /// A path that grew past the service's limit.
    TooLong,
    /// `mv` or `cp` onto the file itself.
    Same,
    /// An answer to save that is larger than [`LARGEST`].
    TooLarge,
}

impl From<file::Fault> for Failed {
    fn from(fault: file::Fault) -> Self {
        Self::Fault(fault)
    }
}

fn failed(failure: Failed, console: &mut Console) -> fmt::Result {
    match failure {
        Failed::Fault(fault) => file_fault(fault, console),
        Failed::Shown(error) => shown(Err(error), console),
        Failed::Exists => writeln!(console, "error: the target exists"),
        Failed::IsDirectory => writeln!(console, "error: the target is a directory"),
        Failed::Same => writeln!(console, "error: the target is the file itself"),
        Failed::NotText => writeln!(
            console,
            "error: the file is not text; cp copies it as it is"
        ),
        Failed::TooLong => writeln!(
            console,
            "error: the path is longer than {} bytes",
            files::MAX_PATH
        ),
        Failed::TooLarge => writeln!(console, "error: the answer is larger than {LARGEST} bytes"),
    }
}

/// What [`store`] does with a file that exists.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Put {
    /// Leaves it: the step fails.
    New,
    /// Writes after its end.
    Append,
    /// Removes it first; the person has confirmed.
    Replace,
}

/// Writes `bytes` to the file `at`, creating it if needed, and does what
/// `put` says with one that exists: a replaced file is written first under
/// a name of its own beside it, so a write that fails leaves it as it was.
fn store(at: &Place, bytes: &[u8], put: Put) -> Result<(), Failed> {
    match (entry_of(at)?, put) {
        (Some((file::Kind::Directory, _)), _) => Err(Failed::IsDirectory),
        (Some(_), Put::New) => Err(Failed::Exists),
        (Some((_, size)), Put::Append) => Ok(write_from(at.as_str(), size, bytes)?),
        (Some(_), Put::Replace) => {
            let fresh = beside(at)?;
            write_new(&fresh, bytes)?;
            file::remove(FILES, at.as_str())?;
            Ok(file::rename(FILES, fresh.as_str(), at.as_str())?)
        }
        (None, _) => write_new(at, bytes),
    }
}

/// The name a replacing write takes beside `at` until it is whole.
fn beside(at: &Place) -> Result<Place, Failed> {
    let name = format!(".{}.adkos-new", at.name());
    at.parent().join(&name).map_err(|_| Failed::TooLong)
}

/// Creates the file `at` with `bytes`, and removes it again when a write
/// fails.
fn write_new(at: &Place, bytes: &[u8]) -> Result<(), Failed> {
    file::new(FILES, at.as_str(), false)?;
    let written = write_from(at.as_str(), 0, bytes);
    if written.is_err() {
        let _ = file::remove(FILES, at.as_str());
    }
    Ok(written?)
}

/// Writes `bytes` to the file at `path` from `offset`, a chunk a message.
fn write_from(path: &str, mut offset: u64, bytes: &[u8]) -> Result<(), file::Fault> {
    for chunk in bytes.chunks(file::MAX_DATA) {
        file::write(FILES, path, offset, chunk)?;
        offset = offset.saturating_add(chunk.len() as u64);
    }
    Ok(())
}

/// Where `mv` or `cp` takes `asked.at`: into `asked.to` when that is a
/// directory, else `asked.to` itself.
fn target(asked: &files::Request<'_>) -> Result<Place, Failed> {
    if !is_directory(&asked.to)? {
        return Ok(asked.to);
    }
    asked.to.join(asked.at.name()).map_err(|_| Failed::TooLong)
}

/// Moves `at` to the path `to`, replacing a file there only when `put`
/// says so; a directory there is never replaced, and `at` must exist and
/// be another file.
fn move_to(at: &Place, to: &Place, put: Put) -> Result<(), Failed> {
    if at == to {
        return Err(Failed::Same);
    }
    if entry_of(at)?.is_none() {
        return Err(file::Fault::Failed(file::Failure::NotFound).into());
    }
    match entry_of(to)? {
        None => {}
        Some((file::Kind::Directory, _)) => return Err(Failed::IsDirectory),
        Some(_) if put == Put::Replace => file::remove(FILES, to.as_str())?,
        Some(_) => return Err(Failed::Exists),
    }
    Ok(file::rename(FILES, at.as_str(), to.as_str())?)
}

/// Copies the file `at` to the path `to`, doing what `put` says with a
/// file there.
fn copy_to(at: &Place, to: &Place, put: Put) -> Result<(), Failed> {
    if at == to {
        return Err(Failed::Same);
    }
    let bytes = read(at.as_str(), b"")?;
    store(to, &bytes, put)
}

/// Whether a step of `level` on `subject` goes ahead, as `care` and the
/// person decide. `touched` shows what it touches before a question or
/// after `--dry`; `question` is what the person confirms, as `remove it`.
/// A step that cannot ask or record a `--force` does not go ahead.
fn allowed(
    care: Care,
    level: Level,
    (question, subject): (&str, &str),
    console: &mut Console,
    touched: impl FnOnce(&mut Console) -> fmt::Result,
) -> Result<bool, fmt::Error> {
    match danger::decide(level, care) {
        Go::Ahead => Ok(true),
        Go::Forced => {
            let logged = log(format_args!(
                "audit: --force: {question} without asking: {}",
                Escaped(subject)
            ));
            if logged.is_err() {
                writeln!(console, "error: --force could not be recorded")?;
            }
            Ok(logged.is_ok())
        }
        Go::Dry => {
            touched(console)?;
            writeln!(console, "--dry: nothing changed")?;
            Ok(false)
        }
        Go::Ask => {
            touched(console)?;
            confirmed(question, console)
        }
    }
}

/// Asks `question` once the keys typed before it are dropped, and whether
/// the person typed yes.
fn confirmed(question: &str, console: &mut Console) -> Result<bool, fmt::Error> {
    if input::drop_pending(INPUT).is_err() {
        writeln!(
            console,
            "error: the keys typed before could not be dropped; nothing changed"
        )?;
        return Ok(false);
    }
    writeln!(console, "{question}? type yes")?;
    let mut line = [0; LINE];
    let yes = danger::confirms(ask_line(&mut line, true)?);
    if !yes {
        writeln!(console, "nothing changed")?;
    }
    Ok(yes)
}

/// Keeps what is written, up to [`LARGEST`] bytes, for `>`.
struct Capped(String);

impl Write for Capped {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.0.len().saturating_add(text.len()) > LARGEST {
            return Err(fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

/// Writes what `answer` gives to the console, or, after `>`, to the file
/// it names, read from `here`.
fn deliver(
    save: Option<Save<'_>>,
    care: Care,
    here: &Place,
    console: &mut Console,
    answer: impl FnOnce(&mut dyn Write) -> Result<(), Failed>,
) -> fmt::Result {
    let Some(save) = save else {
        return match answer(console) {
            Ok(()) => Ok(()),
            Err(failure) => failed(failure, console),
        };
    };
    let at = match files::resolve(here, save.path) {
        Ok(at) => at,
        Err(error) => return writeln!(console, "error: {error}"),
    };
    let mut kept = Capped(String::new());
    let put = match answer(&mut kept) {
        Ok(()) => put_of(&at, save.append),
        Err(Failed::Shown(adkos_shell::Error::Output)) => Err(Failed::TooLarge),
        Err(failure) => Err(failure),
    };
    let put = match put {
        Ok(put) => put,
        Err(failure) => return failed(failure, console),
    };
    let level = if put == Put::Replace {
        Level::Destructive
    } else {
        Level::Normal
    };
    let show = |console: &mut Console| writeln!(console, "{}", Escaped(at.as_str()));
    if !allowed(care, level, ("replace it", at.as_str()), console, show)? {
        return Ok(());
    }
    match store(&at, kept.0.as_bytes(), put) {
        Ok(()) => writeln!(console, "ok"),
        Err(failure) => failed(failure, console),
    }
}

/// What `>` does with the file `at`: adds to it after `--append`, replaces
/// one that exists, else creates it. A directory is refused before asking.
fn put_of(at: &Place, append: bool) -> Result<Put, Failed> {
    match (entry_of(at)?, append) {
        (Some((file::Kind::Directory, _)), _) => Err(Failed::IsDirectory),
        (_, true) => Ok(Put::Append),
        (Some(_), false) => Ok(Put::Replace),
        (None, false) => Ok(Put::New),
    }
}

/// What `ls` or `get` on a file gives: its listing through the filters, or
/// its text.
fn answer_of(asked: &files::Request<'_>, mut out: &mut dyn Write) -> Result<(), Failed> {
    let path = asked.at.as_str();
    if asked.action == Action::List {
        let records = listing(path)?;
        return adkos_shell::show(&records, asked.filters.iter(), asked.form, &mut out)
            .map_err(Failed::Shown);
    }
    let text = String::from_utf8(read(path, b"")?).map_err(|_| Failed::NotText)?;
    adkos_shell::write_text(&text, &mut out).map_err(|_| Failed::Shown(adkos_shell::Error::Output))
}

/// Runs a line on a file in the grammar from the current directory
/// `here`, which `cd` changes.
fn on_file(asked: &files::Request<'_>, here: &mut Place, console: &mut Console) -> fmt::Result {
    if asked.pattern.is_some() {
        return on_pattern(asked, console);
    }
    match asked.action {
        Action::List | Action::Read => deliver(asked.save, asked.care, here, console, |out| {
            answer_of(asked, out)
        }),
        Action::Enter => match is_directory(&asked.at) {
            Ok(true) => {
                *here = asked.at;
                Ok(())
            }
            Ok(false) => writeln!(
                console,
                "error: {} is no directory",
                Escaped(asked.at.as_str())
            ),
            Err(fault) => file_fault(fault, console),
        },
        _ => changed(asked, console),
    }
}

/// `new`, `set`, `rm`, `mv` or `cp` on one file, once its level of danger
/// lets it go ahead.
fn changed(asked: &files::Request<'_>, console: &mut Console) -> fmt::Result {
    let step = match step_of(asked) {
        Ok(step) => step,
        Err(failure) => return failed(failure, console),
    };
    let subject = step.touched.as_str();
    let show = |console: &mut Console| writeln!(console, "{}", Escaped(subject));
    if !allowed(
        asked.care,
        step.level,
        (step.question, subject),
        console,
        show,
    )? {
        return Ok(());
    }
    match change(asked, &step) {
        Ok(()) => writeln!(console, "ok"),
        Err(failure) => failed(failure, console),
    }
}

/// A step on one file, as [`step_of`] finds it before anything changes.
struct Step {
    /// What the person confirms, when its level asks.
    question: &'static str,
    level: Level,
    /// The path it changes: the target of `mv` and `cp`, else the file.
    touched: Place,
}

/// The step `asked` takes on one file: `rm` is destructive, and so are
/// `set`, `mv` and `cp` over a file that exists. A target that is the file
/// itself or a directory is refused before asking.
fn step_of(asked: &files::Request<'_>) -> Result<Step, Failed> {
    let moves = matches!(asked.action, Action::Move | Action::Copy);
    let touched = if moves { target(asked)? } else { asked.at };
    let found = match asked.action {
        Action::Remove => {
            return Ok(Step {
                question: "remove it",
                level: Level::Destructive,
                touched,
            });
        }
        Action::Write { .. } | Action::Move | Action::Copy => entry_of(&touched)?,
        _ => None,
    };
    match found {
        _ if moves && touched == asked.at => Err(Failed::Same),
        Some((file::Kind::Directory, _)) if moves => Err(Failed::IsDirectory),
        Some(_) => Ok(Step {
            question: "replace it",
            level: Level::Destructive,
            touched,
        }),
        None => Ok(Step {
            question: "",
            level: Level::Normal,
            touched,
        }),
    }
}

/// Runs `step` on one file; `mv` and `cp` replace a file only when the
/// step was destructive.
fn change(asked: &files::Request<'_>, step: &Step) -> Result<(), Failed> {
    let path = asked.at.as_str();
    let put = if step.level == Level::Normal {
        Put::New
    } else {
        Put::Replace
    };
    match asked.action {
        Action::Create { directory, text } => file::new(FILES, path, directory)
            .and_then(|()| match text {
                "" => Ok(()),
                text => file::set(FILES, path, text.as_bytes()),
            })
            .map_err(Failed::from),
        Action::Write { text } => file::set(FILES, path, text.as_bytes()).map_err(Failed::from),
        Action::Move => move_to(&asked.at, &step.touched, put),
        Action::Copy => copy_to(&asked.at, &step.touched, put),
        Action::Remove => file::remove(FILES, path).map_err(Failed::from),
        Action::List | Action::Read | Action::Enter => Ok(()),
    }
}

/// `rm`, `cp` or `mv` on every entry a pattern matches. It shows how many
/// match and which, then asks as their level of danger says.
fn on_pattern(asked: &files::Request<'_>, console: &mut Console) -> fmt::Result {
    if !matches!(asked.action, Action::Remove | Action::Copy | Action::Move) {
        return writeln!(console, "error: this verb takes one file");
    }
    let (names, skipped) = match matching(asked) {
        Ok(found) => found,
        Err(fault) => return file_fault(fault, console),
    };
    let at = Escaped(asked.at.as_str());
    match (names.len(), skipped) {
        (0, 0) => return writeln!(console, "error: nothing in {at} matches"),
        (0, _) => {
            return writeln!(
                console,
                "error: in {at} only names that cannot be acted on match"
            );
        }
        (_, 0) => {}
        (_, skipped) => writeln!(
            console,
            "{skipped} skipped: not one name, or a path too long"
        )?,
    }
    for name in &names {
        writeln!(console, "{}", Escaped(path_of(asked, name).as_str()))?;
    }
    writeln!(console, "{} match", names.len())?;
    let Some(replaced) = pattern_may_go_on(asked, &names, console)? else {
        return Ok(());
    };
    let mut done = 0_usize;
    for name in &names {
        let put = if replaced.contains(name) {
            Put::Replace
        } else {
            Put::New
        };
        match each_of(asked, name, put) {
            Ok(()) => done = done.saturating_add(1),
            Err(failure) => {
                write!(console, "{}: ", Escaped(path_of(asked, name).as_str()))?;
                failed(failure, console)?;
            }
        }
    }
    writeln!(console, "done for {done} of {}", names.len())
}

/// Whether a pattern's verb may go on, and, for `cp` and `mv`, the names
/// whose file in the target it may replace: `rm` is destructive, and `cp`
/// and `mv` are too when a match would replace a file. They need another
/// directory as their target. Says why when they may not.
fn pattern_may_go_on(
    asked: &files::Request<'_>,
    names: &[String],
    console: &mut Console,
) -> Result<Option<Vec<String>>, fmt::Error> {
    let subject = format!("{}/{}", asked.at, asked.pattern.unwrap_or_default());
    let question = (
        if asked.action == Action::Remove {
            "remove them"
        } else {
            "replace them"
        },
        subject.as_str(),
    );
    if asked.action == Action::Remove {
        let go = allowed(
            asked.care,
            Level::Destructive,
            question,
            console,
            |_| Ok(()),
        )?;
        return Ok(go.then(Vec::new));
    }
    let to = Escaped(asked.to.as_str());
    if asked.to == asked.at {
        return writeln!(console, "error: {to} is where they are").map(|()| None);
    }
    let replaced = match replaced_in(asked, names) {
        Ok(Some(replaced)) => replaced,
        Ok(None) => return writeln!(console, "error: {to} is no directory").map(|()| None),
        Err(fault) => return file_fault(fault, console).map(|()| None),
    };
    let level = if replaced.is_empty() {
        Level::Normal
    } else {
        writeln!(console, "{} of them replace a file in {to}", replaced.len())?;
        Level::Destructive
    };
    let go = allowed(asked.care, level, question, console, |_| Ok(()))?;
    Ok(go.then_some(replaced))
}

/// Which of `names` already name an entry of `asked.to`, or `None` when
/// `asked.to` is no directory.
fn replaced_in(
    asked: &files::Request<'_>,
    names: &[String],
) -> Result<Option<Vec<String>>, file::Fault> {
    if !is_directory(&asked.to)? {
        return Ok(None);
    }
    let mut replaced = Vec::new();
    each_entry(asked.to.as_str(), |entry| {
        if names.iter().any(|name| name == entry.name.0) {
            replaced.push(String::from(entry.name.0));
        }
    })?;
    Ok(Some(replaced))
}

/// The names of the entries of `asked.at` its pattern matches, in the
/// order the files service lists them, and how many matched but cannot be
/// acted on: not one plain name, or a path longer than the service takes.
fn matching(asked: &files::Request<'_>) -> Result<(Vec<String>, usize), file::Fault> {
    let (mut names, mut skipped) = (Vec::new(), 0_usize);
    each_entry(asked.at.as_str(), |entry| {
        let name = entry.name.0;
        match (asked.matches(name), asked.on(name)) {
            (false, _) => {}
            (true, Some(_)) => names.push(String::from(name)),
            (true, None) => skipped = skipped.saturating_add(1),
        }
    })?;
    Ok((names, skipped))
}

/// The path of `name`, an entry [`matching`] found in `asked.at`.
fn path_of(asked: &files::Request<'_>, name: &str) -> Place {
    asked.on(name).map_or(asked.at, |one| one.at)
}

/// The pattern's verb on the one entry `name`, which [`matching`] found;
/// `cp` and `mv` take it into their target, a directory.
fn each_of(asked: &files::Request<'_>, name: &str, put: Put) -> Result<(), Failed> {
    let one = asked.on(name).ok_or(Failed::TooLong)?;
    let into = || asked.to.join(name).map_err(|_| Failed::TooLong);
    match one.action {
        Action::Remove => Ok(file::remove(FILES, one.at.as_str())?),
        Action::Move => move_to(&one.at, &into()?, put),
        Action::Copy => copy_to(&one.at, &into()?, put),
        _ => Err(Failed::Fault(file::Fault::Channel(Error::BadCall))),
    }
}

fn file_fault(fault: file::Fault, console: &mut Console) -> fmt::Result {
    match fault {
        file::Fault::Failed(failure) => writeln!(console, "error: {}", file::explain(failure)),
        file::Fault::Status(code) => {
            writeln!(
                console,
                "error: the files service answered status {code:#x}"
            )
        }
        file::Fault::Channel(Error::PeerClosed) => writeln!(
            console,
            "error: no storage: the files service has ended; its last line says why"
        ),
        file::Fault::Channel(error) => {
            writeln!(
                console,
                "error: the files service did not answer: {error:?}"
            )
        }
    }
}

/// The whole of a file, `suffix` added to its path, up to [`LARGEST`] bytes.
fn read(path: &str, suffix: &[u8]) -> Result<Vec<u8>, file::Fault> {
    let mut name = Vec::from(path.as_bytes());
    name.extend_from_slice(suffix);
    let name = core::str::from_utf8(&name).map_err(|_| file::Fault::Channel(Error::BadAddress))?;
    let mut bytes = Vec::new();
    while file::get(FILES, name, bytes.len() as u64, &mut bytes)? > 0 {
        if bytes.len() > LARGEST {
            return Err(file::Fault::Channel(Error::NoMemory));
        }
    }
    Ok(bytes)
}

fn run(
    launched: &Launch<'_>,
    unlocked: &Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let user_session = unlocked.of_grant(launched.grant);
    let mut text = Line::<20>::new();
    let _ = write!(text, "{}", launched.argument);
    let Ok(output) = duplicate(CONSOLE, rights::ALL) else {
        return writeln!(
            console,
            "error: no handle is left to lend the program its output"
        );
    };
    let options = Options {
        arguments: core::str::from_utf8(text.as_bytes()).unwrap_or_default(),
        handles: &[output],
        quota: Quota {
            pages: launched.memory.saturating_mul(PAGES_PER_MIB),
            ..Quota::default()
        },
    };
    let started = start(launched.name, &options);
    let child = match started {
        Ok(child) => child,
        Err(why) => {
            let _ = close(output);
            return writeln!(console, "error: {why}");
        }
    };
    let (mut files, mut sockets) = (protocol::Session::default(), protocol::Session::default());
    let ended = loop {
        match wait_any(&[child.process, child.channel], FOREVER) {
            Ok(0) => {
                break child.ended(reply).map(|ended| match ended {
                    Ended::Exited(code) => (true, code, Vec::new()),
                    Ended::Killed(fault) => (false, 0, Vec::from(fault.as_bytes())),
                });
            }
            Ok(_) => {}
            Err(error) => break Err(error),
        }
        let Ok((len, moved)) = receive(child.channel, reply) else {
            sleep(1);
            continue;
        };
        let request = reply
            .get(..len)
            .and_then(|message| wire::Header::decode(message).ok())
            .filter(|(header, _)| header.kind == wire::Kind::Request);
        let carried = moved
            .filter(|_| matches!(request, Some((header, _)) if header.protocol == file::PROTOCOL));
        if let Some(moved) = moved.filter(|_| carried.is_none()) {
            let _ = close(moved);
        }
        if let Some((header, body)) = request {
            let copy = Secret::new(Vec::from(body));
            reply.zeroize();
            let body = copy.expose().as_slice();
            let (session, levels) = match header.protocol {
                file::PROTOCOL => (
                    &mut files,
                    protocol::Speaks::levels(file::SINCE, file::SINCE),
                ),
                socket::PROTOCOL => (
                    &mut sockets,
                    protocol::Speaks::levels(socket::SINCE, socket::SINCE),
                ),
                _ => continue,
            };
            let accepted = protocol::accept(child.channel, session, &header, body, levels);
            let Ok(Some(level)) = accepted else {
                if let Some(moved) = carried {
                    let _ = close(moved);
                }
                continue;
            };
            if header.protocol == file::PROTOCOL {
                granted(
                    child.channel,
                    (launched.grant, user_session),
                    &header,
                    (body, level, carried),
                );
            } else {
                lend(child.channel, launched.grant, &header, (body, level));
            }
        }
    };
    child.close();
    match ended {
        Ok((true, code, _)) => writeln!(console, "exited code={code}"),
        Ok((false, _, fault)) => writeln!(
            console,
            "killed {}",
            core::str::from_utf8(&fault).unwrap_or_default()
        ),
        Err(error) => writeln!(
            console,
            "error: the program could not be followed: {error:?}"
        ),
    }
}

/// Starts the program `name`: a signed one read from the files service
/// when it is a path, else one of the boot archive; or says why not.
fn start(name: &str, options: &Options<'_>) -> Result<adkos_user::Child, &'static str> {
    if !name.starts_with('/') {
        return spawn(LAUNCHER, name, options).map_err(adkos_user::unstarted);
    }
    let image = read(name, b"")
        .and_then(|mut image| {
            image.extend(read(name, b".sig")?);
            Ok(image)
        })
        .map_err(|fault| match fault {
            file::Fault::Failed(failure) => file::explain(failure),
            _ => "the files service did not hand over the program",
        })?;
    load(LAUNCHER, &image, options).map_err(adkos_user::unstarted)
}

/// Answers a child's file request on the file its launch lent it, if any:
/// `/user/<name>/<item>` through that account's session, while it is the one
/// unlocked, `/file<path>` through files. A handle the child moved goes on to
/// files with `map`, or is closed.
fn granted(
    child: u64,
    (grant, user_session): (Option<&str>, Option<u64>),
    header: &wire::Header,
    (body, level, moved): (&[u8], u32, Option<u64>),
) {
    let mut reply = [0; MAX_MESSAGE];
    let request = FileRequest::decode(header, body, moved.as_slice(), level);
    let maps = matches!(request, Ok(FileRequest::Map(_)));
    let forwarded = match (grant, request) {
        (Some(grant), Ok(request)) if adkos_serve::file::path(&request).is_empty() => {
            if let Some(rest) = grant.strip_prefix("/user/") {
                let item = rest.split_once('/').map(|(_, item)| item);
                match (user_session, item) {
                    (Some(session), Some(item)) => {
                        account_item(child, header, (session, item), &request)
                    }
                    _ => Err(file::Failure::Denied.value()),
                }
            } else if let Some(path) = grant.strip_prefix("/file") {
                forward(child, header, path, request, &mut reply)
            } else {
                Err(file::Failure::Denied.value())
            }
        }
        (_, Err(wire::Error::Method)) => Err(status::UNKNOWN_METHOD),
        (_, Err(_)) => Err(status::BAD_MESSAGE),
        _ => Err(file::Failure::Denied.value()),
    };
    if let Some(moved) = moved.filter(|_| !maps || forwarded.is_err()) {
        let _ = close(moved);
    }
    if let Err(code) = forwarded
        && header.transaction != 0
    {
        let _ = protocol::answer::<u32>(child, header, Err(code), file::SINCE);
    }
}

/// Text a child writes to an account item: UTF-8 without NUL bytes.
fn text<const N: usize>(data: &[u8]) -> Result<Text<'_, N>, u32> {
    match core::str::from_utf8(data) {
        Ok(text) if !text.contains('\0') => Ok(Text(text)),
        _ => Err(file::Failure::Denied.value()),
    }
}

/// Reads, sets or writes an account item for a child, which sees it as a
/// file, through the account's `session`.
fn account_item(
    child: u64,
    header: &wire::Header,
    (session, item): (u64, &str),
    request: &FileRequest<'_>,
) -> Result<(), u32> {
    let denied = file::Failure::Denied.value();
    let item = Text(item);
    let call = match request {
        FileRequest::Get(_) => {
            accounts::Request::Get(accounts::GetRequest::default().with_item(item))
        }
        FileRequest::Set(set) => accounts::Request::Set(
            accounts::SetRequest::default()
                .with_item(item)
                .with_text(text(set.data.0)?),
        ),
        FileRequest::Write(write) => accounts::Request::Write(
            accounts::WriteRequest::default()
                .with_item(item)
                .with_offset(write.offset)
                .with_text(text(write.data.0)?),
        ),
        _ => return Err(denied),
    };
    let mut buffer = wiped_reply();
    let (reply, mut slot) = (buffer.expose_mut(), 0);
    let sent = if let FileRequest::Get(get) = request {
        let got = accounts::call::<accounts::GetResponse<'_>>(session, &call, reply, &mut slot)
            .map_err(|_| denied)?;
        let bytes = got.data.0;
        let rest = usize::try_from(get.offset)
            .ok()
            .and_then(|start| bytes.get(start..))
            .ok_or(file::Failure::TooLarge.value())?;
        if header.transaction == 0 {
            return Ok(());
        }
        let data = rest.get(..file::MAX_DATA).unwrap_or(rest);
        let response = file::GetResponse::default().with_data(Bytes(data));
        protocol::answer(child, header, Ok(&response), file::SINCE)
    } else {
        accounts::call::<accounts::SetResponse>(session, &call, reply, &mut slot)
            .map_err(|_| denied)?;
        if header.transaction == 0 {
            return Ok(());
        }
        protocol::answer(
            child,
            header,
            Ok(&file::SetResponse::default()),
            file::SINCE,
        )
    };
    sent.map(drop).map_err(|_| denied)
}

/// Passes a child's request on to files with the lent path in place of its
/// empty one, and its answer back with the child's transaction.
fn forward(
    child: u64,
    header: &wire::Header,
    path: &str,
    request: FileRequest<'_>,
    reply: &mut [u8; MAX_MESSAGE],
) -> Result<(), u32> {
    let path = Text(path);
    let request = match request {
        FileRequest::Get(get) => FileRequest::Get(get.with_path(path)),
        FileRequest::Set(set) => FileRequest::Set(set.with_path(path)),
        FileRequest::Write(write) => FileRequest::Write(write.with_path(path)),
        FileRequest::Map(map) => FileRequest::Map(map.with_path(path)),
        _ => return Err(file::Failure::Denied.value()),
    };
    let (answer, body, handle) = protocol::call(
        FILES,
        |bytes, handles| request.encode(protocol::CALL, file::SINCE, bytes, handles),
        reply,
    )
    .map_err(|_| file::Failure::Device.value())?;
    let relayed = wire::Header {
        transaction: header.transaction,
        ..answer
    };
    let sent = (header.transaction != 0).then(|| {
        let mut message = Vec::from(relayed.encode());
        message.extend_from_slice(body);
        send(child, &message, handle)
    });
    if !matches!(sent, Some(Ok(_)))
        && let Some(handle) = handle
    {
        let _ = close(handle);
    }
    Ok(())
}

/// Answers a child's `socket` request: `network` gets a channel of its own
/// to the network service when the child was granted `/net`.
fn lend(child: u64, grant: Option<&str>, header: &wire::Header, (body, level): (&[u8], u32)) {
    let answer = match socket::Request::decode(header, body, &[], level) {
        Ok(socket::Request::Network(_)) if grant == Some("/net") => {
            network().ok_or(socket::Failure::Refused.value())
        }
        Ok(_) => Err(socket::Failure::Refused.value()),
        Err(wire::Error::Method) => Err(status::UNKNOWN_METHOD),
        Err(_) => Err(status::BAD_MESSAGE),
    };
    if header.transaction == 0 {
        if let Ok(channel) = answer {
            let _ = close(channel);
        }
        return;
    }
    let sent = match answer {
        Ok(channel) => protocol::answer(
            child,
            header,
            Ok(&socket::NetworkResponse::default().with_channel(wire::Handle::new(channel))),
            socket::SINCE,
        ),
        Err(code) => protocol::answer::<u32>(child, header, Err(code), socket::SINCE),
    };
    if sent.is_err()
        && let Ok(channel) = answer
    {
        let _ = close(channel);
    }
}

/// The connections and ports a program gets of the shell's share.
const LENT: (u8, u8) = (4, 4);

/// A new channel to the network service, lent with a share of the shell's.
fn network() -> Option<u64> {
    let (near, far) = channel().ok()?;
    let request = socket::Request::Open(
        socket::OpenRequest::default()
            .with_connections(LENT.0)
            .with_ports(LENT.1)
            .with_channel(wire::Handle::new(far)),
    );
    if net_call::<socket::OpenResponse>(&request).is_ok() {
        Some(near)
    } else {
        let _ = close(near);
        None
    }
}

fn net_call<T: for<'b> wire::Wire<'b>>(request: &socket::Request<'_>) -> Result<T, socket::Fault> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    socket::call(NET, request, &mut buffer, &mut slot)
}

fn resolve(name: &str) -> Result<[u8; 4], socket::Fault> {
    let request = socket::Request::Resolve(
        socket::ResolveRequest::default()
            .with_name(Text(name))
            .with_patience(PATIENCE),
    );
    net_call::<socket::ResolveResponse>(&request).map(|found| found.address.to_le_bytes())
}

fn lookup(found: Names<'_>, console: &mut Console) -> fmt::Result {
    match found {
        Names::Lookup(name) => match resolve(name) {
            Ok([a, b, c, d]) => writeln!(console, "{name} {a}.{b}.{c}.{d}"),
            Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
        },
        Names::Server(address, port) => {
            let request = socket::Request::Server(
                socket::ServerRequest::default()
                    .with_address(u32::from_le_bytes(address))
                    .with_port(port),
            );
            match net_call::<socket::ServerResponse>(&request) {
                Ok(_) => writeln!(console, "ok"),
                Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
            }
        }
    }
}

fn exchange((host, port): Peer<'_>, text: &str) -> Result<Vec<u8>, socket::Fault> {
    let address = match host {
        Host::Address(address) => address,
        Host::Name(name) => resolve(name)?,
    };
    let deadline = adkos_user::deadline(u64::from(PATIENCE));
    let request = socket::Request::Connect(
        socket::ConnectRequest::default()
            .with_address(u32::from_le_bytes(address))
            .with_port(port)
            .with_patience(PATIENCE),
    );
    let id = net_call::<socket::ConnectResponse>(&request)?.id;
    let result = talk(id, text, deadline);
    let close = socket::Request::Close(socket::CloseRequest::default().with_id(id));
    let _ = net_call::<socket::CloseResponse>(&close);
    result
}

fn talk(id: u16, text: &str, deadline: u64) -> Result<Vec<u8>, socket::Fault> {
    let mut message = Vec::from(text.as_bytes());
    message.push(b'\n');
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let mut rest = &message[..];
    while !rest.is_empty() {
        let chunk = rest.get(..socket::MAX_DATA).unwrap_or(rest);
        let request = socket::Request::Write(
            socket::WriteRequest::default()
                .with_id(id)
                .with_data(Bytes(chunk)),
        );
        let written = usize::from(net_call::<socket::WriteResponse>(&request)?.written);
        if written > chunk.len() {
            return Err(socket::Fault::Channel(Error::BadAddress));
        }
        let (_, unsent) = rest.split_at(written);
        rest = unsent;
        if !rest.is_empty() {
            let left = u32::try_from(deadline.saturating_sub(clock())).unwrap_or(PATIENCE);
            let request = socket::Request::Writable(
                socket::WritableRequest::default()
                    .with_id(id)
                    .with_patience(left),
            );
            if net_call::<socket::WritableResponse>(&request)?.room == 0 {
                return Err(socket::Fault::Failed(socket::Failure::TimedOut));
            }
        }
    }
    let mut received = Vec::new();
    loop {
        let left = u32::try_from(deadline.saturating_sub(clock())).unwrap_or(PATIENCE);
        let request = socket::Request::Read(
            socket::ReadRequest::default()
                .with_id(id)
                .with_patience(left),
        );
        match socket::call::<socket::ReadResponse<'_>>(NET, &request, &mut buffer, &mut slot) {
            Ok(read) if read.data.0.is_empty() => {
                return Err(socket::Fault::Failed(socket::Failure::TimedOut));
            }
            Ok(read) if read.data.0.len() <= LARGEST.saturating_sub(received.len()) => {
                received.extend_from_slice(read.data.0);
            }
            Ok(_) => return Err(socket::Fault::Channel(Error::NoMemory)),
            Err(socket::Fault::Failed(socket::Failure::Closed)) => return Ok(received),
            Err(fault) => return Err(fault),
        }
    }
}

/// The call to the users service that `request` asks for, with the secrets
/// typed at its prompts: `old` is the current password, the recovery key or
/// the proof that allows creating or removing an account, `new` the password
/// to set. Item calls go on the account's session and name only the item;
/// `lock` needs no call, since ending the session locks the account.
fn account_call<'r>(
    request: &Request<'r>,
    old: &'r str,
    new: &'r str,
) -> Option<accounts::Request<'r>> {
    let (old, new) = (Text(old), Text(new));
    let (name, item) = (Text(request.name), Text(request.item));
    let call = match request.action {
        Account::Create => accounts::Request::Create(
            accounts::CreateRequest::default()
                .with_name(name)
                .with_proof(old),
        ),
        Account::Unlock => accounts::Request::Unlock(
            accounts::UnlockRequest::default()
                .with_name(name)
                .with_password(old),
        ),
        Account::Remove => accounts::Request::Remove(
            accounts::RemoveRequest::default()
                .with_name(name)
                .with_proof(old),
        ),
        Account::Erase => {
            accounts::Request::Erase(accounts::EraseRequest::default().with_item(item))
        }
        Account::Password => accounts::Request::Password(
            accounts::PasswordRequest::default()
                .with_name(name)
                .with_old(old)
                .with_new(new),
        ),
        Account::Get => accounts::Request::Get(accounts::GetRequest::default().with_item(item)),
        Account::Set => accounts::Request::Set(
            accounts::SetRequest::default()
                .with_item(item)
                .with_text(Text(request.text)),
        ),
        Account::Keep => accounts::Request::Keep(
            accounts::KeepRequest::default()
                .with_item(item)
                .with_text(Text(request.text)),
        ),
        Account::Recover => accounts::Request::Recover(
            accounts::RecoverRequest::default()
                .with_name(name)
                .with_code(Text(old.0))
                .with_new(new),
        ),
        Account::RenewRecovery => accounts::Request::RenewRecovery(
            accounts::RenewRecoveryRequest::default()
                .with_name(name)
                .with_password(old),
        ),
        Account::Lock => return None,
    };
    Some(call)
}

/// The one account unlocked at the console, with the session `users`
/// answered for it: its items are reached through that handle alone.
#[derive(Default)]
struct Unlocked {
    unlocked: Option<(String, u64)>,
}

impl Unlocked {
    /// The session handle of account `name`, if it is the one unlocked.
    fn of(&self, name: &str) -> Option<u64> {
        self.unlocked
            .as_ref()
            .filter(|(unlocked, _)| unlocked == name)
            .map(|&(_, handle)| handle)
    }

    /// The session handle of the account a `/user/<name>/<item>` grant names,
    /// if it is the one unlocked.
    fn of_grant(&self, grant: Option<&str>) -> Option<u64> {
        let rest = grant?.strip_prefix("/user/")?;
        let (name, _) = rest.split_once('/')?;
        self.of(name)
    }

    /// Makes `handle` the session of account `name`, ending the previous one,
    /// which locks that account.
    fn start(&mut self, name: &str, handle: u64) {
        self.end();
        self.unlocked = Some((String::from(name), handle));
    }

    /// Ends the session, if any, and answers whether there was one for `name`.
    fn end_for(&mut self, name: &str) -> bool {
        let found = self.of(name).is_some();
        if found {
            self.end();
        }
        found
    }

    /// Ends the session, if any, and clears the screen and the display's
    /// grid, so that nothing shown while the account was open, a recovery
    /// key among it, is left on the screen or in memory.
    fn end(&mut self) {
        if let Some((_, handle)) = self.unlocked.take() {
            let _ = close(handle);
            let _ = screen::text(SCREEN, b"\x1b[2J\x1b[H");
        }
    }
}

/// Whether the person confirms removing the account `name` for good, by
/// typing its name back; `--dry` only shows it, and `--force` does not
/// skip the question.
fn removal_confirmed(name: &str, care: Care, console: &mut Console) -> Result<bool, fmt::Error> {
    if danger::decide(Level::Irreversible, care) == Go::Dry {
        writeln!(console, "user {}", Escaped(name))?;
        writeln!(console, "--dry: nothing changed")?;
        return Ok(false);
    }
    if input::drop_pending(INPUT).is_err() {
        writeln!(
            console,
            "error: the keys typed before could not be dropped; nothing changed"
        )?;
        return Ok(false);
    }
    writeln!(
        console,
        "removing {} cannot be undone; type its name to go on:",
        Escaped(name)
    )?;
    let mut line = [0; LINE];
    let typed = ask_line(&mut line, true)? == name;
    if !typed {
        writeln!(console, "nothing changed")?;
    }
    Ok(typed)
}

/// Whether a line on an item goes ahead on the account's session `channel`:
/// replacing or erasing one asks first, a new one is only written, and
/// erasing one that does not exist is refused. An item that no longer opens
/// can still be replaced or erased.
fn item_allowed(
    request: &Request<'_>,
    channel: u64,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> Result<bool, fmt::Error> {
    let question = match request.action {
        Account::Set | Account::Keep => "replace it",
        Account::Erase => "remove it",
        _ => return Ok(true),
    };
    let get = accounts::Request::Get(accounts::GetRequest::default().with_item(Text(request.item)));
    let mut slot = 0;
    let found =
        accounts::call::<accounts::GetResponse<'_>>(channel, &get, reply, &mut slot).map(|_| ());
    reply.zeroize();
    match found {
        Ok(())
        | Err(accounts::Fault::Failed(
            accounts::Failure::Tampered
            | accounts::Failure::TooLarge
            | accounts::Failure::StorageCorrupt,
        )) => {
            writeln!(console, "/user/{}/{}", request.name, Escaped(request.item))?;
            confirmed(question, console)
        }
        Err(accounts::Fault::Failed(accounts::Failure::NotFound))
            if request.action != Account::Erase =>
        {
            Ok(true)
        }
        Err(fault) => {
            refused(fault, console)?;
            Ok(false)
        }
    }
}

fn user(
    request: &Request<'_>,
    care: Care,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let name = request.name;
    if request.action == Account::Remove && !removal_confirmed(name, care, console)? {
        return Ok(());
    }
    let channel = if is_item(request.action) {
        match session.of(name) {
            Some(handle) => handle,
            None => return writeln!(console, "error: locked"),
        }
    } else {
        USERS
    };
    if !item_allowed(request, channel, reply, console)? {
        return Ok(());
    }
    let (mut old, mut new, mut again) = (secret_line(), secret_line(), secret_line());
    let old = match request.action {
        Account::Unlock => ask_secret(console, format_args!("password for {name}:"), &mut old)?,
        Account::RenewRecovery => ask_secret(
            console,
            format_args!("to replace the recovery key of {name}, their password:"),
            &mut old,
        )?,
        Account::Password => {
            ask_secret(console, format_args!("old password for {name}:"), &mut old)?
        }
        Account::Recover => {
            ask_secret(console, format_args!("recovery key for {name}:"), &mut old)?
        }
        Account::Create => ask_secret(
            console,
            format_args!("to create {name}, the disk password or recovery code:"),
            &mut old,
        )?,
        Account::Remove => ask_secret(
            console,
            format_args!(
                "to remove {name}, their password, or the disk password or recovery code:"
            ),
            &mut old,
        )?,
        _ => "",
    };
    let new = match request.action {
        Account::Password | Account::Recover => {
            let asked = format_args!("new password for {name}:");
            match ask_new(console, asked, &mut new, &mut again)? {
                Some(new) => new,
                None => return writeln!(console, "error: passwords differ"),
            }
        }
        _ => "",
    };
    let Some(call) = account_call(request, old, new) else {
        return if session.end_for(name) {
            writeln!(console, "locked {name}")
        } else {
            writeln!(console, "error: locked")
        };
    };
    match answer_account(request, &call, channel, session, reply, console) {
        Ok(written) => written,
        Err(accounts::Fault::Failed(accounts::Failure::FirstUnlock)) => {
            first_unlock(name, old, session, reply, console)
        }
        Err(fault) => refused(fault, console),
    }
}

/// The first unlock of an account the owner created: `code` is the one-use
/// code typed at the password prompt. The user sets their own password and
/// alone sees the account's recovery key.
fn first_unlock(
    name: &str,
    code: &str,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let (mut new, mut again) = (secret_line(), secret_line());
    let asked = format_args!("first unlock: your own password for {name}:");
    let Some(password) = ask_new(console, asked, &mut new, &mut again)? else {
        return writeln!(console, "error: passwords differ");
    };
    let call = accounts::Request::Claim(
        accounts::ClaimRequest::default()
            .with_name(Text(name))
            .with_code(Text(code))
            .with_password(Text(password)),
    );
    let mut slot = 0;
    match accounts::call::<accounts::ClaimResponse<'_>>(USERS, &call, reply, &mut slot) {
        Ok(claimed) => {
            session.start(name, claimed.session.raw());
            writeln!(
                console,
                "unlocked {name}\nrecovery key {}",
                claimed.recovery.0
            )
        }
        Err(fault) => refused(fault, console),
    }
}

/// Whether `action` works on an item, which only the account's session reaches.
const fn is_item(action: Account) -> bool {
    matches!(
        action,
        Account::Get | Account::Set | Account::Keep | Account::Erase
    )
}

/// Sends `call` on `channel` and shows its answer. An unlock starts the
/// account's session, and removing the unlocked account ends it.
fn answer_account(
    request: &Request<'_>,
    call: &accounts::Request<'_>,
    channel: u64,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> Result<fmt::Result, accounts::Fault> {
    let (name, item) = (request.name, request.item);
    let mut slot = 0;
    let shown = match request.action {
        Account::Create => {
            let created =
                accounts::call::<accounts::CreateResponse<'_>>(channel, call, reply, &mut slot)?;
            writeln!(
                console,
                "created {name}: at their first unlock they type this code, then their own password\nfirst unlock code {}",
                created.code.0
            )
        }
        Account::Unlock | Account::Recover => {
            let unlocked =
                accounts::call::<accounts::UnlockResponse>(channel, call, reply, &mut slot)?;
            session.start(name, unlocked.session.raw());
            if request.action == Account::Unlock {
                writeln!(console, "unlocked {name}")
            } else {
                writeln!(console, "recovered {name}")
            }
        }
        Account::Get => {
            let got = accounts::call::<accounts::GetResponse<'_>>(channel, call, reply, &mut slot)?;
            core::str::from_utf8(got.data.0)
                .unwrap_or("<binary>")
                .lines()
                .try_for_each(|line| writeln!(console, "{line}"))
        }
        Account::RenewRecovery => {
            let renewed = accounts::call::<accounts::RenewRecoveryResponse<'_>>(
                channel, call, reply, &mut slot,
            )?;
            writeln!(
                console,
                "new recovery key for {name}, the old one no longer works\nrecovery key {}",
                renewed.recovery.0
            )
        }
        Account::Set | Account::Keep => {
            let set = accounts::call::<accounts::SetResponse>(channel, call, reply, &mut slot)?;
            writeln!(console, "stored {item} sealed={}", set.sealed)
        }
        action => {
            accounts::call::<accounts::PasswordResponse>(channel, call, reply, &mut slot)?;
            match action {
                Account::Remove => {
                    session.end_for(name);
                    writeln!(console, "removed {name}")
                }
                Account::Erase => writeln!(console, "erased {item}"),
                _ => writeln!(console, "password changed for {name}"),
            }
        }
    };
    Ok(shown)
}

/// Prints why `users` refused a request. A field past its maximum does not
/// encode, so `BadCall` from the channel means a value was too long.
fn refused(fault: accounts::Fault, console: &mut Console) -> fmt::Result {
    match fault {
        accounts::Fault::Failed(failure) => {
            writeln!(console, "error: {}", accounts::reason(failure))
        }
        accounts::Fault::Status(code) => writeln!(
            console,
            "error: the users service answered status {code:#x}"
        ),
        accounts::Fault::Channel(Error::BadCall) => writeln!(console, "error: too long"),
        accounts::Fault::Channel(_) => {
            writeln!(console, "error: the users service could not be reached")
        }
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
    let _ = wait(SELFTEST, &mut [0; 8]);
    Ok(())
}

/// Asks `users` what the encrypted disk needs, and has the person set it up
/// or open it, until it is open or cannot be.
fn open_disk(console: &mut Console) -> fmt::Result {
    let mut reply = [0; MAX_MESSAGE];
    let closed = loop {
        let mut slot = 0;
        let request = accounts::Request::Disk(accounts::DiskRequest::default());
        let state =
            accounts::call::<accounts::DiskResponse>(USERS, &request, &mut reply, &mut slot);
        match state.map(|answer| answer.state) {
            Ok(accounts::Disk::New) => set_up_disk(console)?,
            Ok(accounts::Disk::Locked) => start_disk(console)?,
            Err(fault) => break refused(fault, console),
            Ok(_) => return Ok(()),
        }
    };
    closed.and_then(|()| writeln!(console, "the disk stays closed"))
}

/// Shows `prompt` and returns the secret typed after it. The shell never
/// echoes what is typed at a prompt.
fn ask_secret<'l>(
    console: &mut Console,
    prompt: fmt::Arguments<'_>,
    line: &'l mut Secret<[u8; LINE]>,
) -> Result<&'l str, fmt::Error> {
    writeln!(console, "{prompt}")?;
    ask_line(line.expose_mut(), false)
}

/// Asks for a new password twice, so that a typing mistake cannot lock the
/// person out. `None` when the two differ.
fn ask_new<'l>(
    console: &mut Console,
    prompt: fmt::Arguments<'_>,
    new: &'l mut Secret<[u8; LINE]>,
    again: &mut Secret<[u8; LINE]>,
) -> Result<Option<&'l str>, fmt::Error> {
    let new = ask_secret(console, prompt, new)?;
    let again = ask_secret(console, format_args!("type it again:"), again)?;
    Ok((new == again).then_some(new))
}

/// A line typed by the person, trimmed; an empty one when it is not text.
fn ask_line(line: &mut [u8; LINE], shown: bool) -> Result<&str, fmt::Error> {
    let typed = read_line(line, shown).ok_or(fmt::Error)?;
    Ok(core::str::from_utf8(typed).unwrap_or_default().trim())
}

/// Sets up a new disk with its first user, whose password also opens the
/// disk, with the TPM: one secret, the same on every machine.
fn set_up_disk(console: &mut Console) -> fmt::Result {
    writeln!(console, "new disk: type the first user's name")?;
    let mut name = [0; LINE];
    let name = ask_line(&mut name, true)?;
    if name.is_empty() {
        return writeln!(console, "error: type a name");
    }
    let (mut password, mut again) = (secret_line(), secret_line());
    let asked = format_args!("password for {name}, which also opens the disk:");
    let Some(password) = ask_new(console, asked, &mut password, &mut again)? else {
        return writeln!(console, "error: passwords differ");
    };
    let request = accounts::Request::Setup(
        accounts::SetupRequest::default()
            .with_name(Text(name))
            .with_password(Text(password)),
    );
    let mut buffer = wiped_reply();
    let (reply, mut slot) = (buffer.expose_mut(), 0);
    match accounts::call::<accounts::SetupResponse<'_>>(USERS, &request, reply, &mut slot) {
        Ok(set) => {
            if set.account.0.is_empty() {
                writeln!(console, "error: {name} not created")?;
            } else {
                writeln!(console, "created {name}\nrecovery key {}", set.account.0)?;
            }
            writeln!(console, "disk recovery code: {}", set.recovery.0)
        }
        Err(fault) => refused(fault, console),
    }
}

/// Opens the locked disk with its password, a server's secret or the
/// recovery code.
fn start_disk(console: &mut Console) -> fmt::Result {
    let asked = format_args!("disk locked: type its password or recovery code");
    let mut line = secret_line();
    let secret = ask_secret(console, asked, &mut line)?;
    let request =
        accounts::Request::Start(accounts::StartRequest::default().with_secret(Text(secret)));
    let mut buffer = wiped_reply();
    let (reply, mut slot) = (buffer.expose_mut(), 0);
    match accounts::call::<accounts::StartResponse>(USERS, &request, reply, &mut slot) {
        Ok(_) => writeln!(console, "disk open"),
        Err(accounts::Fault::Failed(accounts::Failure::Reseal)) => reseal_disk(console),
        Err(fault) => refused(fault, console),
    }
}

/// Opens a disk whose TPM no longer releases its secret with the recovery
/// code and seals it to this machine again, with a new disk password.
fn reseal_disk(console: &mut Console) -> fmt::Result {
    let mut code = secret_line();
    let code = ask_secret(
        console,
        format_args!(
            "tpm changed: type the disk recovery code; each user then needs their recovery key"
        ),
        &mut code,
    )?;
    let (mut password, mut again) = (secret_line(), secret_line());
    let asked = format_args!("new disk password:");
    let Some(password) = ask_new(console, asked, &mut password, &mut again)? else {
        return writeln!(console, "error: passwords differ");
    };
    if password.is_empty() {
        return writeln!(console, "error: type a password");
    }
    let request = accounts::Request::Reseal(
        accounts::ResealRequest::default()
            .with_code(Text(code))
            .with_password(Text(password)),
    );
    let mut buffer = wiped_reply();
    let (reply, mut slot) = (buffer.expose_mut(), 0);
    match accounts::call::<accounts::ResealResponse<'_>>(USERS, &request, reply, &mut slot) {
        Ok(_) => writeln!(console, "disk open and sealed again"),
        Err(fault) => refused(fault, console),
    }
}

/// Runs `line` when it is on an account, in the grammar or the first
/// spelling, which ends with a note of the line to type instead.
fn on_account(
    line: &str,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> Option<fmt::Result> {
    match users::ask(line) {
        Some(Ok(asked)) => return Some(user(&asked.request, asked.care, session, reply, console)),
        Some(Err(refused)) => return Some(writeln!(console, "error: {refused}")),
        None => {}
    }
    Some(match account(line)? {
        Ok(request) => user(&request, Care::default(), session, reply, console).and_then(|()| {
            match users::old_form(line) {
                Some(instead) => writeln!(console, "{instead}"),
                None => Ok(()),
            }
        }),
        Err(error) => not_followed(error, "/user/", console),
    })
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
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    if let Some(done) = on_account(line, session, reply, console) {
        return done;
    }
    match connection(line) {
        Some(Ok((peer, text))) => {
            return match exchange(peer, text) {
                Ok(bytes) => {
                    let text = core::str::from_utf8(&bytes).unwrap_or("<binary reply>");
                    for line in text.lines() {
                        writeln!(console, "{line}")?;
                    }
                    Ok(())
                }
                Err(socket::Fault::Channel(Error::NoMemory)) => writeln!(
                    console,
                    "error: the answer does not fit in the 1 MiB the shell holds for it"
                ),
                Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
            };
        }
        Some(Err(error)) => return not_followed(error, "/net/tcp/", console),
        None => {}
    }
    match names(line) {
        Some(Ok(found)) => return lookup(found, console),
        Some(Err(error)) => return not_followed(error, "/net/dns", console),
        None => {}
    }
    if checks_the_machine(line) {
        return match machine(reply).map(|records| machine_problem(records, InstallMode::Strict)) {
            Ok(None) => writeln!(console, "the machine can be installed on"),
            Ok(Some(problem)) => writeln!(console, "error: {problem}"),
            Err(error) => writeln!(console, "error: {}", unread_machine(error)),
        };
    }
    match install(line) {
        Some(Ok(request)) => return install_disk(&request, console),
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
            Ok(asked) => on_file(&asked, here, console),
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
        Some(path) => match files(&command, path) {
            Ok(records) => records,
            Err(fault) => return file_fault(fault, console),
        },
        None if command.lists_disks() => match disks() {
            Ok(records) => records,
            Err(_) => {
                return writeln!(console, "error: {UNLISTED}");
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
    deliver(asked.save(), asked.care(), here, console, |mut out| {
        asked.answer(records, &mut out).map_err(Failed::Shown)
    })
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
        line: [0; 2 * LINE],
        len: 0,
        cut: false,
        screen: true,
    };
    let start = match mode {
        0 => then_wiped(|| open_disk(&mut console)),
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
    let mut session = Unlocked::default();
    let mut here = Place::root();
    let mut editor = Editor::new();
    let mut line = [0; LINE];
    loop {
        console.screen = console.screen && screen::text(SCREEN, PROMPT).is_ok();
        if edit(&mut editor, console.screen).is_none() {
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

/// Waits for a line typed into `editor`, echoed on the screen when `shown`.
/// A hidden line only moves the screen to the next row when it ends, and
/// its echo is never kept.
fn edit(editor: &mut Editor, shown: bool) -> Option<()> {
    let mut echo = Secret::new(Vec::with_capacity(4 * LINE));
    loop {
        let key = input::receive(INPUT).ok()?;
        echo.expose_mut().clear();
        let done = editor.key(key, &mut |bytes| {
            if shown {
                echo.expose_mut().extend_from_slice(bytes);
            }
        });
        if shown {
            let _ = screen::text(SCREEN, echo.expose());
        } else if done {
            let _ = screen::text(SCREEN, b"\n");
        }
        if done {
            return Some(());
        }
    }
}

/// Reads a line into `line`, echoed on the screen when `shown`, with no
/// history.
#[expect(
    clippy::indexing_slicing,
    reason = "the editor keeps a line within MAX_LINE, the buffer's length"
)]
fn read_line(line: &mut [u8; LINE], shown: bool) -> Option<&[u8]> {
    let mut editor = Editor::new();
    edit(&mut editor, shown)?;
    let typed = editor.line();
    let copied = &mut line[..typed.len()];
    copied.copy_from_slice(typed);
    Some(copied)
}
