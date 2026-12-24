//! The file commands of the shell: what each answers, and the writes, copies
//! and removals it does once the person agrees.
//!
//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_shell::danger::{self, Care, Go, Level};
use adkos_shell::files::{self, Action, Place};
use adkos_shell::grammar::Save;
use adkos_shell::{Command, Escaped, Verb};
use adkos_user::{Error, file};

use super::{Console, FILES, LARGEST, confirmed, infallible, log, shown};

const _: () = assert!(files::MAX_PATH == file::MAX_PATH);

/// The most entries of one directory the shell reads, for `ls` and `cd`.
const MAX_LISTED: u32 = 4096;

/// What a file command answers: the records of a listing or the bytes of a file.
pub fn answer(command: &Command<'_>, path: &str) -> Result<String, file::Fault> {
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
    file::each(FILES, MAX_LISTED, path, |entry| {
        let kind = if entry.kind == file::Kind::Directory {
            "dir"
        } else {
            "file"
        };
        infallible(writeln!(
            records,
            "name={} kind={kind} size={}",
            entry.name.0, entry.size
        ));
    })?;
    Ok(records)
}

/// The kind and size of the entry at `at`, from its parent's listing, or
/// `None` when there is none; the root is a directory.
fn entry_of(at: &Place) -> Result<Option<(file::Kind, u64)>, file::Fault> {
    if at.is_root() {
        return Ok(Some((file::Kind::Directory, 0)));
    }
    let mut found = None;
    file::each(FILES, MAX_LISTED, at.parent().as_str(), |entry| {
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
pub enum Failed {
    Fault(file::Fault),
    /// Showing the answer failed: too many records, a filter after `count`,
    /// or the console itself.
    Shown(adkos_shell::Error),
    /// The file to write appeared after the person was asked.
    Exists,
    /// [`LEFT_BEHIND`] files cut short lie beside the one to replace.
    LeftBehind,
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
        Failed::LeftBehind => writeln!(
            console,
            "error: too many files cut short beside it; rm the .adkos-new ones first"
        ),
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
    /// Puts the new bytes in its place; the person has confirmed.
    Replace,
}

/// Writes `bytes` to the file `at`, creating it if needed, and does what
/// `put` says with one that exists: a replaced file is written first under
/// a name of its own beside it, so a write that fails, or a loss of power,
/// leaves it as it was.
fn store(at: &Place, bytes: &[u8], put: Put) -> Result<(), Failed> {
    match (entry_of(at)?, put) {
        (Some((file::Kind::Directory, _)), _) => Err(Failed::IsDirectory),
        (Some(_), Put::New) => Err(Failed::Exists),
        (Some((_, size)), Put::Append) => Ok(file::write_all(FILES, at.as_str(), size, bytes)?),
        (Some(_), Put::Replace) => {
            let fresh = beside(at)?;
            Ok(file::replace(FILES, at.as_str(), fresh.as_str(), bytes)?)
        }
        (None, _) => Ok(file::create(FILES, at.as_str(), bytes)?),
    }
}

/// How many files cut short may stay beside one before it is not replaced.
const LEFT_BEHIND: u32 = 8;

/// A free name beside `at`, for a replacing write until it is whole. Names
/// that earlier writes left behind, cut short, are passed over: only the
/// person removes them.
fn beside(at: &Place) -> Result<Place, Failed> {
    for number in 0..LEFT_BEHIND {
        let name = format!(".{}.{number}.adkos-new", at.name());
        let place = at.parent().join(&name).map_err(|_| Failed::TooLong)?;
        if entry_of(&place)?.is_none() {
            return Ok(place);
        }
    }
    Err(Failed::LeftBehind)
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
/// says so, in one step when `at` is a file; a directory there is never
/// replaced, and `at` must exist and not be `to` itself.
fn move_to(at: &Place, to: &Place, put: Put) -> Result<(), Failed> {
    if at == to {
        return Err(Failed::Same);
    }
    let Some((moved, _)) = entry_of(at)? else {
        return Err(file::Fault::Failed(file::Failure::NotFound).into());
    };
    match entry_of(to)? {
        None => {}
        Some((file::Kind::Directory, _)) => return Err(Failed::IsDirectory),
        Some(_) if put == Put::Replace => {
            if moved == file::Kind::Directory {
                file::remove(FILES, to.as_str())?;
            }
        }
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
pub fn deliver(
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
pub fn on_file(asked: &files::Request<'_>, here: &mut Place, console: &mut Console) -> fmt::Result {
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
    file::each(FILES, MAX_LISTED, asked.to.as_str(), |entry| {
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
    file::each(FILES, MAX_LISTED, asked.at.as_str(), |entry| {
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

pub fn file_fault(fault: file::Fault, console: &mut Console) -> fmt::Result {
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
pub fn read(path: &str, suffix: &[u8]) -> Result<Vec<u8>, file::Fault> {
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
