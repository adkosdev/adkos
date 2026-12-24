//! The steps of the commands on files: what each answers, and the writes,
//! copies and removals it does once the person agrees. They reach the files
//! service through [`Files`] and the person through [`Person`], so host tests
//! run them on files in memory.
//!
//! Attack: `mutants libs/shell/src/steps.rs`

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::danger::{Care, Go, Level, decide};
use crate::files::{Action, MAX_PATH, Place, Request, resolve};
use crate::grammar::Save;
use crate::{Command, Escaped, Verb};

/// The most entries of one directory the shell reads, for `ls` and `cd`.
const MAX_LISTED: u32 = 4096;

/// The most bytes of one file the shell reads or of an answer it saves.
pub const LARGEST: usize = 1 << 20;

/// What an entry of a directory is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
}

/// An entry of a directory, as its listing gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a str,
    pub kind: Kind,
    pub size: u64,
}

/// The files service, as the steps use it. Every path is whole, from the
/// root.
pub trait Files {
    /// Why a call did not succeed.
    type Fault;

    /// Calls `each` with every entry of `path`, or with the file itself, and
    /// fails past `most` of them.
    fn each(
        &self,
        most: u32,
        path: &str,
        each: &mut dyn FnMut(Entry<'_>),
    ) -> Result<(), Self::Fault>;
    /// The whole of a file, which fails past [`LARGEST`] bytes.
    fn read(&self, path: &str) -> Result<Vec<u8>, Self::Fault>;
    /// Creates an empty file, or a directory; fails when `path` exists.
    fn make(&self, path: &str, directory: bool) -> Result<(), Self::Fault>;
    /// Replaces the contents of a file, creating it if needed.
    fn set(&self, path: &str, data: &[u8]) -> Result<(), Self::Fault>;
    /// Writes `data` from `offset` on.
    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<(), Self::Fault>;
    /// Creates the file `path` with `data`; fails when it exists.
    fn create(&self, path: &str, data: &[u8]) -> Result<(), Self::Fault>;
    /// Puts `data` in place of the file `path` in one step, through the free
    /// path `beside`.
    fn replace(&self, path: &str, beside: &str, data: &[u8]) -> Result<(), Self::Fault>;
    /// Removes a file or an empty directory.
    fn remove(&self, path: &str) -> Result<(), Self::Fault>;
    /// Moves `path` to `to`, over a file there but never over a directory.
    fn rename(&self, path: &str, to: &str) -> Result<(), Self::Fault>;
}

/// The console and the person at it, told of a fault `F` of the files.
pub trait Person<F>: Write {
    /// Asks `question`, and whether the person typed yes.
    fn confirmed(&mut self, question: &str) -> Result<bool, fmt::Error>;
    /// Writes `line` to the console log alone.
    fn log(&mut self, line: fmt::Arguments<'_>) -> fmt::Result;
    /// Says why the files service did not do what was asked.
    fn fault(&mut self, fault: F) -> fmt::Result;
}

/// What a file command answers: the records of a listing or the bytes of a file.
pub fn answer<S: Files>(store: &S, command: &Command<'_>, path: &str) -> Result<String, S::Fault> {
    let mut records = String::new();
    match command.verb {
        Verb::Help | Verb::Ls => records = listing(store, path)?,
        Verb::Get => {
            let bytes = store.read(path)?;
            records = String::from_utf8(bytes).unwrap_or_default();
        }
        Verb::New => store.make(path, command.directory())?,
        Verb::Set => store.set(path, command.text().as_bytes())?,
        Verb::Remove => store.remove(path)?,
        Verb::Move => store.rename(path, command.text())?,
    }
    Ok(records)
}

/// The records of the entries of `path`, `name kind size`, or of the file
/// itself.
fn listing<S: Files>(store: &S, path: &str) -> Result<String, S::Fault> {
    let mut records = String::new();
    store.each(MAX_LISTED, path, &mut |entry| {
        let kind = if entry.kind == Kind::Directory {
            "dir"
        } else {
            "file"
        };
        infallible(writeln!(
            records,
            "name={} kind={kind} size={}",
            entry.name, entry.size
        ));
    })?;
    Ok(records)
}

/// The kind and size of the entry at `at`, from its parent's listing, or
/// `None` when there is none; the root is a directory.
fn entry_of<S: Files>(store: &S, at: &Place) -> Result<Option<(Kind, u64)>, S::Fault> {
    if at.is_root() {
        return Ok(Some((Kind::Directory, 0)));
    }
    let mut found = None;
    store.each(MAX_LISTED, at.parent().as_str(), &mut |entry| {
        if entry.name == at.name() {
            found = Some((entry.kind, entry.size));
        }
    })?;
    Ok(found)
}

/// Whether `at` is a directory: the root, or an entry of its parent of
/// that kind.
fn is_directory<S: Files>(store: &S, at: &Place) -> Result<bool, S::Fault> {
    Ok(matches!(entry_of(store, at)?, Some((Kind::Directory, _))))
}

/// Why a file step did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed<F> {
    /// The files service did not do it.
    Fault(F),
    /// Showing the answer failed: too many records, a filter after `count`,
    /// or the console itself.
    Shown(crate::Error),
    /// The file to move is not there.
    NotFound,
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
    /// `mv` or `cp` of a directory below itself.
    Inside,
    /// A pattern after a verb that takes one file.
    OneFile,
    /// An answer to save that is larger than [`LARGEST`].
    TooLarge,
}

impl<F> From<F> for Failed<F> {
    fn from(fault: F) -> Self {
        Self::Fault(fault)
    }
}

fn failed<F, P: Person<F>>(failure: Failed<F>, console: &mut P) -> fmt::Result {
    match failure {
        Failed::Fault(fault) => console.fault(fault),
        Failed::Shown(crate::Error::Output) => Err(fmt::Error),
        Failed::Shown(error) => writeln!(console, "error: {error}"),
        Failed::NotFound => writeln!(
            console,
            "error: no such file or directory; ls shows what is there"
        ),
        Failed::OneFile => writeln!(console, "error: this verb takes one file"),
        Failed::Exists => writeln!(console, "error: the target exists"),
        Failed::LeftBehind => writeln!(
            console,
            "error: too many files cut short beside it; rm the .adkos-new ones first"
        ),
        Failed::IsDirectory => writeln!(console, "error: the target is a directory"),
        Failed::Same => writeln!(console, "error: the target is the file itself"),
        Failed::Inside => writeln!(console, "error: the target is inside what it takes"),
        Failed::NotText => writeln!(
            console,
            "error: the file is not text; cp copies it as it is"
        ),
        Failed::TooLong => writeln!(console, "error: the path is longer than {MAX_PATH} bytes"),
        Failed::TooLarge => writeln!(console, "error: the answer is larger than {LARGEST} bytes"),
    }
}

/// What [`write`] does with a file that exists.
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
fn write<S: Files>(store: &S, at: &Place, bytes: &[u8], put: Put) -> Result<(), Failed<S::Fault>> {
    match (entry_of(store, at)?, put) {
        (Some((Kind::Directory, _)), _) => Err(Failed::IsDirectory),
        (Some(_), Put::New) => Err(Failed::Exists),
        (Some((_, size)), Put::Append) => Ok(store.write(at.as_str(), size, bytes)?),
        (Some(_), Put::Replace) => {
            let fresh = beside(store, at)?;
            Ok(store.replace(at.as_str(), fresh.as_str(), bytes)?)
        }
        (None, _) => Ok(store.create(at.as_str(), bytes)?),
    }
}

/// How many files cut short may stay beside one before it is not replaced.
const LEFT_BEHIND: u32 = 8;

/// A free name beside `at`, for a replacing write until it is whole. Names
/// that earlier writes left behind, cut short, are passed over: only the
/// person removes them.
fn beside<S: Files>(store: &S, at: &Place) -> Result<Place, Failed<S::Fault>> {
    for number in 0..LEFT_BEHIND {
        let name = format!(".{}.{number}.adkos-new", at.name());
        let place = at.parent().join(&name).map_err(|_| Failed::TooLong)?;
        if entry_of(store, &place)?.is_none() {
            return Ok(place);
        }
    }
    Err(Failed::LeftBehind)
}

/// Where `mv` or `cp` takes `asked.at`: into `asked.to` when that is a
/// directory, else `asked.to` itself.
fn target<S: Files>(store: &S, asked: &Request<'_>) -> Result<Place, Failed<S::Fault>> {
    if !is_directory(store, &asked.to)? {
        return Ok(asked.to);
    }
    asked.to.join(asked.at.name()).map_err(|_| Failed::TooLong)
}

/// Fails when `mv` or `cp` would take `at` onto itself or below itself,
/// where a file in the way must not be removed for it.
fn apart<F>(at: &Place, to: &Place) -> Result<(), Failed<F>> {
    if at == to {
        return Err(Failed::Same);
    }
    let below = to.as_str().strip_prefix(at.as_str());
    if below.is_some_and(|rest| rest.starts_with('/')) {
        return Err(Failed::Inside);
    }
    Ok(())
}

/// Moves `at` to the path `to`, replacing a file there only when `put`
/// says so, in one step when `at` is a file; a directory there is never
/// replaced, and `at` must exist and [stand apart](apart) from `to`.
fn move_to<S: Files>(store: &S, at: &Place, to: &Place, put: Put) -> Result<(), Failed<S::Fault>> {
    apart(at, to)?;
    let Some((moved, _)) = entry_of(store, at)? else {
        return Err(Failed::NotFound);
    };
    match entry_of(store, to)? {
        None => {}
        Some((Kind::Directory, _)) => return Err(Failed::IsDirectory),
        Some(_) if put == Put::Replace => {
            if moved == Kind::Directory {
                store.remove(to.as_str())?;
            }
        }
        Some(_) => return Err(Failed::Exists),
    }
    Ok(store.rename(at.as_str(), to.as_str())?)
}

/// Copies the file `at` to the path `to`, doing what `put` says with a
/// file there.
fn copy_to<S: Files>(store: &S, at: &Place, to: &Place, put: Put) -> Result<(), Failed<S::Fault>> {
    apart(at, to)?;
    let bytes = store.read(at.as_str())?;
    write(store, to, &bytes, put)
}

/// Whether a step of `level` on `subject` goes ahead, as `care` and the
/// person decide. `touched` shows what it touches before a question or
/// after `--dry`; `question` is what the person confirms, as `remove it`.
/// A step that cannot ask or record a `--force` does not go ahead.
fn allowed<F, P: Person<F>>(
    care: Care,
    level: Level,
    (question, subject): (&str, &str),
    console: &mut P,
    touched: impl FnOnce(&mut P) -> fmt::Result,
) -> Result<bool, fmt::Error> {
    match decide(level, care) {
        Go::Ahead => Ok(true),
        Go::Forced => {
            let logged = console.log(format_args!(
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
            console.confirmed(question)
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
pub fn deliver<S: Files, P: Person<S::Fault>>(
    store: &S,
    save: Option<Save<'_>>,
    care: Care,
    here: &Place,
    console: &mut P,
    answer: impl FnOnce(&mut dyn Write) -> Result<(), Failed<S::Fault>>,
) -> fmt::Result {
    let Some(save) = save else {
        return match answer(console) {
            Ok(()) => Ok(()),
            Err(failure) => failed(failure, console),
        };
    };
    let at = match resolve(here, save.path) {
        Ok(at) => at,
        Err(error) => return writeln!(console, "error: {error}"),
    };
    let mut kept = Capped(String::new());
    let put = match answer(&mut kept) {
        Ok(()) => put_of(store, &at, save.append),
        Err(Failed::Shown(crate::Error::Output)) => Err(Failed::TooLarge),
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
    let show = |console: &mut P| writeln!(console, "{}", Escaped(at.as_str()));
    if !allowed(care, level, ("replace it", at.as_str()), console, show)? {
        return Ok(());
    }
    match write(store, &at, kept.0.as_bytes(), put) {
        Ok(()) => writeln!(console, "ok"),
        Err(failure) => failed(failure, console),
    }
}

/// What `>` does with the file `at`: adds to it after `--append`, replaces
/// one that exists, else creates it. A directory is refused before asking.
fn put_of<S: Files>(store: &S, at: &Place, append: bool) -> Result<Put, Failed<S::Fault>> {
    match (entry_of(store, at)?, append) {
        (Some((Kind::Directory, _)), _) => Err(Failed::IsDirectory),
        (_, true) => Ok(Put::Append),
        (Some(_), false) => Ok(Put::Replace),
        (None, false) => Ok(Put::New),
    }
}

/// What `ls` or `get` on a file gives: its listing through the filters, or
/// its text.
fn answer_of<S: Files>(
    store: &S,
    asked: &Request<'_>,
    mut out: &mut dyn Write,
) -> Result<(), Failed<S::Fault>> {
    let path = asked.at.as_str();
    if asked.action == Action::List {
        let records = listing(store, path)?;
        return crate::show(&records, asked.filters.iter(), asked.form, &mut out)
            .map_err(Failed::Shown);
    }
    let text = String::from_utf8(store.read(path)?).map_err(|_| Failed::NotText)?;
    crate::write_text(&text, &mut out).map_err(|_| Failed::Shown(crate::Error::Output))
}

/// Runs a line on a file in the grammar from the current directory
/// `here`, which `cd` changes.
pub fn on_file<S: Files, P: Person<S::Fault>>(
    store: &S,
    asked: &Request<'_>,
    here: &mut Place,
    console: &mut P,
) -> fmt::Result {
    if asked.pattern.is_some() {
        return on_pattern(store, asked, console);
    }
    match asked.action {
        Action::List | Action::Read => {
            deliver(store, asked.save, asked.care, here, console, |out| {
                answer_of(store, asked, out)
            })
        }
        Action::Enter => match is_directory(store, &asked.at) {
            Ok(true) => {
                *here = asked.at;
                Ok(())
            }
            Ok(false) => writeln!(
                console,
                "error: {} is no directory",
                Escaped(asked.at.as_str())
            ),
            Err(fault) => console.fault(fault),
        },
        _ => changed(store, asked, console),
    }
}

/// `new`, `set`, `rm`, `mv` or `cp` on one file, once its level of danger
/// lets it go ahead.
fn changed<S: Files, P: Person<S::Fault>>(
    store: &S,
    asked: &Request<'_>,
    console: &mut P,
) -> fmt::Result {
    let step = match step_of(store, asked) {
        Ok(step) => step,
        Err(failure) => return failed(failure, console),
    };
    let subject = step.touched.as_str();
    let show = |console: &mut P| writeln!(console, "{}", Escaped(subject));
    if !allowed(
        asked.care,
        step.level,
        (step.question, subject),
        console,
        show,
    )? {
        return Ok(());
    }
    match change(store, asked, &step) {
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
/// itself, below it or a directory is refused before asking.
fn step_of<S: Files>(store: &S, asked: &Request<'_>) -> Result<Step, Failed<S::Fault>> {
    let moves = matches!(asked.action, Action::Move | Action::Copy);
    let touched = if moves {
        let touched = target(store, asked)?;
        apart(&asked.at, &touched)?;
        touched
    } else {
        asked.at
    };
    let found = match asked.action {
        Action::Remove => {
            return Ok(Step {
                question: "remove it",
                level: Level::Destructive,
                touched,
            });
        }
        Action::Write { .. } | Action::Move | Action::Copy => entry_of(store, &touched)?,
        _ => None,
    };
    match found {
        Some((Kind::Directory, _)) => Err(Failed::IsDirectory),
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
fn change<S: Files>(store: &S, asked: &Request<'_>, step: &Step) -> Result<(), Failed<S::Fault>> {
    let path = asked.at.as_str();
    let put = if step.level == Level::Normal {
        Put::New
    } else {
        Put::Replace
    };
    match asked.action {
        Action::Create { directory, text } => store
            .make(path, directory)
            .and_then(|()| match text {
                "" => Ok(()),
                text => store.set(path, text.as_bytes()),
            })
            .map_err(Failed::from),
        Action::Write { text } => store.set(path, text.as_bytes()).map_err(Failed::from),
        Action::Move => move_to(store, &asked.at, &step.touched, put),
        Action::Copy => copy_to(store, &asked.at, &step.touched, put),
        Action::Remove => store.remove(path).map_err(Failed::from),
        Action::List | Action::Read | Action::Enter => Ok(()),
    }
}

/// `rm`, `cp` or `mv` on every entry a pattern matches. It shows how many
/// match and which, then asks as their level of danger says.
fn on_pattern<S: Files, P: Person<S::Fault>>(
    store: &S,
    asked: &Request<'_>,
    console: &mut P,
) -> fmt::Result {
    if !matches!(asked.action, Action::Remove | Action::Copy | Action::Move) {
        return writeln!(console, "error: this verb takes one file");
    }
    let (names, skipped) = match matching(store, asked) {
        Ok(found) => found,
        Err(fault) => return console.fault(fault),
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
    let Some(replaced) = pattern_may_go_on(store, asked, &names, console)? else {
        return Ok(());
    };
    let mut done = 0_usize;
    for name in &names {
        let put = if replaced.contains(name) {
            Put::Replace
        } else {
            Put::New
        };
        match each_of(store, asked, name, put) {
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
fn pattern_may_go_on<S: Files, P: Person<S::Fault>>(
    store: &S,
    asked: &Request<'_>,
    names: &[String],
    console: &mut P,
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
    let replaced = match replaced_in(store, asked, names) {
        Ok(Some(replaced)) => replaced,
        Ok(None) => return writeln!(console, "error: {to} is no directory").map(|()| None),
        Err(fault) => return console.fault(fault).map(|()| None),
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
fn replaced_in<S: Files>(
    store: &S,
    asked: &Request<'_>,
    names: &[String],
) -> Result<Option<Vec<String>>, S::Fault> {
    if !is_directory(store, &asked.to)? {
        return Ok(None);
    }
    let mut replaced = Vec::new();
    store.each(MAX_LISTED, asked.to.as_str(), &mut |entry| {
        if names.iter().any(|name| name == entry.name) {
            replaced.push(String::from(entry.name));
        }
    })?;
    Ok(Some(replaced))
}

/// The names of the entries of `asked.at` its pattern matches, in the
/// order the files service lists them, and how many matched but cannot be
/// acted on: not one plain name, or a path longer than the service takes.
fn matching<S: Files>(store: &S, asked: &Request<'_>) -> Result<(Vec<String>, usize), S::Fault> {
    let (mut names, mut skipped) = (Vec::new(), 0_usize);
    store.each(MAX_LISTED, asked.at.as_str(), &mut |entry| {
        let name = entry.name;
        match (asked.matches(name), asked.on(name)) {
            (false, _) => {}
            (true, Some(_)) => names.push(String::from(name)),
            (true, None) => skipped = skipped.saturating_add(1),
        }
    })?;
    Ok((names, skipped))
}

/// The path of `name`, an entry [`matching`] found in `asked.at`.
fn path_of(asked: &Request<'_>, name: &str) -> Place {
    asked.on(name).map_or(asked.at, |one| one.at)
}

/// The pattern's verb on the one entry `name`, which [`matching`] found;
/// `cp` and `mv` take it into their target, a directory.
fn each_of<S: Files>(
    store: &S,
    asked: &Request<'_>,
    name: &str,
    put: Put,
) -> Result<(), Failed<S::Fault>> {
    let one = asked.on(name).ok_or(Failed::TooLong)?;
    let into = || asked.to.join(name).map_err(|_| Failed::TooLong);
    match one.action {
        Action::Remove => Ok(store.remove(one.at.as_str())?),
        Action::Move => move_to(store, &one.at, &into()?, put),
        Action::Copy => copy_to(store, &one.at, &into()?, put),
        _ => Err(Failed::OneFile),
    }
}

/// Takes the result of writing to a string, which never fails.
const fn infallible(_: fmt::Result) {}

#[cfg(test)]
mod tests;
