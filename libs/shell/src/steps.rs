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

use crate::Escaped;
use crate::danger::{Care, Go, Level, decide};
use crate::files::{Action, MAX_PATH, Place, Request, resolve};
use crate::grammar::Save;
use crate::records::Row;

/// The most entries the shell reads for one line, of a directory or, for
/// `ls --deep` and `grep --deep`, of all below it.
const MAX_LISTED: u32 = 4096;

/// The most lines `grep` finds.
const MAX_FOUND: usize = 4096;

/// The most bytes the files of one `grep` hold in all, so a search ends in
/// seconds: nothing stops one halfway.
const MAX_SEARCHED: u64 = 64 << 20;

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

/// The console and the person at it, who agrees to a step or not.
pub trait Asks: Write {
    /// Asks `question`, and whether the person typed yes.
    fn confirmed(&mut self, question: &str) -> Result<bool, fmt::Error>;
    /// Writes `line` to the console log alone.
    fn log(&mut self, line: fmt::Arguments<'_>) -> fmt::Result;
}

/// A person told of a fault `F` of the files.
pub trait Person<F>: Asks {
    /// Says why the files service did not do what was asked.
    fn fault(&mut self, fault: F) -> fmt::Result;
}

/// The records of what `asked` lists: `name kind size` of the entries of its
/// directory or of the file itself, and after `--deep` also the `path` of
/// each, for every directory below too. The size of a directory
/// is 0, not what its table takes, so sorting by it finds the largest files.
fn listing<S: Files>(store: &S, asked: &Request<'_>) -> Result<Found, Failed<S::Fault>> {
    let mut found = Found::default();
    let mut add = |entry: Entry<'_>, path: Option<Place>| {
        let (kind, size) = match entry.kind {
            Kind::Directory => ("dir", 0),
            Kind::File => ("file", entry.size),
        };
        let mut fields = vec![
            ("name", entry.name.into()),
            ("kind", kind.into()),
            ("size", format!("{size}")),
        ];
        if let Some(path) = path {
            fields.push(("path", path.as_str().into()));
        }
        found.records.push(Row(fields));
    };
    if asked.deep {
        found.unread = walk(store, &asked.at, true, &mut add)?;
    } else {
        each_up_to(MAX_LISTED, store, asked.at.as_str(), &mut |entry| {
            add(entry, None);
        })?;
    }
    Ok(found)
}

/// Calls `each` with every entry of `path`, or with the file itself, and
/// gives how many there were. With more than `most` it fails, also when the
/// service gives a fault for them: it is asked for one entry more to know.
fn each_up_to<S: Files>(
    most: u32,
    store: &S,
    path: &str,
    each: &mut dyn FnMut(Entry<'_>),
) -> Result<u32, Failed<S::Fault>> {
    let mut found = 0_u32;
    let listed = store.each(most.saturating_add(1), path, &mut |entry| {
        found = found.saturating_add(1);
        each(entry);
    });
    if found > most {
        return Err(Failed::TooManyEntries);
    }
    listed?;
    Ok(found)
}

/// Calls `each` with every entry of the directory `at`, or with the file
/// itself, and with `deep` goes into every directory below. It gives each
/// entry's path but for one whose name is no plain name or that is too long
/// to reach, which no step can act on. It fails past [`MAX_LISTED`] entries
/// in all, so a damaged volume whose directories hold each other ends too.
/// Gives how many directories below it could not go into.
fn walk<S: Files>(
    store: &S,
    at: &Place,
    deep: bool,
    each: &mut dyn FnMut(Entry<'_>, Option<Place>),
) -> Result<usize, Failed<S::Fault>> {
    if !is_directory(store, at)? {
        store.each(1, at.as_str(), &mut |entry| each(entry, Some(*at)))?;
        return Ok(0);
    }
    let (mut left, mut closed) = (MAX_LISTED, 0_usize);
    let mut directories = vec![String::from(at.as_str())];
    while let Some(directory) = directories.pop() {
        let place = Place::root().join(&directory).unwrap_or_default();
        let known = directories.len();
        let listed = each_up_to(left, store, &directory, &mut |entry| {
            let path = place.child(entry.name);
            if deep && entry.kind == Kind::Directory {
                match path {
                    Some(below) => directories.push(below.as_str().into()),
                    None => closed = closed.saturating_add(1),
                }
            }
            each(entry, path);
        });
        match listed {
            Ok(found) => left = left.saturating_sub(found),
            Err(Failed::Fault(_)) if directory != at.as_str() => {
                closed = closed.saturating_add(1);
            }
            Err(failure) => return Err(failure),
        }
        directories.get_mut(known..).unwrap_or_default().reverse();
    }
    Ok(closed)
}

/// What `ls` or `grep` found, and what was left out.
#[derive(Default)]
struct Found {
    records: Vec<Row>,
    /// How many directories and files could not be read.
    unread: usize,
}

/// The files `asked` names, by their paths, and how many more cannot be
/// read: those larger than [`LARGEST`] or that no path reaches, and those of
/// a directory closed to the shell. A file that the line names itself is
/// among them whatever its size, so reading it says why it cannot be read.
/// Fails when they hold over [`MAX_SEARCHED`] bytes.
fn searched<S: Files>(
    store: &S,
    asked: &Request<'_>,
) -> Result<(Vec<String>, usize), Failed<S::Fault>> {
    let (mut files, mut unread, mut bytes) = (Vec::new(), 0_usize, 0_u64);
    let closed = walk(store, &asked.at, asked.deep, &mut |entry, path| {
        let named = asked.pattern.is_none() || asked.matches(entry.name);
        if !named || entry.kind != Kind::File {
            return;
        }
        let fits = usize::try_from(entry.size).is_ok_and(|size| size <= LARGEST)
            || path.is_some_and(|path| path == asked.at);
        match path.filter(|_| fits) {
            Some(path) => {
                bytes = bytes.saturating_add(entry.size);
                files.push(String::from(path.as_str()));
            }
            None => unread = unread.saturating_add(1),
        }
    })?;
    if bytes > MAX_SEARCHED {
        return Err(Failed::TooMuch);
    }
    Ok((files, unread.saturating_add(closed)))
}

/// The records `path line text` of the lines that hold `text` in the files
/// `asked` names. A line that is not UTF-8 holds none, so the text inside
/// another file of bytes is still found.
fn search<S: Files>(store: &S, asked: &Request<'_>, text: &str) -> Result<Found, Failed<S::Fault>> {
    let (files, unread) = searched(store, asked)?;
    let mut found = Found {
        records: Vec::new(),
        unread,
    };
    let mut room = LARGEST;
    for path in files {
        let bytes = match store.read(&path) {
            Ok(bytes) => bytes,
            Err(fault) if path == asked.at.as_str() => return Err(fault.into()),
            Err(_) => {
                found.unread = found.unread.saturating_add(1);
                continue;
            }
        };
        let lines = bytes.split(|&byte| byte == b'\n').zip(1_u64..);
        for (line, number) in lines {
            let Ok(line) = core::str::from_utf8(line) else {
                continue;
            };
            if !line.contains(text) {
                continue;
            }
            let size = path.len().saturating_add(line.len());
            room = room.checked_sub(size).ok_or(Failed::TooLarge)?;
            if found.records.len() >= MAX_FOUND {
                return Err(Failed::TooMany);
            }
            found.records.push(Row(vec![
                ("path", path.clone()),
                ("line", format!("{number}")),
                ("text", line.trim_end_matches('\r').into()),
            ]));
        }
    }
    Ok(found)
}

/// Shows or saves what `ls` or `grep` found, through the filters, and says
/// how much was not read.
fn on_found<S: Files, P: Person<S::Fault>>(
    store: &S,
    asked: &Request<'_>,
    found: Result<Found, Failed<S::Fault>>,
    here: &Place,
    console: &mut P,
) -> fmt::Result {
    let mut found = match found {
        Ok(found) => found,
        Err(failure) => return failed(failure, console),
    };
    deliver(store, asked.save, asked.care, here, console, |mut out| {
        crate::show(
            &mut found.records,
            asked.filters.iter(),
            asked.form,
            &mut out,
        )
        .map_err(Failed::Shown)
    })?;
    match found.unread {
        0 => Ok(()),
        unread => writeln!(
            console,
            "note: {unread} not read: closed to the shell, damaged, over {LARGEST} bytes or too deep"
        ),
    }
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
    /// The file to write appeared after the person was asked, or a file is in
    /// the way of a directory.
    Exists,
    /// `LEFT_BEHIND` files cut short lie beside the one to replace.
    LeftBehind,
    IsDirectory,
    NotText,
    /// A path that grew past the service's limit.
    TooLong,
    /// `mv` or `cp` onto the file itself.
    Same,
    /// A pattern after a verb that takes one file.
    OneFile,
    /// An answer larger than [`LARGEST`].
    TooLarge,
    /// Over `MAX_LISTED` entries to list or search.
    TooManyEntries,
    /// A `grep` that finds over `MAX_FOUND` lines.
    TooMany,
    /// A `grep` of files that hold over `MAX_SEARCHED` bytes.
    TooMuch,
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
        Failed::NotText => writeln!(
            console,
            "error: the file is not text; cp copies it as it is"
        ),
        Failed::TooLong => writeln!(console, "error: the path is longer than {MAX_PATH} bytes"),
        Failed::TooLarge => writeln!(console, "error: the answer is larger than {LARGEST} bytes"),
        Failed::TooManyEntries => writeln!(
            console,
            "error: more than {MAX_LISTED} entries; name a smaller directory"
        ),
        Failed::TooMany => writeln!(
            console,
            "error: more than {MAX_FOUND} lines hold it; search a longer text or a smaller directory"
        ),
        Failed::TooMuch => writeln!(
            console,
            "error: the files to search hold over {MAX_SEARCHED} bytes; name a smaller directory or a pattern"
        ),
    }
}

/// What [`write()`] does with a file that exists.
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

/// Moves the entry `at` to the path `to`, in one step. A file there is
/// replaced only by a file and when `put` says so, and a directory never.
fn move_to<S: Files>(store: &S, at: &Place, to: &Place, put: Put) -> Result<(), Failed<S::Fault>> {
    if at == to {
        return Err(Failed::Same);
    }
    let Some((moved, _)) = entry_of(store, at)? else {
        return Err(Failed::NotFound);
    };
    match entry_of(store, to)? {
        None => {}
        Some((Kind::Directory, _)) => return Err(Failed::IsDirectory),
        Some(_) if put == Put::Replace && moved == Kind::File => {}
        Some(_) => return Err(Failed::Exists),
    }
    Ok(store.rename(at.as_str(), to.as_str())?)
}

/// Copies the file `at` to the path `to`, doing what `put` says with a
/// file there.
fn copy_to<S: Files>(store: &S, at: &Place, to: &Place, put: Put) -> Result<(), Failed<S::Fault>> {
    if at == to {
        return Err(Failed::Same);
    }
    let bytes = store.read(at.as_str())?;
    write(store, to, &bytes, put)
}

/// Whether a step of `level` on `subject` goes ahead, as `care` and the
/// person decide. `touched` shows what it touches before a question or
/// after `--dry`; `question` is what the person confirms, as `remove it`.
/// A step that cannot ask or record a `--force` does not go ahead.
pub fn allowed<P: Asks>(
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

/// The text `get` on a file gives.
fn text_of<S: Files>(
    store: &S,
    asked: &Request<'_>,
    mut out: &mut dyn Write,
) -> Result<(), Failed<S::Fault>> {
    let text = String::from_utf8(store.read(asked.at.as_str())?).map_err(|_| Failed::NotText)?;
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
    if let Action::Search { text } = asked.action {
        return on_found(store, asked, search(store, asked, text), here, console);
    }
    if asked.pattern.is_some() {
        return on_pattern(store, asked, console);
    }
    match asked.action {
        Action::List => {
            let found = listing(store, asked);
            on_found(store, asked, found, here, console)
        }
        Action::Read => deliver(store, asked.save, asked.care, here, console, |out| {
            text_of(store, asked, out)
        }),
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
/// itself or a directory, or a file in the way of a directory, is refused
/// before asking.
fn step_of<S: Files>(store: &S, asked: &Request<'_>) -> Result<Step, Failed<S::Fault>> {
    let moves = matches!(asked.action, Action::Move | Action::Copy);
    let touched = if moves {
        target(store, asked)?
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
        _ if moves && touched == asked.at => Err(Failed::Same),
        Some((Kind::Directory, _)) => Err(Failed::IsDirectory),
        Some(_) if asked.action == Action::Move && is_directory(store, &asked.at)? => {
            Err(Failed::Exists)
        }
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
        Action::List | Action::Read | Action::Enter | Action::Search { .. } => Ok(()),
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
        return failed(Failed::OneFile, console);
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

#[cfg(test)]
mod tests;
