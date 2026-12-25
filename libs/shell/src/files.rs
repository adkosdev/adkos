//! Files in the grammar ([docs/shell/grammar.md](../../../docs/shell/grammar.md#grammar)):
//! `ls`, `get`, `cd`, `new`, `set`, `mv`, `cp` and `rm` on a path, which starts
//! at the root when it starts with `/` and at the current directory
//! otherwise. `.` and `..` are resolved here, so the files service always
//! gets a whole path from the root, and `..` at the root stays there.
//!
//! Paths below `/file`, `/net`, `/proc`, `/sys` and `/dev` are
//! left to the first spelling until it goes.
//!
//! A file's text is its field `text`: `new a.txt text="hola"` creates it
//! with that text, `set a.txt text="adiós"` replaces it, and `new notes
//! kind=dir` creates a directory.
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter};

use crate::danger::Care;
use crate::grammar::{
    self, Compare, Few, Filter, Head, Kind, Line, MAX_FILTERS, Object, Save, Verb,
};
use crate::home;
use crate::records::{self, Form};

/// The branches of the first spelling, which its own parser still runs:
/// a path below them is not taken as a file.
const FIRST_SPELLING: &[&str] = &["/file", "/net", "/proc", "/sys", "/dev"];

/// The longest path from the root, the files service's own limit.
pub const MAX_PATH: usize = 512;

/// An absolute path without `.`, `..`, empty parts or a `/` at its end.
#[derive(Clone, Copy)]
pub struct Place {
    bytes: [u8; MAX_PATH],
    len: usize,
}

impl Place {
    /// The root, `/`.
    #[must_use]
    pub const fn root() -> Self {
        let mut bytes = [0; MAX_PATH];
        bytes[0] = b'/';
        Self { bytes, len: 1 }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        let bytes = self.bytes.get(..self.len).unwrap_or_default();
        core::str::from_utf8(bytes).unwrap_or("/")
    }

    #[must_use]
    pub fn is_root(&self) -> bool {
        self.len == 1
    }

    /// The last part of the path, its file's own name; empty at the root.
    #[must_use]
    pub fn name(&self) -> &str {
        let path = self.as_str();
        path.rsplit_once('/').map_or(path, |(_, name)| name)
    }

    /// The directory that holds this place; the root for the root.
    #[must_use]
    pub fn parent(&self) -> Self {
        let mut parent = *self;
        parent.up();
        parent
    }

    /// `path` read from this place: from the root when it starts with `/`.
    ///
    /// # Errors
    ///
    /// Fails when the result, or the path on the way to it before a `..`,
    /// is longer than [`MAX_PATH`].
    pub fn join<'p>(&self, path: &'p str) -> Result<Self, Refused<'p>> {
        let mut place = if path.starts_with('/') {
            Self::root()
        } else {
            *self
        };
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => place.up(),
                part => place.down(part).ok_or(Refused::TooLong(path))?,
            }
        }
        Ok(place)
    }

    fn up(&mut self) {
        let parent = self.as_str().rfind('/').unwrap_or(0);
        self.len = parent.max(1);
    }

    fn down(&mut self, part: &str) -> Option<()> {
        let separator = usize::from(!self.is_root());
        let end = self.len.checked_add(separator)?.checked_add(part.len())?;
        let room = self.bytes.get_mut(self.len..end)?;
        let (slash, name) = room.split_at_mut(separator);
        slash.fill(b'/');
        name.copy_from_slice(part.as_bytes());
        self.len = end;
        Some(())
    }
}

impl PartialEq for Place {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Place {}

impl Default for Place {
    fn default() -> Self {
        Self::root()
    }
}

impl fmt::Debug for Place {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl Display for Place {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a line asks of the files service, every path whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub action: Action<'a>,
    /// The file or directory acted on.
    pub at: Place,
    /// Where `mv` and `cp` take it, and the same place for every other
    /// action.
    pub to: Place,
    /// The filters `ls` runs on the entries; none for every other action.
    pub filters: Few<Filter<'a>, MAX_FILTERS>,
    /// The file `>` saves the output of `ls` or `get` to, as typed.
    pub save: Option<Save<'a>>,
    /// For `rm`, `cp` and `mv`, the `*` pattern of the names in the
    /// directory `at` the verb acts on, one after the other.
    pub pattern: Option<&'a str>,
    /// The line's `--dry` and `--force`.
    pub care: Care,
    /// How `ls` writes the entries: as fields, or as JSON after `--json`.
    pub form: Form,
}

impl Request<'_> {
    /// Whether `name` matches the request's pattern; false without one.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        self.pattern
            .is_some_and(|pattern| records::like(name, pattern))
    }

    /// The same request on the one entry `name` of the directory `at`, or
    /// `None` when `name` is not one plain name or the path grows longer
    /// than [`MAX_PATH`].
    #[must_use]
    pub fn on(&self, name: &str) -> Option<Self> {
        if matches!(name, "" | "." | "..") || name.contains('/') {
            return None;
        }
        Some(Self {
            at: self.at.join(name).ok()?,
            pattern: None,
            ..*self
        })
    }
}

/// What is done at a request's place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    /// `ls`: the directory's entries as records, or a file's own record,
    /// through the line's filters.
    List,
    /// `get`: the file's text.
    Read,
    /// `cd`: makes it the current directory.
    Enter,
    /// `new`: a directory, or a file with `text`.
    Create { directory: bool, text: &'a str },
    /// `set`: replaces the file's text.
    Write { text: &'a str },
    /// `mv`: moves or renames it to the request's `to`, or into `to` when
    /// that is a directory.
    Move,
    /// `cp`: copies a file to the request's `to`, or into `to` when that is
    /// a directory.
    Copy,
    /// `rm`: removes a file or an empty directory.
    Remove,
}

/// Why a line on a file cannot run. Its text says what to type instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused<'a> {
    /// The line does not follow the grammar.
    Grammar(grammar::Error<'a>),
    /// A path longer than [`MAX_PATH`].
    TooLong(&'a str),
    /// `rm` or `mv` of the root.
    Root,
    /// A `*` outside the last name of a path.
    Pattern(&'a str),
    /// A `*` where one file is named: after `get`, `cd`, `new` and `set`,
    /// in the target of `cp` and `mv`, and after `>`.
    OneFile(&'a str),
    /// A pattern after `ls` with every filter already taken.
    TooManyFilters,
    /// `~`, whose files [`home`] takes.
    Home,
    /// A part of the grammar this verb does not take yet.
    NotHere(&'static str),
    /// A field this verb does not take, or a bad value of one it does.
    BadField(&'a str),
    /// `mv` without its target.
    NoTarget(Verb),
    /// `set` without the text to write.
    NoText,
    /// A word after the file that this verb does not take.
    Extra(&'a str),
}

impl Display for Refused<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Grammar(error) => write!(f, "{error}"),
            Self::TooLong(path) => {
                f.write_str("the path ")?;
                records::write_escaped(path, f)?;
                write!(f, " is longer than {MAX_PATH} bytes")
            }
            Self::Root => f.write_str("the root cannot be moved or removed"),
            Self::Pattern(path) => {
                records::write_escaped(path, f)?;
                f.write_str(": a * goes only in the last name of a path, with no / after it")
            }
            Self::OneFile(path) => {
                records::write_escaped(path, f)?;
                f.write_str(": this names one file, so it cannot hold a *")
            }
            Self::TooManyFilters => write!(
                f,
                "a pattern takes one of the {MAX_FILTERS} filters; write it as | where name like"
            ),
            Self::Home => f.write_str(
                "a file of the user, ~/<name>, takes only get, set and rm; for a file named ~x write ./~x",
            ),
            Self::NotHere(part) => write!(f, "{part} does not go with this command yet"),
            Self::BadField(field) => {
                records::write_escaped(field, f)?;
                f.write_str(
                    ": new takes text=<text> or kind=dir, set takes text=<text>, the others none",
                )
            }
            Self::NoTarget(verb) => {
                let verb = if verb == Verb::Cp { "cp" } else { "mv" };
                write!(f, "{verb} needs where to: {verb} <from> <to>")
            }
            Self::NoText => f.write_str("set needs the text: set <file> text=\"<text>\""),
            Self::Extra(word) => {
                records::write_escaped(word, f)?;
                f.write_str(" is one word too many; type help")
            }
        }
    }
}

/// The verbs that act on files here.
const VERBS: &[&str] = &["ls", "get", "cd", "new", "set", "mv", "cp", "rm"];

/// What a typed line asks of the files service from the current directory
/// `here`, or `None` when it is not one of the eight verbs on a file. Such
/// a line that the grammar refuses is refused here too, so it never
/// reaches the first spelling's parser.
#[must_use]
pub fn ask<'a>(text: &'a str, here: &Place) -> Option<Result<Request<'a>, Refused<'a>>> {
    match Line::parse(text) {
        Ok(line) => request(&line, here),
        Err(error) => names_a_file(text).then_some(Err(Refused::Grammar(error))),
    }
}

/// Whether `text` starts with one of the eight verbs followed by a word
/// that is neither a kind nor a path of the first spelling.
fn names_a_file(text: &str) -> bool {
    let mut words = text.split_whitespace();
    let verb = words.next().is_some_and(|verb| VERBS.contains(&verb));
    let object = words.next().unwrap_or_default();
    verb && Kind::named(object).is_none() && !first_spelling(object)
}

/// What `line` asks of the files service from the current directory
/// `here`, or `None` when it is not one of the eight verbs on a file. `ls`
/// and `cd` without an object act on `here` and on the root; the grammar
/// gives every other verb an object.
#[must_use]
pub fn request<'a>(line: &Line<'a>, here: &Place) -> Option<Result<Request<'a>, Refused<'a>>> {
    let Head::Verb(verb) = line.head else {
        return None;
    };
    let path = match line.object {
        Some(Object::File { path, .. }) if first_spelling(path) => return None,
        Some(Object::File { path, pattern }) => Some((path, pattern)),
        None => None,
        Some(_) => return None,
    };
    if matches!(verb, Verb::Run | Verb::Watch) {
        return None;
    }
    Some(checked(line, verb, path, here))
}

/// Whether `path` is, or lies below, a branch of the first spelling.
fn first_spelling(path: &str) -> bool {
    FIRST_SPELLING.iter().any(|branch| {
        path.strip_prefix(branch)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

fn checked<'a>(
    line: &Line<'a>,
    verb: Verb,
    path: Option<(&'a str, bool)>,
    here: &Place,
) -> Result<Request<'a>, Refused<'a>> {
    refuse_other_parts(line, verb)?;
    let (at, pattern) = match path {
        Some((path, true)) => patterned(here, verb, path)?,
        Some((path, false)) => (resolve(here, path)?, None),
        None if verb == Verb::Cd => (Place::root(), None),
        None => (*here, None),
    };
    if !matches!(verb, Verb::Mv | Verb::Cp)
        && let Some(word) = line.word
    {
        return Err(Refused::Extra(word));
    }
    let action = match verb {
        Verb::Ls => Action::List,
        Verb::Get => Action::Read,
        Verb::Cd => Action::Enter,
        Verb::New => created(line)?,
        Verb::Set => Action::Write {
            text: only_field(line, "text")?.ok_or(Refused::NoText)?,
        },
        Verb::Mv => Action::Move,
        Verb::Cp => Action::Copy,
        _ => Action::Remove,
    };
    if matches!(action, Action::Move | Action::Remove) && at.is_root() && pattern.is_none() {
        return Err(Refused::Root);
    }
    let to = match action {
        Action::Move | Action::Copy => resolve(
            here,
            without_pattern(line.word.ok_or(Refused::NoTarget(verb))?)?,
        )?,
        _ => at,
    };
    if let Some(save) = line.save {
        without_pattern(save.path)?;
    }
    let mut request = Request {
        action,
        at,
        to,
        filters: line.filters,
        save: line.save,
        pattern,
        care: Care::of(line.options),
        form: Form::of(line.options),
    };
    if action == Action::List
        && let Some(pattern) = request.pattern.take()
    {
        request.filters = with_name_like(pattern, &line.filters)?;
    }
    Ok(request)
}

/// The directory and the name pattern of `path`, which holds a `*` in its
/// last name, for the verbs that act on many files.
fn patterned<'a>(
    here: &Place,
    verb: Verb,
    path: &'a str,
) -> Result<(Place, Option<&'a str>), Refused<'a>> {
    if !matches!(verb, Verb::Ls | Verb::Rm | Verb::Cp | Verb::Mv) {
        return Err(Refused::OneFile(path));
    }
    let (directory, pattern) = match path.rsplit_once('/') {
        Some(("", pattern)) => ("/", pattern),
        Some((directory, pattern)) => (directory, pattern),
        None => (".", path),
    };
    if pattern.is_empty() || directory.contains('*') {
        return Err(Refused::Pattern(path));
    }
    Ok((resolve(here, directory)?, Some(pattern)))
}

/// `filters` after `where name like <pattern>`, which is what a pattern
/// after `ls` means.
fn with_name_like<'a>(
    pattern: &'a str,
    filters: &Few<Filter<'a>, MAX_FILTERS>,
) -> Result<Few<Filter<'a>, MAX_FILTERS>, Refused<'a>> {
    let mut all = Few::default();
    let name_like = Filter::Where {
        field: "name",
        compare: Compare::Like,
        value: pattern,
    };
    for filter in core::iter::once(name_like).chain(filters.iter()) {
        all.push(filter).map_err(|_| Refused::TooManyFilters)?;
    }
    Ok(all)
}

/// `path` unless it holds a `*`: a target or a saved file names one file.
fn without_pattern(path: &str) -> Result<&str, Refused<'_>> {
    if path.contains('*') {
        return Err(Refused::OneFile(path));
    }
    Ok(path)
}

/// `path` as typed, read from `here`; `~` is refused, since the files service
/// has none of its files.
///
/// # Errors
///
/// Fails on a path below `~` and on one longer than [`MAX_PATH`].
pub fn resolve<'p>(here: &Place, path: &'p str) -> Result<Place, Refused<'p>> {
    if home::is_below(path) {
        return Err(Refused::Home);
    }
    here.join(path)
}

/// `new` with `kind=dir`, `text=<text>` or neither.
fn created<'a>(line: &Line<'a>) -> Result<Action<'a>, Refused<'a>> {
    let (mut directory, mut text) = (false, None);
    for (name, value) in line.fields.iter() {
        match (name, value) {
            ("kind", "dir") if !directory && text.is_none() => directory = true,
            ("text", value) if !directory && text.is_none() => text = Some(value),
            _ => return Err(Refused::BadField(name)),
        }
    }
    let text = text.unwrap_or_default();
    Ok(Action::Create { directory, text })
}

/// The value of the one field `name`, if written, refusing any other.
fn only_field<'a>(line: &Line<'a>, name: &str) -> Result<Option<&'a str>, Refused<'a>> {
    let mut value = None;
    for (each, text) in line.fields.iter() {
        if each != name || value.is_some() {
            return Err(Refused::BadField(each));
        }
        value = Some(text);
    }
    Ok(value)
}

/// Refuses what files do not take yet: options but `--append`, `--dry` and
/// `--force`, those two on a step that changes nothing, `with`, `> file`
/// outside `ls` and `get`, a verb at the end of a pipeline, fields outside
/// `new` and `set`, and filters outside `ls`.
fn refuse_other_parts(line: &Line<'_>, verb: Verb) -> Result<(), Refused<'static>> {
    let takes_fields = matches!(verb, Verb::New | Verb::Set);
    let changes_nothing = match verb {
        Verb::Ls | Verb::Get => line.save.is_none(),
        verb => verb == Verb::Cd,
    };
    let parts = [
        (
            line.options
                .has_other_than(&["append", "dry", "force", "json"]),
            "an --option",
        ),
        (verb != Verb::Ls && line.options.has("json"), "--json"),
        (
            line.options.has("json") && line.options.has("append"),
            "--append with --json, whose file holds one array",
        ),
        (
            changes_nothing && Care::of(line.options).any(),
            "--dry or --force after this verb",
        ),
        (!line.lent.is_empty(), "with"),
        (
            line.save.is_some() && !matches!(verb, Verb::Ls | Verb::Get),
            "> after this verb",
        ),
        (!takes_fields && !line.fields.is_empty(), "field=value"),
        (
            verb != Verb::Ls && !line.filters.is_empty(),
            "| after this verb",
        ),
        (
            line.filters
                .iter()
                .any(|filter| matches!(filter, Filter::Act { .. })),
            "a verb after |",
        ),
    ];
    match parts.iter().find(|&&(found, _)| found) {
        Some(&(_, part)) => Err(Refused::NotHere(part)),
        None => Ok(()),
    }
}

/// The line to type instead of `line` when it is `ls`, `get`, `new`,
/// `set`, `rm` or `mv` on a path below `/file`, the first spelling, or
/// `None` for any other line and for one that holds a `"`.
#[must_use]
pub fn old_form(line: &str) -> Option<NewForm<'_>> {
    if line.contains('"') {
        return None;
    }
    let mut words = line.split_whitespace();
    let verb = words.next()?;
    let path = below_file(words.next()?)?;
    let rest = match verb {
        "ls" | "get" | "rm" => Rest::None,
        "new" => match words.next() {
            None => Rest::None,
            Some("dir") => Rest::Directory,
            Some(_) => return None,
        },
        "mv" => Rest::Target(below_file(words.next()?)?),
        "set" => {
            let after_verb = line.trim_start().split_once(char::is_whitespace)?.1;
            let text = after_verb
                .trim_start()
                .split_once(' ')
                .map_or("", |(_, text)| text);
            return Some(NewForm {
                verb,
                path,
                rest: Rest::Text(text),
            });
        }
        _ => return None,
    };
    words
        .next()
        .is_none()
        .then_some(NewForm { verb, path, rest })
}

/// `path` without its `/file`, or `None` when it is not below it.
fn below_file(path: &str) -> Option<&str> {
    match path.strip_prefix("/file")? {
        "" => Some("/"),
        rest => rest.starts_with('/').then_some(rest),
    }
}

/// A line of the first spelling on a file, written in the grammar:
/// `set /file/a.txt hola` as `set /a.txt text="hola"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewForm<'a> {
    verb: &'a str,
    path: &'a str,
    rest: Rest<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rest<'a> {
    None,
    Directory,
    Target(&'a str),
    Text(&'a str),
}

impl Display for NewForm<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{} ", self.verb)?;
        records::write_escaped(self.path, f)?;
        match self.rest {
            Rest::None => Ok(()),
            Rest::Directory => f.write_str(" kind=dir"),
            Rest::Target(path) => {
                f.write_str(" ")?;
                records::write_escaped(path, f)
            }
            Rest::Text(text) => {
                f.write_str(" text=\"")?;
                records::write_escaped(text, f)?;
                f.write_str("\"")
            }
        }
    }
}

#[cfg(test)]
mod tests;
