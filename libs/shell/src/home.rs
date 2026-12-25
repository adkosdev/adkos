//! The files of the user unlocked, below `~`: `get ~/notes`, `set ~/notes
//! text="..."`, with `--keep` for the "after first unlock" class, and `rm
//! ~/notes`. The `users` service seals each one with its user's key, so
//! none of them is a file of the files service, and `~` holds plain names
//! without directories.
//!
//! The text of a `set` may be a secret: what the shell shows, logs and
//! remembers of the line ends at the file's name, and a refusal repeats no
//! word of it.
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter, Write};

use crate::danger::Care;
use crate::grammar::{Head, Line, Object, Verb};
use crate::users;

/// What is done with a user's file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    /// `get`: its text.
    Get,
    /// `set`: writes `text`, which opens only while the user is unlocked,
    /// or with `keep` from their first unlock since boot on.
    Set { text: &'a str, keep: bool },
    /// `rm`.
    Remove,
}

/// A line on a file of the user unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub action: Action<'a>,
    /// The file's name, without the `~/`.
    pub item: &'a str,
    /// The line's `--dry` and `--force`.
    pub care: Care,
}

/// Why a line below `~` cannot run. Its text repeats nothing of the line,
/// which may hold a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The line does not follow the grammar, or not one of the three forms.
    Form,
    /// No file named after `~/`, or not a plain name.
    Name,
    /// A part of the grammar these lines do not take.
    NotHere(&'static str),
}

impl Display for Refused {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Form => f.write_str(
                "a file of the user takes get ~/<name>, set ~/<name> text=\"<text>\" [--keep] and rm ~/<name>",
            ),
            Self::Name => write!(
                f,
                "a file of the user is ~/<name>, with 1 to {} letters a to z, digits, - and _ in its name",
                users::MAX_NAME
            ),
            Self::NotHere(part) => write!(f, "{part} does not go with a file of the user"),
        }
    }
}

/// Whether `path` is `~` or starts with it. A file whose name starts with
/// `~` is written `./~name`, so a mistyped `~/` never writes a secret to a
/// file that is not sealed.
#[must_use]
pub fn is_below(path: &str) -> bool {
    path.starts_with('~')
}

/// The name of the user's file `path` names, or `None` when it names none.
#[must_use]
pub fn item(path: &str) -> Option<&str> {
    path.strip_prefix("~/").filter(|name| users::is_plain(name))
}

/// The path below `~` that `text` names, quoted or not. A line that does not
/// follow the grammar names the first word that starts as one, wherever it
/// stands.
fn named(text: &str) -> Option<&str> {
    let Ok(line) = Line::parse(text) else {
        let words = text.split_whitespace();
        return words
            .map(|word| word.strip_prefix('"').unwrap_or(word))
            .find(|word| is_below(word));
    };
    let object = match line.object {
        Some(Object::File { path, .. }) => Some(path),
        _ => None,
    };
    let words = object.into_iter().chain(line.word);
    words
        .chain(line.arguments.iter())
        .find(|word| is_below(word))
}

/// What `text` asks of the user's files, or `None` when it is no `get` or
/// `rm` below `~` nor a line that [`writes`] there, but for one that starts
/// a program. A `new` is refused: `set` writes a new file too.
#[must_use]
pub fn ask(text: &str) -> Option<Result<Request<'_>, Refused>> {
    let first = text.split_whitespace().next()?;
    let takes = matches!(first, "get" | "rm") && named(text).is_some();
    if !takes && !writes(text) {
        return None;
    }
    match Line::parse(text) {
        Ok(line) if matches!(line.head, Head::Program(_)) => None,
        Ok(line) => Some(request(&line)),
        Err(_) => Some(Err(Refused::Form)),
    }
}

fn request<'a>(line: &Line<'a>) -> Result<Request<'a>, Refused> {
    let (Head::Verb(verb), Some(Object::File { path, .. })) = (line.head, line.object) else {
        return Err(Refused::Form);
    };
    let item = item(path).ok_or(Refused::Name)?;
    if line.word.is_some() {
        return Err(Refused::Form);
    }
    let care = Care::of(line.options);
    refuse_other_parts(line, verb, care)?;
    let mut fields = line.fields.iter();
    let action = match (verb, fields.next(), fields.next()) {
        (Verb::Get, None, None) => Action::Get,
        (Verb::Rm, None, None) => Action::Remove,
        (Verb::Set, Some(("text", text)), None) => Action::Set {
            text,
            keep: line.options.has("keep"),
        },
        _ => return Err(Refused::Form),
    };
    Ok(Request { action, item, care })
}

/// Refuses the options these lines do not take, filters and `> file`, which
/// would write what is sealed to a file that is not.
fn refuse_other_parts(line: &Line<'_>, verb: Verb, care: Care) -> Result<(), Refused> {
    let parts = [
        (
            line.options.has_other_than(&["keep", "dry", "force"]),
            "an --option",
        ),
        (
            verb == Verb::Get && care.any(),
            "--dry or --force after get",
        ),
        (!line.filters.is_empty(), "|"),
        (line.save.is_some(), "> file"),
    ];
    match parts.iter().find(|&&(found, _)| found) {
        Some(&(_, part)) => Err(Refused::NotHere(part)),
        None => Ok(()),
    }
}

/// The commands that take no text to write, whose lines are shown whole.
const WITHOUT_TEXT: &[&str] = &[
    "get", "rm", "ls", "cd", "cp", "mv", "grep", "help", "run", "ping",
];

/// Whether `text` is, or may be a mistyped, line that writes a text below
/// `~`.
#[must_use]
pub fn writes(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or_default();
    !WITHOUT_TEXT.contains(&first) && named(text).is_some()
}

/// Whether the echo of `text` is what [`write_shown`] writes: it [`writes`],
/// or it holds a `~/` out of its place, glued to another word or after one,
/// with a `text=` behind it.
#[must_use]
pub fn hides(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or_default();
    let takes_text = first == "run" || !WITHOUT_TEXT.contains(&first);
    let misplaced = text
        .split_once("~/")
        .is_some_and(|(before, after)| !before.contains("text=") && after.contains("text="));
    writes(text) || (takes_text && misplaced)
}

/// Writes what may be shown of `text`, a line that [`hides`]: its first
/// word when it can be a verb, the file it names, and nothing else.
///
/// # Errors
///
/// Fails when `out` does.
pub fn write_shown(text: &str, out: &mut impl Write) -> fmt::Result {
    let first = text.split_whitespace().next().unwrap_or_default();
    if first.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        write!(out, "{first} ")?;
    }
    let path = named(text).map(|path| path.strip_suffix('"').unwrap_or(path));
    match path.and_then(item) {
        Some(name) => write!(out, "~/{name}"),
        None => out.write_str("~"),
    }
}

#[cfg(test)]
mod tests;
