//! Accounts in the grammar: `new user ana`, `unlock user ana`, `lock user
//! ana`, `set user ana password`, `rm user ana`, and `recovery` after
//! `new` and `unlock`. A secret never goes on the line: the shell asks for
//! each one at a prompt, without echo, so a line on a user never shows,
//! logs or repeats a word past the one that names the account.
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter};

use crate::danger::Care;
use crate::grammar::{Kind, Line, Object};
use crate::{Account, Request};

/// Each line on a user: its first word, the word after the name, and what
/// it asks of `users`.
const FORMS: [(&str, Option<&str>, Account); 7] = [
    ("new", None, Account::Create),
    ("new", Some("recovery"), Account::RenewRecovery),
    ("unlock", None, Account::Unlock),
    ("unlock", Some("recovery"), Account::Recover),
    ("lock", None, Account::Lock),
    ("set", Some("password"), Account::Password),
    ("rm", None, Account::Remove),
];

/// The words after a user's name that a line may hold; any other word may
/// be a secret typed by mistake, so it is never shown.
const SHOWN: [&str; 2] = ["recovery", "password"];

/// A line on a user, ready for `users`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked<'a> {
    pub request: Request<'a>,
    /// The line's `--dry` and `--force`.
    pub care: Care,
}

/// Why a line on a user cannot run. Its text never repeats a word past the
/// account's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The line does not follow the grammar.
    Grammar,
    /// No account named, or more than a name and one word.
    Words,
    /// A verb and word with no account step behind them.
    Unknown,
    /// A verb on users that is not built yet, as `ls user`.
    NotBuilt,
    /// A name with more than letters, digits, `-`, `_` and `.`.
    Name,
    /// A part of the grammar these lines do not take.
    NotHere(&'static str),
}

impl Display for Refused {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Grammar => f.write_str("this line on a user does not follow the grammar"),
            Self::Words => f.write_str(
                "name the account, as in unlock user ana; a password is asked for afterwards",
            ),
            Self::Unknown => f.write_str(
                "a user takes new, unlock, lock, rm, set <name> password, and recovery after new and unlock",
            ),
            Self::NotBuilt => f.write_str("only new, unlock, lock, set and rm on a user are built"),
            Self::Name => write!(
                f,
                "a user's name has 1 to {MAX_NAME} letters, digits, -, _ and ."
            ),
            Self::NotHere(part) => write!(f, "{part} does not go with a user"),
        }
    }
}

/// What `text` asks of `users`, or `None` when it is not a line on a user.
#[must_use]
pub fn ask(text: &str) -> Option<Result<Asked<'_>, Refused>> {
    let mut words = text.split_whitespace();
    let first = words.next().filter(|&first| first != "help")?;
    if words.next() != Some(Kind::User.word()) {
        return None;
    }
    let Ok(line) = Line::parse(text) else {
        return Some(Err(Refused::Grammar));
    };
    Some(asked(first, &line))
}

fn asked<'a>(first: &str, line: &Line<'a>) -> Result<Asked<'a>, Refused> {
    let Some(Object::System {
        kind: Kind::User,
        words,
    }) = line.object
    else {
        return Err(Refused::Grammar);
    };
    if !FORMS.iter().any(|&(verb, _, _)| verb == first) {
        return Err(Refused::NotBuilt);
    }
    refuse_other_parts(line)?;
    let mut words = words.iter();
    let name = words.next().ok_or(Refused::Words)?;
    if !is_plain(name) {
        return Err(Refused::Name);
    }
    let word = words.next();
    if words.next().is_some() || line.word.is_some() {
        return Err(Refused::Words);
    }
    let action = FORMS
        .iter()
        .find(|&&(verb, after, _)| verb == first && after == word)
        .map(|&(_, _, action)| action)
        .ok_or(Refused::Unknown)?;
    if action != Account::Remove && Care::of(line.options).any() {
        return Err(Refused::NotHere("--dry or --force"));
    }
    Ok(Asked {
        request: Request {
            action,
            name,
            item: "",
            text: "",
        },
        care: Care::of(line.options),
    })
}

/// Refuses fields, options but `--dry` and `--force`, filters and `> file`;
/// the grammar takes no `with` after a user.
fn refuse_other_parts(line: &Line<'_>) -> Result<(), Refused> {
    let parts = [
        (!line.fields.is_empty(), "field=value"),
        (
            line.options.has_other_than(&["dry", "force"]),
            "an --option",
        ),
        (!line.filters.is_empty(), "|"),
        (line.save.is_some(), "> file"),
    ];
    match parts.iter().find(|&&(found, _)| found) {
        Some(&(_, part)) => Err(Refused::NotHere(part)),
        None => Ok(()),
    }
}

/// The longest name of an account, in bytes, as the `users` service takes
/// it.
pub const MAX_NAME: usize = 32;

/// Whether `name` may name an account and be shown: at most [`MAX_NAME`]
/// bytes of letters, digits, `-`, `_` and `.` only, so no secret can hide
/// in it behind a `|`, `>`, `,`, `=` or a quote.
#[must_use]
pub fn is_plain(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Writes what may be shown of `text`, a line on a user: its first word,
/// its second, the name when [`is_plain`] and a known word after it, and
/// nothing else.
///
/// # Errors
///
/// Fails when `out` does.
pub fn write_shown(text: &str, out: &mut impl fmt::Write) -> fmt::Result {
    let mut words = text.split_whitespace();
    let first = words.next().unwrap_or_default();
    let kind = words.next().unwrap_or_default();
    write!(out, "{first} {kind}")?;
    let Some(name) = words.next().filter(|name| is_plain(name)) else {
        return Ok(());
    };
    write!(out, " {name}")?;
    match words.next().filter(|word| SHOWN.contains(word)) {
        Some(word) => write!(out, " {word}"),
        None => Ok(()),
    }
}

/// Whether `text` is, or may be a mistyped, line on a user, whose echo
/// [`write_shown`] writes: a verb on users or `ls` before `user`, or
/// before a word that starts as `user` does and names no file.
#[must_use]
pub fn is_on_a_user(text: &str) -> bool {
    let mut words = text.split_whitespace();
    let first = words.next().unwrap_or_default();
    let Some(second) = words.next() else {
        return false;
    };
    let verb = first == "ls" || FORMS.iter().any(|&(verb, _, _)| verb == first);
    second == Kind::User.word()
        || (verb && second.starts_with("us") && !second.contains(['.', '/']))
}

/// The line to type instead of `do /user/<name> <action>`, the first
/// spelling, or `None` for any other line.
#[must_use]
pub fn old_form(text: &str) -> Option<NewForm<'_>> {
    let mut words = text.split_whitespace();
    if words.next() != Some("do") {
        return None;
    }
    let name = words.next()?.strip_prefix("/user/")?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let spelled = match words.next()? {
        "create" => ("new", ""),
        "new-recovery" => ("new", " recovery"),
        "unlock" => ("unlock", ""),
        "recover" => ("unlock", " recovery"),
        "lock" => ("lock", ""),
        "password" => ("set", " password"),
        "remove" => ("rm", ""),
        _ => return None,
    };
    Some(NewForm { spelled, name })
}

/// A line of the grammar for a line of the first spelling on a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewForm<'a> {
    spelled: (&'static str, &'static str),
    name: &'a str,
}

impl Display for NewForm<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let (verb, after) = self.spelled;
        write!(f, "note: type {verb} user ")?;
        crate::records::write_escaped(self.name, f)?;
        write!(f, "{after}; the form with do goes away")
    }
}

#[cfg(test)]
mod tests;
