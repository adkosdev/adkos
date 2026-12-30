//! Accounts in the grammar: `new user ana`, `unlock user ana`, `lock user
//! ana`, `set user ana password`, `rm user ana`, and `recovery` after
//! `new` and `unlock`. A secret never goes on the line: the shell asks for
//! each one at a prompt, without echo, so a line on a user never shows,
//! logs or repeats a word past the one that names the account. `ls user` is a
//! query like any other and never asks for a secret.
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter};

use crate::danger::Care;
use crate::grammar::{Kind, Line, Object};
use crate::{Account, Request};

/// Each line on a user: its first word, the word after the name, and what
/// it asks of `users`.
const FORMS: &[(&str, Option<&str>, Account)] = &[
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
const SHOWN: &[&str] = &["recovery", "password"];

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
    /// A verb on users that is not built yet, as `get user`.
    NotBuilt,
    /// A name with more than the letters a to z, digits, `-` and `_`.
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
                "ls user lists the accounts, with filters after |; a user takes new, unlock, lock, rm, set <name> password, and recovery after new and unlock",
            ),
            Self::NotBuilt => f.write_str("only ls, new, unlock, lock, set and rm on a user are built"),
            Self::Name => write!(
                f,
                "a user's name has 1 to {MAX_NAME} letters a to z, digits, - and _"
            ),
            Self::NotHere(part) => write!(f, "{part} does not go with a user"),
        }
    }
}

/// What `text` asks of `users`, or `None` when it is not a line on a user, or it
/// is `ls user`, whose records [`crate::system`] shows.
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
    if first == "ls" {
        return None;
    }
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
        request: Request { action, name },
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

/// Whether `name` may name an account or a user's file, as the `users`
/// service takes them: at most [`MAX_NAME`] ASCII letters, digits, `-` and
/// `_`, so no secret can hide in it behind a `|`, `>`, `,`, `=` or a quote.
#[must_use]
pub fn is_plain(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Writes what may be shown of `text`, a line on a user: its first word,
/// and when the second may be `user`, also that one, the name when
/// [`is_plain`] and a known word after it, and nothing else.
///
/// # Errors
///
/// Fails when `out` does.
pub fn write_shown(text: &str, out: &mut impl fmt::Write) -> fmt::Result {
    let mut words = text.split_whitespace();
    let first = words.next().unwrap_or_default();
    let kind = words.next().unwrap_or_default();
    if !may_be_user(kind) {
        return out.write_str(first);
    }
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

/// Whether `word` is `user`, or starts as it does and names no file.
fn may_be_user(word: &str) -> bool {
    word.starts_with("us") && !word.contains(['.', '/'])
}

/// Whether `text` is, or may be a mistyped, line on a user, whose echo
/// [`write_shown`] writes: any line with `user` as its second word, a verb
/// on users or `ls` before a word that starts as `user` does, every `lock` and
/// `unlock`, which act on nothing else, and a verb on users with `password`
/// or `recovery` after a word that is no kind and no path.
#[must_use]
pub fn is_on_a_user(text: &str) -> bool {
    let mut words = text.split_whitespace();
    let first = words.next().unwrap_or_default();
    let Some(second) = words.next() else {
        return false;
    };
    let on_users = FORMS.iter().any(|&(verb, _, _)| verb == first);
    let no_object = Kind::named(second).is_none() && !second.contains(['.', '/']);
    second == Kind::User.word()
        || matches!(first, "lock" | "unlock")
        || ((on_users || first == "ls") && may_be_user(second))
        || (on_users && no_object && words.any(|word| SHOWN.contains(&word)))
}

#[cfg(test)]
mod tests;
