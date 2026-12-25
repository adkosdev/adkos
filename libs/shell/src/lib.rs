//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

#![no_std]
#![forbid(unsafe_code)]

#[expect(
    unused_imports,
    reason = "`vec!` is for cargo-mutants, which replaces a body that returns a `Vec` with one"
)]
#[macro_use]
extern crate alloc;

pub mod asked;
pub mod danger;
pub mod disk;
pub mod files;
pub mod grammar;
pub mod help;
pub mod home;
pub mod net;
pub mod records;
pub mod run;
pub mod steps;
pub mod system;
pub mod units;
pub mod users;

use core::fmt::{self, Write};

pub const MAX_RECORDS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    BadFilter,
    TooManyRecords,
    NoField,
    Output,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account {
    Create,
    Unlock,
    Lock,
    Password,
    Remove,
    Recover,
    /// Replaces the recovery key, proved by the account's password.
    RenewRecovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub action: Account,
    pub name: &'a str,
}

/// What the shell echoes of a typed line, which the log and the history
/// keep. A line on a user, as `unlock user ana`, shows only what
/// [`users::write_shown`] does, and one that writes a text below `~` only
/// what [`home::write_shown`] does: any other word may be a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echo<'a>(pub &'a str);

impl fmt::Display for Echo<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if users::is_on_a_user(self.0) {
            users::write_shown(self.0, out)
        } else if home::hides(self.0) {
            home::write_shown(self.0, out)
        } else {
            out.write_str(self.0)
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadFilter => {
                "a filter does not follow its form: where <field> <op> <value>, sort <field> [desc], pick <field>..., count, first <n> or last <n>"
            }
            Self::TooManyRecords => "more records than the shell holds; narrow them with where",
            Self::NoField => "no record shown has that field; help names the fields",
            Self::Output => "the console could not be written",
        })
    }
}

impl From<fmt::Error> for Error {
    fn from(_: fmt::Error) -> Self {
        Self::Output
    }
}

/// The records of `records`, one per line, empty lines left out, in
/// `lines`.
///
/// # Errors
///
/// Fails with more than [`MAX_RECORDS`] records.
pub(crate) fn gathered<'l, 'r>(
    records: &'r str,
    lines: &'l mut [&'r str; MAX_RECORDS],
) -> Result<&'l mut [&'r str], Error> {
    let mut len = 0;
    for line in records.lines().filter(|line| !line.is_empty()) {
        *lines.get_mut(len).ok_or(Error::TooManyRecords)? = line;
        len = len.saturating_add(1);
    }
    Ok(lines.get_mut(..len).unwrap_or_default())
}

/// Writes `records` through `filters` in `form`: one per line, each
/// control character escaped, or as JSON.
///
/// # Errors
///
/// Fails with more than [`MAX_RECORDS`] records, a filter after `count`, or
/// when `out` does.
pub fn show<'a>(
    records: &str,
    filters: impl IntoIterator<Item = grammar::Filter<'a>>,
    form: records::Form,
    out: &mut impl Write,
) -> Result<(), Error> {
    let mut lines = [""; MAX_RECORDS];
    let lines = gathered(records, &mut lines)?;
    let view = records::apply(lines, filters).map_err(|_| Error::BadFilter)?;
    Ok(records::write_as(form, lines, view, out)?)
}

/// Writes `text` line by line, each line ended, with every other control
/// character escaped, so a file's text can neither move the cursor nor
/// drive the terminal. An empty text writes nothing.
///
/// # Errors
///
/// Fails when `out` does.
pub fn write_text(text: &str, out: &mut impl Write) -> fmt::Result {
    for line in text.lines() {
        records::write_escaped(line, out)?;
        writeln!(out)?;
    }
    Ok(())
}

/// Text shown with every control character escaped, newlines too, so a
/// name from a listing or a typed path can neither break its line nor
/// drive the terminal.
#[derive(Debug, Clone, Copy)]
pub struct Escaped<'a>(pub &'a str);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        records::write_escaped(self.0, f)
    }
}

#[cfg(test)]
mod tests;
