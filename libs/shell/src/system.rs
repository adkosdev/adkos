//! `ls`, `get` and `help` on the kinds the kernel answers through the
//! shell's namespace handle: `proc`, `sys` and `dev`
//! ([docs/shell.md](../../../docs/shell.md#status)).
//!
//! The kernel holds two levels under each kind: the kind's records and one
//! record by its name. So `ls proc` asks for `/proc`, `get sys mem free`
//! asks for `/sys/mem` and shows its field `free`, and a word past the field
//! is refused here rather than sent. A name never holds a `/`, so a line
//! can only ask for the kind it names.
//!
//! The first spelling, with a slash before the kind (`ls /proc`), still
//! runs for now; [`old_form`] gives the line to type instead.
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter, Write};

use crate::grammar::{Few, Filter, Head, Kind, Line, MAX_FILTERS, Object, Options, Own, Verb};
use crate::records::{self, View};
use crate::{Error as Failure, MAX_RECORDS};

/// The kinds the kernel answers, by the branch of its namespace.
const BRANCHES: [(Kind, &str); 3] = [
    (Kind::Proc, "/proc"),
    (Kind::Sys, "/sys"),
    (Kind::Dev, "/dev"),
];

/// What a line asks of the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask {
    /// `ls`: every record, or the one named, as a list.
    List,
    /// `get`: one record, or one of its fields.
    One,
    /// `help`: the names of the fields.
    Fields,
}

/// A line that `ls`, `get` or `help` runs on `proc`, `sys` or `dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query<'a> {
    pub ask: Ask,
    pub kind: Kind,
    /// The record's name below the kind (`7` in `get proc 7`).
    pub name: Option<&'a str>,
    /// The field `get` shows (`free` in `get sys mem free`).
    pub field: Option<&'a str>,
    pub filters: Few<Filter<'a>, MAX_FILTERS>,
}

/// Why a line on `proc`, `sys` or `dev` cannot run. Its text says what to
/// type instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error<'a> {
    /// `get` on a kind without a name.
    NoName(Kind),
    /// A word past what the kernel holds.
    Extra(&'a str),
    /// A part of the grammar these kinds do not take yet.
    NotHere(&'static str),
    /// A `/` in a name.
    Slash(&'a str),
}

impl Display for Error<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NoName(kind) => {
                let kind = kind.word();
                write!(f, "get {kind} needs a name; type ls {kind} to see them")
            }
            Self::Extra(word) => write!(
                f,
                "{word} is one word too many; write ls <kind> [name] or get <kind> <name> [field]"
            ),
            Self::NotHere(part) => write!(f, "{part} does not go with this command yet"),
            Self::Slash(word) => write!(f, "{word}: a name below a kind holds no /"),
        }
    }
}

/// The query `line` makes of the kernel, or `None` when it is no `ls`,
/// `get` or `help` on `proc`, `sys` or `dev`.
#[must_use]
pub fn query<'a>(line: &Line<'a>) -> Option<Result<Query<'a>, Error<'a>>> {
    let ask = match line.head {
        Head::Verb(Verb::Ls) => Ask::List,
        Head::Verb(Verb::Get) => Ask::One,
        Head::Own(Own::Help) => Ask::Fields,
        _ => return None,
    };
    let Some(Object::System { kind, words }) = line.object else {
        return None;
    };
    branch(kind)?;
    Some(checked(line, ask, kind, words.iter()))
}

fn checked<'a>(
    line: &Line<'a>,
    ask: Ask,
    kind: Kind,
    mut words: impl Iterator<Item = &'a str>,
) -> Result<Query<'a>, Error<'a>> {
    refuse_other_parts(line, ask)?;
    let name = words.next().map(without_slash).transpose()?;
    let field = match ask {
        Ask::One => words.next(),
        Ask::List | Ask::Fields => None,
    };
    if let Some(extra) = words.next() {
        return Err(Error::Extra(extra));
    }
    if ask == Ask::One && name.is_none() {
        return Err(Error::NoName(kind));
    }
    Ok(Query {
        ask,
        kind,
        name,
        field,
        filters: line.filters,
    })
}

/// Refuses what the kernel's records cannot take yet: fields, options,
/// `with`, `> file`, a verb at the end of the pipeline, and filters after
/// `help`.
fn refuse_other_parts(line: &Line<'_>, ask: Ask) -> Result<(), Error<'static>> {
    let parts = [
        (!line.fields.is_empty(), "field=value"),
        (line.options != Options::default(), "an --option"),
        (!line.lent.is_empty(), "with"),
        (line.save.is_some(), "> file"),
        (
            line.filters
                .iter()
                .any(|filter| matches!(filter, Filter::Act { .. })),
            "a verb after |",
        ),
        (
            ask == Ask::Fields && !line.filters.is_empty(),
            "| after help",
        ),
    ];
    match parts.iter().find(|&&(found, _)| found) {
        Some(&(_, part)) => Err(Error::NotHere(part)),
        None => Ok(()),
    }
}

fn without_slash(name: &str) -> Result<&str, Error<'_>> {
    if name.contains('/') {
        Err(Error::Slash(name))
    } else {
        Ok(name)
    }
}

fn branch(kind: Kind) -> Option<&'static str> {
    BRANCHES
        .iter()
        .find(|&&(each, _)| each == kind)
        .map(|&(_, branch)| branch)
}

impl Query<'_> {
    /// The path the kernel's namespace answers: `/proc` or `/sys/mem`.
    #[must_use]
    pub fn path(&self) -> Path<'_> {
        Path(self)
    }

    /// Writes what the kernel answered, `records`, as the line asks: the
    /// filtered records, the field `get` names, or the names of the fields
    /// of the first record.
    ///
    /// # Errors
    ///
    /// Fails with more records than [`MAX_RECORDS`], a field no record
    /// shows, a filter after `count`, or when `out` does.
    pub fn answer(&self, records: &str, out: &mut impl Write) -> Result<(), Failure> {
        let mut lines = [""; MAX_RECORDS];
        let mut len = 0;
        for line in records.lines().filter(|line| !line.is_empty()) {
            *lines.get_mut(len).ok_or(Failure::TooManyRecords)? = line;
            len = len.saturating_add(1);
        }
        let lines = lines.get_mut(..len).unwrap_or_default();
        if self.ask == Ask::Fields {
            return fields(lines.first().copied(), out);
        }
        let view = records::apply(lines, self.filters.iter()).map_err(|_| Failure::BadFilter)?;
        match self.field {
            Some(field) => values(lines, view, field, out),
            None => Ok(records::write(lines, view, out)?),
        }
    }
}

/// Writes the value of `field` of each record `view` leaves, one per line.
fn values(
    records: &[&str],
    view: View<'_>,
    field: &str,
    out: &mut impl Write,
) -> Result<(), Failure> {
    if view.count {
        return Ok(records::write(records, view, out)?);
    }
    for record in records.iter().take(view.len) {
        let value = records::value_of(record, field, view.pick).ok_or(Failure::NoField)?;
        records::write_escaped(value, out)?;
        writeln!(out)?;
    }
    Ok(())
}

fn fields(record: Option<&str>, out: &mut impl Write) -> Result<(), Failure> {
    out.write_str("fields:")?;
    let names = record
        .into_iter()
        .flat_map(|record| record.split(' '))
        .filter_map(|pair| Some(pair.split_once('=')?.0));
    for name in names {
        out.write_char(' ')?;
        records::write_escaped(name, out)?;
    }
    Ok(writeln!(out)?)
}

/// A query's path, written without allocating.
#[derive(Debug, Clone, Copy)]
pub struct Path<'q>(&'q Query<'q>);

impl Display for Path<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(branch(self.0.kind).unwrap_or_default())?;
        match self.0.name {
            Some(name) => write!(f, "/{name}"),
            None => Ok(()),
        }
    }
}

/// The line to type instead of `line` when it is `ls`, `get` or `help` on
/// `/proc`, `/sys` or `/dev`, the first spelling, or `None` for any other
/// line.
#[must_use]
pub fn old_form(line: &str) -> Option<NewForm<'_>> {
    let mut words = line.split_whitespace();
    let verb = words
        .next()
        .filter(|verb| ["ls", "get", "help"].contains(verb))?;
    let path = words.next()?;
    let below = BRANCHES.iter().find_map(|&(_, branch)| {
        let rest = path.strip_prefix(branch)?;
        (rest.is_empty() || rest.starts_with('/')).then_some(())
    });
    below?;
    let (_, after) = line.split_once(path)?;
    Some(NewForm { verb, path, after })
}

/// A line of the first spelling written in the grammar: `ls /sys/mem` as
/// `ls sys mem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewForm<'a> {
    verb: &'a str,
    path: &'a str,
    after: &'a str,
}

impl Display for NewForm<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.verb)?;
        for part in self.path.split('/').filter(|part| !part.is_empty()) {
            write!(f, " {part}")?;
        }
        f.write_str(self.after.trim_end())
    }
}

#[cfg(test)]
mod tests;
