//! `ls`, `get` and `help` on the kinds the kernel answers through the
//! shell's namespace handle: `proc`, `sys` and `dev`
//! ([docs/shell/status.md](../../../docs/shell/status.md#status)).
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

use crate::danger::Care;
use crate::grammar::{self, Few, Filter, Head, Kind, Line, MAX_FILTERS, Object, Own, Save, Verb};
use crate::records::{self, Form, View};
use crate::{Error, MAX_RECORDS};

/// The kinds the kernel answers, by the branch of its namespace and the
/// kind's short and long words.
const BRANCHES: &[(Kind, &str, [&str; 2])] = &[
    (Kind::Proc, "/proc", ["proc", "process"]),
    (Kind::Sys, "/sys", ["sys", "system"]),
    (Kind::Dev, "/dev", ["dev", "device"]),
];

/// The verbs and the command this module runs.
const ASKS: &[&str] = &["ls", "get", "help"];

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

/// A line that `ls`, `get` or `help` runs on `proc`, `sys` or `dev`. Only
/// [`query`] makes one, so its path never leaves its kind's branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query<'a> {
    ask: Ask,
    branch: &'static str,
    name: Option<&'a str>,
    field: Option<&'a str>,
    filters: Few<Filter<'a>, MAX_FILTERS>,
    save: Option<Save<'a>>,
    care: Care,
    form: Form,
}

/// Why a line on `proc`, `sys` or `dev` cannot run. Its text says what to
/// type instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused<'a> {
    /// The line does not follow the grammar.
    Grammar(grammar::Error<'a>),
    /// `get` on a kind without a name.
    NoName(Kind),
    /// A word past what the kernel holds.
    Extra(&'a str),
    /// A part of the grammar these kinds do not take yet.
    NotHere(&'static str),
    /// A `/` in a name.
    Slash(&'a str),
}

impl Display for Refused<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Grammar(error) => write!(f, "{error}"),
            Self::NoName(kind) => {
                let kind = kind.word();
                write!(f, "get {kind} needs a name; type ls {kind} to see them")
            }
            Self::Extra(word) => {
                records::write_escaped(word, f)?;
                f.write_str(
                    " is one word too many; write ls <kind> [name] or get <kind> <name> [field]",
                )
            }
            Self::NotHere(part) => write!(f, "{part} does not go with this command yet"),
            Self::Slash(word) => {
                records::write_escaped(word, f)?;
                f.write_str(": a name below a kind holds no /")
            }
        }
    }
}

/// The query a typed line makes of the kernel, or `None` when it is no
/// `ls`, `get` or `help` on `proc`, `sys` or `dev`. Such a line that the
/// grammar refuses is refused here too, so it never reaches the first
/// spelling's parser.
#[must_use]
pub fn ask(text: &str) -> Option<Result<Query<'_>, Refused<'_>>> {
    match Line::parse(text) {
        Ok(line) => query(&line),
        Err(error) => names_a_kind(text).then_some(Err(Refused::Grammar(error))),
    }
}

/// Whether `text` starts with `ls`, `get` or `help` and a word of `proc`,
/// `sys` or `dev`.
fn names_a_kind(text: &str) -> bool {
    let mut words = text.split_whitespace();
    let asks = words.next().is_some_and(|verb| ASKS.contains(&verb));
    let object = words.next().unwrap_or_default();
    asks && BRANCHES.iter().any(|(_, _, names)| names.contains(&object))
}

/// The query a parsed line makes of the kernel, or `None` when it is no
/// `ls`, `get` or `help` on `proc`, `sys` or `dev`.
#[must_use]
pub fn query<'a>(line: &Line<'a>) -> Option<Result<Query<'a>, Refused<'a>>> {
    let ask = match line.head {
        Head::Verb(Verb::Ls) => Ask::List,
        Head::Verb(Verb::Get) => Ask::One,
        Head::Own(Own::Help) => Ask::Fields,
        _ => return None,
    };
    let Some(Object::System { kind, words }) = line.object else {
        return None;
    };
    let branch = branch(kind)?;
    Some(checked(line, (ask, kind, branch), words.iter()))
}

fn checked<'a>(
    line: &Line<'a>,
    (ask, kind, branch): (Ask, Kind, &'static str),
    mut words: impl Iterator<Item = &'a str>,
) -> Result<Query<'a>, Refused<'a>> {
    refuse_other_parts(line, ask)?;
    let name = words.next().map(without_slash).transpose()?;
    let field = match ask {
        Ask::One => words.next(),
        Ask::List | Ask::Fields => None,
    };
    if let Some(extra) = words.next() {
        return Err(Refused::Extra(extra));
    }
    if ask == Ask::One && name.is_none() {
        return Err(Refused::NoName(kind));
    }
    Ok(Query {
        ask,
        branch,
        name,
        field,
        filters: line.filters,
        save: line.save,
        care: Care::of(line.options),
        form: Form::of(line.options),
    })
}

/// Refuses what the kernel's records cannot take yet: fields, options
/// other than `--append`, `--dry` and `--force`, those two without `>`,
/// `with`, a verb at the end of the pipeline, and filters or `>` after
/// `help`.
fn refuse_other_parts(line: &Line<'_>, ask: Ask) -> Result<(), Refused<'static>> {
    let parts = [
        (!line.fields.is_empty(), "field=value"),
        (
            line.options
                .has_other_than(&["append", "dry", "force", "json"]),
            "an --option",
        ),
        (
            line.save.is_none() && Care::of(line.options).any(),
            "--dry and --force only with > here",
        ),
        (!line.lent.is_empty(), "with"),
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
        (ask == Ask::Fields && line.save.is_some(), "> after help"),
        (
            ask == Ask::Fields && line.options.has("json"),
            "--json after help",
        ),
        (
            line.options.has("json") && line.options.has("append"),
            "--append with --json, whose file holds one array",
        ),
    ];
    match parts.iter().find(|&&(found, _)| found) {
        Some(&(_, part)) => Err(Refused::NotHere(part)),
        None => Ok(()),
    }
}

fn without_slash(name: &str) -> Result<&str, Refused<'_>> {
    if name.contains('/') {
        Err(Refused::Slash(name))
    } else {
        Ok(name)
    }
}

fn branch(kind: Kind) -> Option<&'static str> {
    BRANCHES
        .iter()
        .find(|&&(each, _, _)| each == kind)
        .map(|&(_, branch, _)| branch)
}

impl<'a> Query<'a> {
    #[must_use]
    pub const fn ask(&self) -> Ask {
        self.ask
    }

    /// The record's name below the kind (`7` in `get proc 7`).
    #[must_use]
    pub const fn name(&self) -> Option<&'a str> {
        self.name
    }

    /// The field `get` shows (`free` in `get sys mem free`).
    #[must_use]
    pub const fn field(&self) -> Option<&'a str> {
        self.field
    }

    /// The file `>` saves the answer to, if any.
    #[must_use]
    pub const fn save(&self) -> Option<Save<'a>> {
        self.save
    }

    /// The `--dry` and `--force` for the file `>` writes.
    #[must_use]
    pub const fn care(&self) -> Care {
        self.care
    }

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
    pub fn answer(&self, records: &str, out: &mut impl Write) -> Result<(), Error> {
        let mut lines = [""; MAX_RECORDS];
        let lines = crate::gathered(records, &mut lines)?;
        if self.ask == Ask::Fields {
            return fields(lines.first().copied(), out);
        }
        let view = records::apply(lines, self.filters.iter()).map_err(|_| Error::BadFilter)?;
        match self.field {
            Some(field) => values(lines, view, field, self.form, out),
            None => Ok(records::write_as(self.form, lines, view, out)?),
        }
    }
}

/// Writes the value of `field` of each record `view` leaves, one per line.
fn values(
    records: &[&str],
    view: View<'_>,
    field: &str,
    form: Form,
    out: &mut impl Write,
) -> Result<(), Error> {
    if view.count {
        return Ok(records::write_as(form, records, view, out)?);
    }
    let values = || {
        records
            .iter()
            .take(view.len)
            .map(|record| records::value_of(record, field, view.pick))
    };
    if values().any(|value| value.is_none()) {
        return Err(Error::NoField);
    }
    let values = values().flatten();
    if form == Form::Json {
        return Ok(records::write_json_values(values, out)?);
    }
    for value in values {
        records::write_escaped(value, out)?;
        writeln!(out)?;
    }
    Ok(())
}

fn fields(record: Option<&str>, out: &mut impl Write) -> Result<(), Error> {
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
        f.write_str(self.0.branch)?;
        match self.0.name {
            Some(name) => write!(f, "/{name}"),
            None => Ok(()),
        }
    }
}

/// The line to type instead of `line` when it is `ls`, `get` or `help` on
/// `/proc`, `/sys` or `/dev` or a path below them, the first spelling, or
/// on such a path without its first `/` (`ls proc/7`); `None` for any other
/// line.
#[must_use]
pub fn old_form(line: &str) -> Option<NewForm<'_>> {
    let mut words = line.split_whitespace();
    let verb = words.next().filter(|verb| ASKS.contains(verb))?;
    let path = words.next()?;
    let below = BRANCHES.iter().any(|&(_, branch, _)| {
        let rest = path.strip_prefix(branch).or_else(|| {
            path.strip_prefix(branch.trim_start_matches('/'))
                .filter(|rest| !rest.is_empty())
        });
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    if !below {
        return None;
    }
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
