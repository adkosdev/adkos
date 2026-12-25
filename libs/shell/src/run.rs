//! A program to start and what it is lent: `run hello 3`, or `hello 3`, a
//! program of the boot archive; `run ./tool`, a signed one named by its path;
//! `with` and one object the program may reach; and `memory=<size>`.
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter};

use crate::files::{self, Place, resolve};
use crate::grammar::{self, Head, Kind, Line, Object, Verb};
use crate::{home, units};

/// The most memory a line may ask for, in bytes.
pub const MAX_MEMORY: u64 = 1 << 40;

/// The program a line names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "one is made for each line a person types"
)]
pub enum Program<'a> {
    /// One of the boot archive.
    Named(&'a str),
    /// A signed one of the files service.
    File(Place),
}

/// What `with` lends a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "one is made for each line a person types"
)]
pub enum Grant<'a> {
    /// `net`: a share of the network.
    Network,
    File(Place),
    /// `~/<name>`, a file of the user unlocked, by its name.
    Item(&'a str),
}

/// A program to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Launch<'a> {
    pub program: Program<'a>,
    /// The number the program gets, 0 when the line has none.
    pub argument: u64,
    pub grant: Option<Grant<'a>>,
    /// The memory it may use in bytes, or 0 for what programs get when the
    /// line does not say.
    pub memory: u64,
}

/// Why a line does not start a program. Its text says what to type instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused<'a> {
    /// The line does not follow the grammar.
    Grammar(grammar::Error<'a>),
    /// A path of the program, or of the file lent, that cannot be.
    Path(files::Refused<'a>),
    /// More than one argument, or one that is no number.
    Argument,
    /// More than one object lent, or one that programs cannot be lent yet.
    Grant,
    /// A `memory` that is no size, or too large a one.
    Memory,
    /// Another field, an option, `|` or `>`.
    NotHere,
    /// A first word that is no command, with more after it than a program
    /// takes, so it may be a mistyped command.
    NoCommand(&'a str),
}

impl Display for Refused<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Grammar(error) => error.fmt(f),
            Self::Path(refused) => refused.fmt(f),
            Self::Argument => f.write_str("a program takes one number for now, as in run hello 3"),
            Self::Grant => {
                f.write_str("with lends one file, one ~/<name> or net for now: run fetch with net")
            }
            Self::Memory => f.write_str("memory is a size up to 1T, as in memory=4M"),
            Self::NotHere => {
                f.write_str("a program takes no field but memory, no --option, no | and no > yet")
            }
            Self::NoCommand(word) => write!(
                f,
                "{word} is not a command, and a program takes one number for now, as in hello 3; type help"
            ),
        }
    }
}

/// The program `text` starts from the directory `here`, or `None` when it
/// is no `run` nor starts with a program's name.
#[must_use]
pub fn ask<'a>(text: &'a str, here: &Place) -> Option<Result<Launch<'a>, Refused<'a>>> {
    let line = match Line::parse(text) {
        Ok(line) => line,
        Err(error) => {
            let runs = text.split_whitespace().next() == Some("run");
            return runs.then_some(Err(Refused::Grammar(error)));
        }
    };
    let program = match (line.head, line.object) {
        (Head::Program(name), _) => Ok(Program::Named(name)),
        (Head::Verb(Verb::Run), Some(Object::File { path, .. })) => named(path, here),
        _ => return None,
    };
    let launched = program.and_then(|program| launch(&line, &program, here));
    Some(launched.map_err(|refused| match (line.head, refused) {
        (Head::Program(word), Refused::Argument | Refused::NotHere) => Refused::NoCommand(word),
        (_, refused) => refused,
    }))
}

/// The program `path` names: one of the boot archive without a `/`.
fn named<'a>(path: &'a str, here: &Place) -> Result<Program<'a>, Refused<'a>> {
    if path.contains('/') {
        file(path, here).map(Program::File)
    } else {
        Ok(Program::Named(path))
    }
}

/// The one file `path` names.
fn file<'a>(path: &'a str, here: &Place) -> Result<Place, Refused<'a>> {
    files::without_pattern(path)
        .and_then(|path| resolve(here, path))
        .map_err(Refused::Path)
}

fn launch<'a>(
    line: &Line<'a>,
    program: &Program<'a>,
    here: &Place,
) -> Result<Launch<'a>, Refused<'a>> {
    if line.options.has_other_than(&[]) || !line.filters.is_empty() || line.save.is_some() {
        return Err(Refused::NotHere);
    }
    let mut arguments = line.arguments.iter();
    let argument = match (arguments.next(), arguments.next()) {
        (None, _) => 0,
        (Some(number), None) => number.parse().map_err(|_| Refused::Argument)?,
        _ => return Err(Refused::Argument),
    };
    let mut lent = line.lent.iter();
    let grant = match (lent.next(), lent.next()) {
        (None, _) => None,
        (Some(object), None) => Some(grant(object, here)?),
        _ => return Err(Refused::Grant),
    };
    let mut fields = line.fields.iter();
    let memory = match (fields.next(), fields.next()) {
        (None, _) => 0,
        (Some(("memory", size)), None) => units::size(size)
            .filter(|size| (1..=MAX_MEMORY).contains(size))
            .ok_or(Refused::Memory)?,
        _ => return Err(Refused::NotHere),
    };
    Ok(Launch {
        program: *program,
        argument,
        grant,
        memory,
    })
}

fn grant<'a>(object: Object<'a>, here: &Place) -> Result<Grant<'a>, Refused<'a>> {
    match object {
        Object::System {
            kind: Kind::Net,
            words,
        } if words.is_empty() => Ok(Grant::Network),
        Object::System { .. } => Err(Refused::Grant),
        Object::File { path, .. } if home::is_below(path) => {
            home::item(path).map(Grant::Item).ok_or(Refused::Grant)
        }
        Object::File { path, .. } => file(path, here).map(Grant::File),
    }
}

#[cfg(test)]
mod tests;
