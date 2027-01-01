//! Which of the shell's steps a line asks for. A line that starts as one
//! step's is that step's or refused, and is offered to no other.
//!
//! Attack: `mutants libs/shell/src/asked.rs`

use core::fmt::{self, Display, Formatter};

use adkos_hid::Layout;

use crate::clock;
use crate::disk;
use crate::files::{self, Place};
use crate::grammar::{self, Line};
use crate::help::{self, Help};
use crate::home;
use crate::keyboard;
use crate::net;
use crate::run;
use crate::{system, users};

/// What a line asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "one is made for each line a person types"
)]
pub enum Asked<'a> {
    User(users::Asked<'a>),
    /// A file of the user unlocked.
    Home(home::Request<'a>),
    Net(net::Ask<'a>),
    /// The keyboard writes in this layout from now on.
    Layout(Layout),
    /// It is this time, in nanoseconds since 1970.
    Time(u64),
    Disk(disk::Ask<'a>),
    Run(run::Launch<'a>),
    Help(Help),
    /// The records of a kind.
    Records(system::Query<'a>),
    File(files::Request<'a>),
}

/// Why a line does not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused<'a> {
    User(users::Refused),
    Home(home::Refused),
    /// The line does not follow the grammar.
    Grammar(grammar::Error<'a>),
    Net(net::Refused),
    Layout(keyboard::Refused),
    Time(clock::Refused),
    Disk(disk::Refused),
    Run(run::Refused<'a>),
    Help(help::Refused),
    Records(system::Refused<'a>),
    File(files::Refused<'a>),
    /// A line of the grammar that no step runs yet.
    NotBuilt,
}

/// What `line` asks for in the directory `here`. The steps on users,
/// their files and the disk's password see the line first, as typed: a word of
/// it may be a secret, which their refusals never repeat, nor does that of a
/// line that may be a mistyped one on a user or the disk.
pub fn asked<'a>(line: &'a str, here: &Place) -> Result<Asked<'a>, Refused<'a>> {
    if let Some(asked) = users::ask(line) {
        return asked.map(Asked::User).map_err(Refused::User);
    }
    if let Some(asked) = disk::change(line) {
        return asked.map(Asked::Disk).map_err(Refused::Disk);
    }
    if let Some(asked) = home::ask(line) {
        return asked.map(Asked::Home).map_err(Refused::Home);
    }
    step(line, here).map_err(|refused| match refused {
        Refused::Help(_) => refused,
        _ if users::is_on_a_user(line) => Refused::User(users::Refused::Unknown),
        _ if disk::hides(line) => Refused::Disk(disk::Refused::Password),
        _ if home::hides(line) => Refused::Home(home::Refused::Form),
        _ => refused,
    })
}

/// What `line`, on no user nor a file of theirs, asks for.
fn step<'a>(line: &'a str, here: &Place) -> Result<Asked<'a>, Refused<'a>> {
    let line = Line::parse(line).map_err(Refused::Grammar)?;
    if let Some(asked) = help::ask(&line) {
        return asked.map(Asked::Help).map_err(Refused::Help);
    }
    if let Some(asked) = net::ask(&line) {
        return asked.map(Asked::Net).map_err(Refused::Net);
    }
    if let Some(asked) = keyboard::ask(&line) {
        return asked.map(Asked::Layout).map_err(Refused::Layout);
    }
    if let Some(asked) = clock::ask(&line) {
        return asked.map(Asked::Time).map_err(Refused::Time);
    }
    if let Some(asked) = disk::ask(&line) {
        return asked.map(Asked::Disk).map_err(Refused::Disk);
    }
    if let Some(asked) = run::ask(&line, here) {
        return asked.map(Asked::Run).map_err(Refused::Run);
    }
    if let Some(asked) = system::query(&line) {
        return asked.map(Asked::Records).map_err(Refused::Records);
    }
    if let Some(asked) = files::request(&line, here) {
        return asked.map(Asked::File).map_err(Refused::File);
    }
    Err(Refused::NotBuilt)
}

impl Display for Refused<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(refused) => refused.fmt(f),
            Self::Home(refused) => refused.fmt(f),
            Self::Grammar(error) => error.fmt(f),
            Self::Net(refused) => refused.fmt(f),
            Self::Layout(refused) => refused.fmt(f),
            Self::Time(refused) => refused.fmt(f),
            Self::Disk(refused) => refused.fmt(f),
            Self::Run(refused) => refused.fmt(f),
            Self::Help(refused) => refused.fmt(f),
            Self::Records(refused) => refused.fmt(f),
            Self::File(refused) => refused.fmt(f),
            Self::NotBuilt => f.write_str("the shell cannot do that yet; help lists what it can"),
        }
    }
}

#[cfg(test)]
mod tests;
