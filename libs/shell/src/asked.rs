//! Which of the shell's steps a line asks for. A line that starts as one
//! step's is that step's or refused, and is offered to no other.
//!
//! Attack: `mutants libs/shell/src/asked.rs`

use core::fmt::{self, Display, Formatter};

use crate::files::{self, Place};
use crate::grammar::Line;
use crate::help::{self, Help};
use crate::{
    Command, Error, Install, Launch, Names, Peer, Request, account, checks_the_machine, connection,
    install, launch, names, system, users,
};

/// What a line asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "one is made for each line a person types"
)]
pub enum Asked<'a> {
    User(users::Asked<'a>),
    /// A line on a user in the first spelling, and the line to type instead.
    OldUser(Request<'a>, Option<users::NewForm<'a>>),
    /// A text for a peer on the network.
    Send(Peer<'a>, &'a str),
    Names(Names<'a>),
    /// Whether adkos can be installed on this machine.
    Check,
    Install(Install<'a>),
    Run(Launch<'a>),
    Help(Help),
    Kernel(system::Query<'a>),
    File(files::Request<'a>),
    /// A line of the first spelling, and why it does not run if it does not.
    Old(Result<Command<'a>, Refused<'a>>, Instead<'a>),
}

/// The lines to type instead of one of the first spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instead<'a> {
    kernel: Option<system::NewForm<'a>>,
    file: Option<files::NewForm<'a>>,
}

/// Why a line does not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused<'a> {
    User(users::Refused),
    Help(help::Refused),
    Kernel(system::Refused<'a>),
    File(files::Refused<'a>),
    /// A line of the first spelling, with a part of the forms it may take.
    Form(Error, &'static str),
}

/// What `line` asks for in the directory `here`.
pub fn asked<'a>(line: &'a str, here: &Place) -> Result<Asked<'a>, Refused<'a>> {
    let form = |part| move |error| Refused::Form(error, part);
    if let Some(asked) = users::ask(line) {
        return asked.map(Asked::User).map_err(Refused::User);
    }
    if let Some(asked) = account(line) {
        let old = |request| Asked::OldUser(request, users::old_form(line));
        return asked.map(old).map_err(form("/user/"));
    }
    if let Some(asked) = connection(line) {
        let send = |(peer, text)| Asked::Send(peer, text);
        return asked.map(send).map_err(form("/net/tcp/"));
    }
    if let Some(asked) = names(line) {
        return asked.map(Asked::Names).map_err(form("/net/dns"));
    }
    if checks_the_machine(line) {
        return Ok(Asked::Check);
    }
    if let Some(asked) = install(line) {
        return asked.map(Asked::Install).map_err(form("install disk"));
    }
    if let Some(asked) = launch(line) {
        return asked.map(Asked::Run).map_err(form("run "));
    }
    if let Some(asked) = help_of(line) {
        return asked.map(Asked::Help).map_err(Refused::Help);
    }
    if let Some(asked) = system::ask(line) {
        return asked.map(Asked::Kernel).map_err(Refused::Kernel);
    }
    if let Some(asked) = files::ask(line, here) {
        return asked.map(Asked::File).map_err(Refused::File);
    }
    let instead = Instead {
        kernel: system::old_form(line),
        file: files::old_form(line),
    };
    Ok(Asked::Old(
        Command::parse(line).map_err(form("help")),
        instead,
    ))
}

/// The `help` a line asks for. A `help` line that does not follow the
/// grammar is refused here, so it never reaches the first spelling.
fn help_of(line: &str) -> Option<Result<Help, help::Refused>> {
    match Line::parse(line) {
        Ok(parsed) => help::ask(&parsed),
        Err(_) => (line.split_whitespace().next() == Some("help")).then_some(Err(help::Refused)),
    }
}

impl Display for Instead<'_> {
    /// Writes a line for each.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        if let Some(instead) = self.kernel {
            writeln!(f, "note: type {instead}; the form with / goes away")?;
        }
        if let Some(instead) = self.file {
            writeln!(f, "note: type {instead}; the form with /file goes away")?;
        }
        Ok(())
    }
}

impl Display for Refused<'_> {
    /// Writes why, with the forms a line of the first spelling may take.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(refused) => refused.fmt(f),
            Self::Help(refused) => refused.fmt(f),
            Self::Kernel(refused) => refused.fmt(f),
            Self::File(refused) => refused.fmt(f),
            Self::Form(error, part) => {
                error.fmt(f)?;
                if *error != Error::BadArguments {
                    return Ok(());
                }
                for (index, form) in help::forms(part).enumerate() {
                    let before = if index == 0 { "; type" } else { " or" };
                    write!(f, "{before} {form}")?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests;
