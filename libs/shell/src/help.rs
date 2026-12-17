//! What `help` says: the verbs on files, the kinds, the filters and the
//! options, and for each step built its level of danger
//! ([shell.md](../../../docs/shell.md#help-completion-and-errors)).
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter};

use crate::danger::Level;
use crate::grammar::{Head, Kind, Line, Object, Own};

/// One step the shell runs, as `help` lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// The line that runs it, with its arguments in `<>`.
    pub form: &'static str,
    /// What it does.
    pub does: &'static str,
    /// How much it can undo of what is there.
    pub level: Level,
}

const fn step(form: &'static str, does: &'static str, level: Level) -> Step {
    Step { form, does, level }
}

/// The steps on files, the object a path names.
pub const FILES: [Step; 9] = [
    step(
        "ls [path]",
        "lists a directory, or what a * pattern matches",
        Level::Normal,
    ),
    step("get <file>", "shows a file's text", Level::Normal),
    step(
        "cd [dir]",
        "enters a directory; alone, the root",
        Level::Normal,
    ),
    step(
        "new <path> [text=<text>|kind=dir]",
        "creates a file or a directory",
        Level::Normal,
    ),
    step(
        "set <file> text=<text>",
        "replaces a file's text",
        Level::Destructive,
    ),
    step(
        "cp <from> <to>",
        "copies a file; asks if it replaces one",
        Level::Destructive,
    ),
    step(
        "mv <from> <to>",
        "moves a file; asks if it replaces one",
        Level::Destructive,
    ),
    step(
        "rm <path>",
        "removes a file or an empty directory",
        Level::Destructive,
    ),
    step(
        "... > <file> [--append]",
        "saves what ls or get shows; asks if it replaces a file",
        Level::Destructive,
    ),
];

/// The steps on `user`.
pub const USERS: [Step; 7] = [
    step(
        "new user <name>",
        "creates an encrypted account",
        Level::Normal,
    ),
    step(
        "unlock user <name>",
        "opens it with its password",
        Level::Normal,
    ),
    step(
        "unlock user <name> recovery",
        "opens it with its recovery key and sets a new password",
        Level::Normal,
    ),
    step("lock user <name>", "closes it", Level::Normal),
    step(
        "set user <name> password",
        "changes its password",
        Level::Normal,
    ),
    step(
        "new user <name> recovery",
        "shows a new recovery key; the old one stops working",
        Level::Normal,
    ),
    step(
        "rm user <name>",
        "removes it; type its name back to confirm",
        Level::Irreversible,
    ),
];

/// The steps on `disk`.
pub const DISKS: [Step; 2] = [
    step(
        "ls disk",
        "lists the disks: name size serial own model",
        Level::Normal,
    ),
    step(
        "install disk <name>",
        "installs adkos on it, from the install image",
        Level::Irreversible,
    ),
];

/// The steps on `proc`, `sys` and `dev`.
pub const QUERIES: [Step; 3] = [
    step("ls <kind> [| filters]", "lists its records", Level::Normal),
    step(
        "get <kind> <name> [field]",
        "shows one record or field",
        Level::Normal,
    ),
    step(
        "help <kind>",
        "names the fields of its records",
        Level::Normal,
    ),
];

/// What a `help` line asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Help {
    /// `help` alone.
    All,
    /// `help user`.
    Users,
    /// `help disk`.
    Disks,
}

/// Why a `help` line cannot be answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl Display for Refused {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("help takes a kind and nothing else: help, help user or help proc")
    }
}

/// The `help` that `line` asks for, or `None` when it is no `help`, or a
/// `help` on `proc`, `sys`, `dev` or a path, which their records answer.
#[must_use]
pub fn ask(line: &Line<'_>) -> Option<Result<Help, Refused>> {
    if line.head != Head::Own(Own::Help) {
        return None;
    }
    let help = match line.object {
        None => Help::All,
        Some(Object::System {
            kind: Kind::User,
            words,
        }) if words.is_empty() => Help::Users,
        Some(Object::System {
            kind: Kind::Disk,
            words,
        }) if words.is_empty() => Help::Disks,
        Some(
            Object::System {
                kind: Kind::Proc | Kind::Sys | Kind::Dev,
                ..
            }
            | Object::File { .. },
        ) => return None,
        Some(_) => return Some(Err(Refused)),
    };
    let bare = line.fields.is_empty()
        && line.filters.is_empty()
        && line.lent.is_empty()
        && line.save.is_none()
        && line.word.is_none()
        && line.arguments.is_empty()
        && !line.options.has_other_than(&[]);
    Some(if bare { Ok(help) } else { Err(Refused) })
}

impl Display for Help {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => {
                f.write_str("files, named by a path:\n")?;
                write_steps(&FILES, f)?;
                f.write_str("proc, sys and dev, the kernel's records:\n")?;
                write_steps(&QUERIES, f)?;
                f.write_str(
                    "kinds with steps of their own: help user, help disk\n\
                     filters, after |: where sort pick count first last\n\
                     options: --json on ls and get, --dry and --force on a step \
                     that is not normal, --append after >\n\
                     levels: normal runs at once; destructive asks for yes, \
                     which --force skips; irreversible asks for the name typed \
                     back, which --force does not skip; --dry shows and changes \
                     nothing\n",
                )
            }
            Self::Users => {
                f.write_str(
                    "user, an encrypted account; its password is asked for at a \
                     prompt, never on the line:\n",
                )?;
                write_steps(&USERS, f)
            }
            Self::Disks => {
                f.write_str("disk, a disk of the machine:\n")?;
                write_steps(&DISKS, f)
            }
        }
    }
}

fn write_steps(steps: &[Step], f: &mut Formatter<'_>) -> fmt::Result {
    for step in steps {
        writeln!(f, "  {}: {} ({})", step.form, step.does, step.level)?;
    }
    Ok(())
}

impl Display for Level {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Normal => "normal",
            Self::Destructive => "destructive",
            Self::Irreversible => "irreversible",
        })
    }
}

#[cfg(test)]
mod tests;
