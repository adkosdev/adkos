//! What `help` says: the verbs on files, the kinds, the filters and the
//! options, and for each step built its level of danger
//! ([docs/shell/grammar.md](../../../docs/shell/grammar.md#help-completion-and-errors)).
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
    /// When it has that level; else it is normal. Empty when always.
    pub when: &'static str,
}

impl Step {
    /// The first word of its line, as `run` of `[run] <program>`.
    fn verb(&self) -> &'static str {
        let first = self.form.split(' ').next().unwrap_or_default();
        first.trim_matches(['[', ']'])
    }
}

const fn step(form: &'static str, does: &'static str, level: Level) -> Step {
    Step {
        form,
        does,
        level,
        when: "",
    }
}

/// A step that is destructive only when it replaces a file, and else
/// normal.
const fn replacing(form: &'static str, does: &'static str) -> Step {
    Step {
        form,
        does,
        level: Level::Destructive,
        when: " when it replaces a file",
    }
}

/// The steps on files, the object a path names.
pub const FILES: [Step; 10] = [
    step(
        "ls [path] [--deep]",
        "lists a directory, or what a * pattern matches; --deep, all below",
        Level::Normal,
    ),
    step("get <file>", "shows a file's text", Level::Normal),
    step(
        "grep <text> [path] [--deep]",
        "finds the lines that hold a text",
        Level::Normal,
    ),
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
    replacing("set <file> text=<text>", "writes a file's text"),
    replacing(
        "cp <from> <to>",
        "copies a file, or what a * pattern matches",
    ),
    replacing(
        "mv <from> <to>",
        "moves a file, or what a * pattern matches",
    ),
    step(
        "rm <path>",
        "removes a file, an empty directory, or what a * pattern matches",
        Level::Destructive,
    ),
    replacing(
        "... > <file> [--append]",
        "saves what ls, get or grep shows",
    ),
];

/// The steps on the files of the user unlocked.
pub const HOME: [Step; 3] = [
    step("get ~/<name>", "shows its text", Level::Normal),
    replacing(
        "set ~/<name> text=<text> [--keep]",
        "writes its text; --keep seals it in the after first unlock class",
    ),
    step("rm ~/<name>", "erases it", Level::Destructive),
];

/// The steps on `user`.
pub const USERS: [Step; 8] = [
    step("ls user", "lists the accounts: name state", Level::Normal),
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
    step(
        "lock user <name>",
        "closes it and clears the screen",
        Level::Normal,
    ),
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
pub const DISKS: [Step; 5] = [
    step(
        "ls disk",
        "lists the disks: name size serial own model",
        Level::Normal,
    ),
    step(
        "install disk <name> [mode=no-iommu|unproven-tpm] [--dry]",
        "installs adkos on it, from the install image",
        Level::Irreversible,
    ),
    step(
        "erase disk <name> [--dry]",
        "from the install image, destroys the key of the volume on it and empties its table",
        Level::Irreversible,
    ),
    step(
        "set disk password",
        "changes the password that opens this machine's disk; each user keeps theirs",
        Level::Normal,
    ),
    step(
        "new disk recovery",
        "shows a new recovery code for the disk; the old one stops working once its end is typed back",
        Level::Normal,
    ),
];

/// The steps on `proc`, `sys` and `dev`.
pub const QUERIES: [Step; 5] = [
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
    step(
        "set dev input layout=us|es",
        "changes the keyboard layout until the machine stops",
        Level::Normal,
    ),
    step(
        "set sys time now=<yyyy-mm-dd>T<hh:mm>",
        "asks for the disk password and sets the time of day, in UTC, until the machine stops",
        Level::Normal,
    ),
];

/// The steps on `net`.
pub const NET: [Step; 3] = [
    step("get net dns <name>", "looks a name up", Level::Normal),
    step(
        "set net dns server=<address>:<port>",
        "replaces the DNS server",
        Level::Normal,
    ),
    step(
        "ping <host>:<port>",
        "checks that a TCP port answers",
        Level::Normal,
    ),
];

/// The steps on programs and on the machine.
pub const OTHERS: [Step; 2] = [
    step(
        "[run] <program> [number] [memory=<size>] [with <path>|~/<name>|net]",
        "starts a program of the boot archive or, by its path, a signed one; Ctrl+C stops it",
        Level::Normal,
    ),
    step(
        "check sys",
        "says whether adkos can be installed here",
        Level::Normal,
    ),
];

/// What a `help` line, or a kind written alone, asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Help {
    /// `help` alone.
    All,
    /// `help` on a verb.
    Verb(&'static str),
    /// `help` on a path.
    Files,
    /// `help user`.
    Users,
    /// `help disk`.
    Disks,
    /// `help net`.
    Net,
    /// `proc`, `sys` or `dev` alone.
    Records,
}

/// Why a `help` line cannot be answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl Display for Refused {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(
            "help takes nothing more, or a verb of a step that is built, one of user, disk, net, proc, sys and dev, or a path: help ping",
        )
    }
}

/// The `help` that `line` asks for, or `None` when it is neither `help` nor
/// a kind with steps written alone, or is `help` on `proc`, `sys` or `dev`,
/// which names the fields of their records instead.
#[must_use]
pub fn ask(line: &Line<'_>) -> Option<Result<Help, Refused>> {
    let help = match (line.head, line.object) {
        (Head::Kind(kind), _) => of_kind(kind)?,
        (Head::Own(Own::Help), None) => Help::All,
        (Head::Own(Own::Help), Some(Object::File { path, .. })) => match of_word(path) {
            Some(help) => help,
            None => return Some(Err(Refused)),
        },
        (Head::Own(Own::Help), Some(Object::System { kind, words })) => match of_kind(kind) {
            Some(Help::Records) => return None,
            Some(help) if words.is_empty() => help,
            _ => return Some(Err(Refused)),
        },
        _ => return None,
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

/// The steps the verb `word` starts, or those on files when it is written as
/// a path is, with a `/`, a `.` or a `~`.
fn of_word(word: &str) -> Option<Help> {
    match steps().map(Step::verb).find(|&verb| verb == word) {
        Some(verb) => Some(Help::Verb(verb)),
        None => word.contains(['/', '.', '~']).then_some(Help::Files),
    }
}

/// Every step built.
pub fn steps() -> impl Iterator<Item = &'static Step> {
    let files = FILES.iter().chain(&HOME);
    let kinds = files
        .chain(&USERS)
        .chain(&DISKS)
        .chain(&QUERIES)
        .chain(&NET);
    kinds.chain(&OTHERS)
}

/// The steps on `kind`, or `None` when none is built.
const fn of_kind(kind: Kind) -> Option<Help> {
    match kind {
        Kind::User => Some(Help::Users),
        Kind::Disk => Some(Help::Disks),
        Kind::Net => Some(Help::Net),
        Kind::Proc | Kind::Sys | Kind::Dev => Some(Help::Records),
        Kind::Svc | Kind::Cap | Kind::Pkg | Kind::Log => None,
    }
}

impl Display for Help {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => {
                write!(f, "{}", Self::Files)?;
                write!(f, "{}", Self::Records)?;
                f.write_str("programs and the machine:\n")?;
                write_steps(&OTHERS, f)?;
                f.write_str(
                    "kinds with steps of their own: help user, help disk, help net\n\
                     filters, after |: where sort pick count first last\n\
                     options: --json on ls, get and grep, --dry and --force on a step \
                     that is not normal, --append after >\n\
                     levels: normal runs at once; destructive asks for yes, \
                     which --force skips; irreversible asks for the name, or the \
                     end of a disk's serial, typed back, which --force does not \
                     skip; --dry shows and changes \
                     nothing\n",
                )
            }
            Self::Verb(verb) => write_steps(steps().filter(|step| step.verb() == *verb), f),
            Self::Files => {
                f.write_str("files, named by a path:\n")?;
                write_steps(&FILES, f)?;
                f.write_str("files of the user unlocked, sealed with their key:\n")?;
                write_steps(&HOME, f)
            }
            Self::Records => {
                f.write_str("proc, sys and dev, the kernel's records:\n")?;
                write_steps(&QUERIES, f)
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
            Self::Net => {
                f.write_str("net, the network:\n")?;
                write_steps(&NET, f)
            }
        }
    }
}

fn write_steps<'s>(
    steps: impl IntoIterator<Item = &'s Step>,
    f: &mut Formatter<'_>,
) -> fmt::Result {
    for step in steps {
        writeln!(
            f,
            "  {}: {} ({}{})",
            step.form, step.does, step.level, step.when
        )?;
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
