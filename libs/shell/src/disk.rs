//! Disks in the grammar: `install disk <name>`, with `--dry` or a `mode`,
//! `erase disk <name>`, with `--dry`,
//! `check sys`, which says whether adkos can be installed on this machine, and
//! `set disk password` and `new disk recovery`; and the records of `ls disk`.
//! A secret never goes on the line: one that changes the disk never shows,
//! logs or repeats a word past `password` or `recovery`.
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter, Write};

use crate::grammar::{Action, Head, Kind, Line, Object};

/// The words that name the disk, its password and its recovery code on a line.
const DISK: &str = "disk";
const PASSWORD: &str = "password";
const RECOVERY: &str = "recovery";

/// What a line asks about a disk or installing on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask<'a> {
    /// `check sys`.
    Check,
    Install(Install<'a>),
    Erase(Erase<'a>),
    /// `set disk password`, which the shell asks for afterwards.
    Password,
    /// `new disk recovery`, a new recovery code in place of the one it has.
    Recovery,
}

/// `install disk <name>`, which installs adkos on that disk once the person
/// confirms it, or with `--dry` shows what it would write. `--force` is
/// accepted and skips nothing: the step is irreversible. `mode=no-iommu` and
/// `mode=unproven-tpm` choose the install modes that are not fully secure
/// ([`InstallMode`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Install<'a> {
    pub disk: &'a str,
    pub dry: bool,
    pub mode: InstallMode,
}

/// `erase disk <name>`, which erases that disk once the person confirms it, or
/// with `--dry` says what it holds. `--force` is accepted and skips nothing, as
/// in [`Install`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Erase<'a> {
    pub disk: &'a str,
    pub dry: bool,
}

/// The install mode `install disk` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallMode {
    /// Every device behind an IOMMU and a TPM proved genuine: the default.
    Strict,
    /// For machines without an IOMMU: not secure against a device or its
    /// driver.
    NoIommu,
    /// With an IOMMU and a TPM that may be a chip of its own and cannot
    /// prove it is genuine.
    UnprovenTpm,
}

impl InstallMode {
    /// What the person reads before confirming an install in this mode,
    /// which is not fully secure, or `None` for `strict`.
    #[must_use]
    pub const fn warning(self) -> Option<&'static str> {
        match self {
            Self::Strict => None,
            Self::NoIommu => {
                Some("no-iommu mode, not secure: any device or its driver can reach all memory")
            }
            Self::UnprovenTpm => Some(
                "unproven-tpm mode, not fully secure: if the TPM is a chip and not your \
processor's own, a device on its bus could read the disk's secret now",
            ),
        }
    }
}

/// Why a line about a disk cannot run. Its text says what to type instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// `check sys` with anything more.
    Check,
    /// `install disk` without one name, or with a part it does not take.
    Install,
    /// `erase disk` without one name, or with a part it does not take.
    Erase,
    /// A field that is not one `mode` it has.
    Mode,
    /// `set disk` or `new disk` with anything but
    /// `password` after `set` or `recovery` after `new`.
    Password,
}

impl Display for Refused {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Check => "check sys takes nothing more",
            Self::Install => {
                "install disk takes the name of one disk, which ls disk shows, and --dry"
            }
            Self::Erase => {
                "erase disk takes the name of one disk, which ls disk shows, and --dry"
            }
            Self::Mode => "the install modes are mode=no-iommu and mode=unproven-tpm; without one, the secure mode",
            Self::Password => {
                "the disk takes set disk password and new disk recovery, with nothing more on the line; each password is asked for afterwards"
            }
        })
    }
}

/// What `text` asks to change of the open disk, or `None` when it starts as
/// no line that does. It is seen as typed, before the grammar, whose refusals
/// could repeat a secret typed by mistake.
#[must_use]
pub fn change(text: &str) -> Option<Result<Ask<'static>, Refused>> {
    is_change(text).then(|| {
        let is = |words| text.split_whitespace().eq(words);
        if is(["set", DISK, PASSWORD]) {
            Ok(Ask::Password)
        } else if is(["new", DISK, RECOVERY]) {
            Ok(Ask::Recovery)
        } else {
            Err(Refused::Password)
        }
    })
}

/// Whether `text` starts as a line that changes the disk.
fn is_change(text: &str) -> bool {
    let mut words = text.split_whitespace();
    matches!(words.next(), Some("set" | "new")) && words.next() == Some(DISK)
}

/// Whether `text` changes the disk or may be a mistyped line that does, so
/// that a word of it may be a secret and [`write_shown`] writes its echo: any
/// word before `disk password` or `disk recovery`, or `set password` or
/// `new recovery` without the disk.
#[must_use]
pub fn hides(text: &str) -> bool {
    let mut words = text.split_whitespace();
    let words = [words.next(), words.next(), words.next()].map(Option::unwrap_or_default);
    is_change(text)
        || matches!(
            words,
            [_, DISK, PASSWORD | RECOVERY]
                | [DISK, PASSWORD | RECOVERY, _]
                | [
                    "set" | "new",
                    PASSWORD | RECOVERY | "disk-password" | "disk-recovery",
                    _,
                ]
        )
}

/// Writes what may be shown of `text`, a line that [`hides`]: its first word
/// and, after it, `disk`, `password` and `recovery`, and nothing else.
///
/// # Errors
///
/// Fails when `out` does.
pub fn write_shown(text: &str, out: &mut impl Write) -> fmt::Result {
    let mut words = text.split_whitespace();
    out.write_str(words.next().unwrap_or_default())?;
    words
        .take(2)
        .take_while(|word| [DISK, PASSWORD, RECOVERY].contains(word))
        .try_for_each(|word| write!(out, " {word}"))
}

/// What `line` asks about installing or erasing, or `None` when it is none of
/// `install disk`, `erase disk` and `check sys`.
#[must_use]
pub fn ask<'a>(line: &Line<'a>) -> Option<Result<Ask<'a>, Refused>> {
    let Some(Object::System { kind, words }) = line.object else {
        return None;
    };
    let mut words = words.iter();
    let words = [words.next(), words.next()];
    match (line.head, kind) {
        (Head::Action(Action::Check), Kind::Sys) => Some(check(line, words)),
        (Head::Action(Action::Install), Kind::Disk) => Some(install(line, words).map(Ask::Install)),
        (Head::Action(Action::Erase), Kind::Disk) => Some(erase(line, words).map(Ask::Erase)),
        _ => None,
    }
}

fn check<'a>(line: &Line<'a>, words: [Option<&'a str>; 2]) -> Result<Ask<'a>, Refused> {
    let bare = words == [None, None] && line.fields.is_empty() && takes_only(line, &[]);
    if bare {
        Ok(Ask::Check)
    } else {
        Err(Refused::Check)
    }
}

fn install<'a>(line: &Line<'a>, words: [Option<&'a str>; 2]) -> Result<Install<'a>, Refused> {
    let [Some(disk), None] = words else {
        return Err(Refused::Install);
    };
    if !takes_only(line, &["dry", "force"]) {
        return Err(Refused::Install);
    }
    let mut fields = line.fields.iter();
    let mode = match (fields.next(), fields.next()) {
        (None, _) => InstallMode::Strict,
        (Some(("mode", "no-iommu")), None) => InstallMode::NoIommu,
        (Some(("mode", "unproven-tpm")), None) => InstallMode::UnprovenTpm,
        _ => return Err(Refused::Mode),
    };
    Ok(Install {
        disk,
        dry: line.options.has("dry"),
        mode,
    })
}

fn erase<'a>(line: &Line<'a>, words: [Option<&'a str>; 2]) -> Result<Erase<'a>, Refused> {
    let [Some(disk), None] = words else {
        return Err(Refused::Erase);
    };
    if !line.fields.is_empty() || !takes_only(line, &["dry", "force"]) {
        return Err(Refused::Erase);
    }
    Ok(Erase {
        disk,
        dry: line.options.has("dry"),
    })
}

/// Whether `line` has no option but `options`, no filter and no `>`.
fn takes_only(line: &Line<'_>, options: &[&str]) -> bool {
    !line.options.has_other_than(options) && line.filters.is_empty() && line.save.is_none()
}

/// What stops an install on the machine that `records`, the answer to
/// `sys/machine`, describes, in `mode`, and how to fix it. `None` when
/// nothing does. `no-iommu` is only for a machine without an IOMMU; the
/// other modes need one that remaps interrupts.
#[must_use]
pub fn machine_problem(records: &str, mode: InstallMode) -> Option<&'static str> {
    let Some(machine) = records
        .lines()
        .find(|line| line.split(' ').next() == Some("name=machine"))
    else {
        return Some("the kernel does not say what the machine has");
    };
    let has = |field: &str| machine.split(' ').any(|pair| pair == field);
    let no_iommu = mode == InstallMode::NoIommu;
    if !has("tpm=yes") {
        Some("no TPM 2.0: turn it on in the firmware setup, often called TPM, PTT or fTPM")
    } else if no_iommu && has("iommu=yes") {
        Some("this machine has an IOMMU: install without mode=no-iommu")
    } else if !no_iommu && (!has("iommu=yes") || !has("remapping=yes")) {
        Some(
            "no IOMMU with interrupt remapping: turn on VT-d or AMD-Vi in the firmware setup, \
or install with mode=no-iommu on a machine that has none",
        )
    } else {
        None
    }
}

/// Writes one record of `ls disk`: `name size serial own model`, the size
/// in bytes. A space, a line end or a control character in the end of the
/// serial number or in the model is written as `_`, so neither can split the
/// record into fields, or into records, of its own.
pub fn disk_record(
    out: &mut impl Write,
    (name, size): (&str, u64),
    serial: &str,
    own: bool,
    model: &str,
) -> fmt::Result {
    let own = if own { "yes" } else { "no" };
    write!(out, "name={name} size={size} serial=")?;
    without_spaces(serial, out)?;
    write!(out, " own={own} model=")?;
    without_spaces(model, out)?;
    writeln!(out)
}

fn without_spaces(text: &str, out: &mut impl Write) -> fmt::Result {
    text.chars().try_for_each(|c| {
        out.write_char(if c.is_whitespace() || c.is_control() {
            '_'
        } else {
            c
        })
    })
}

#[cfg(test)]
mod tests;
