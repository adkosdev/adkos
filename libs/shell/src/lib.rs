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
pub mod files;
pub mod grammar;
pub mod help;
pub mod records;
pub mod steps;
pub mod system;
pub mod units;
pub mod users;

use core::cmp::Ordering;
use core::fmt::{self, Write};

pub const MAX_RECORDS: usize = 64;
const FILES: &str = "/file";
const USERS: &str = "/user/";
const KEEP: &str = "--keep ";
const DISKS: &str = "disk";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Help,
    Ls,
    Get,
    New,
    Set,
    Remove,
    Move,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnknownVerb,
    BadArguments,
    BadFilter,
    TooManyRecords,
    NoField,
    ReadOnly,
    Output,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Launch<'a> {
    pub name: &'a str,
    pub argument: u64,
    pub grant: Option<&'a str>,
    pub memory: u64,
}

#[must_use]
pub fn launch(line: &str) -> Option<Result<Launch<'_>, Error>> {
    if line.split_whitespace().next() != Some("run") {
        return None;
    }
    let (line, memory) = match line.trim_end().rsplit_once(" memory ") {
        Some((rest, size)) => match size.trim().parse::<u64>() {
            Ok(mebibytes) if (1..=1 << 20).contains(&mebibytes) => (rest, mebibytes),
            _ => return Some(Err(Error::BadArguments)),
        },
        None => (line, 0),
    };
    let mut words = line.split_whitespace();
    words.next();
    let words: [Option<&str>; 4] = core::array::from_fn(|_| words.next());
    let parsed = match words {
        [Some(name), argument, None, None] => Ok((name, argument, None)),
        [Some(name), Some("with"), Some(path), None] => Ok((name, None, Some(path))),
        [Some(name), argument, Some("with"), Some(path)] => Ok((name, argument, Some(path))),
        _ => Err(Error::BadArguments),
    };
    let more = line.split_whitespace().nth(5).is_some();
    Some(parsed.and_then(|(name, argument, grant)| {
        let argument = argument
            .map_or(Ok(0), str::parse)
            .map_err(|_| Error::BadArguments)?;
        let granted = grant.is_none_or(|path| {
            path == "/net" || path.starts_with("/file/") || path.starts_with(USERS)
        });
        if more || !granted {
            return Err(Error::BadArguments);
        }
        Ok(Launch {
            name,
            argument,
            grant,
            memory,
        })
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host<'a> {
    Address([u8; 4]),
    Name(&'a str),
}

pub type Peer<'a> = (Host<'a>, u16);

fn address(text: &str) -> Option<[u8; 4]> {
    let mut octets = text.split('.').map(str::parse::<u8>);
    let mut address = [0; 4];
    for octet in &mut address {
        *octet = octets.next()?.ok()?;
    }
    octets.next().is_none().then_some(address)
}

fn host(text: &str) -> Option<Host<'_>> {
    if text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return address(text).map(Host::Address);
    }
    (!text.contains('/')).then_some(Host::Name(text))
}

fn endpoint(text: &str) -> Option<([u8; 4], u16)> {
    let (ip, port) = text.split_once(':')?;
    Some((address(ip)?, port.parse().ok().filter(|&port| port != 0)?))
}

#[must_use]
pub fn connection(line: &str) -> Option<Result<(Peer<'_>, &str), Error>> {
    let rest = line.trim_start().strip_prefix("do ")?.trim_start();
    let parsed = rest
        .strip_prefix("/net/tcp/")
        .and_then(|rest| rest.split_once(' '))
        .and_then(|(peer, rest)| {
            let text = rest.trim_start().strip_prefix("send ")?.trim();
            let (name, port) = peer.split_once(':')?;
            let port = port.parse().ok().filter(|&port| port != 0)?;
            (!text.is_empty()).then_some(((host(name)?, port), text))
        });
    Some(parsed.ok_or(Error::BadArguments))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Names<'a> {
    Lookup(&'a str),
    Server([u8; 4], u16),
}

#[must_use]
pub fn names(line: &str) -> Option<Result<Names<'_>, Error>> {
    let mut words = line.split_whitespace();
    let parsed = match (words.next(), words.next(), words.next(), words.next()) {
        (Some("get"), Some(path), None, None) => {
            let name = path.strip_prefix("/net/dns/")?;
            (!name.is_empty() && !name.contains('/')).then_some(Names::Lookup(name))
        }
        (Some("set"), Some("/net/dns"), Some(server), None) => {
            endpoint(server).map(|(address, port)| Names::Server(address, port))
        }
        (Some("set"), Some("/net/dns"), ..) => None,
        _ => return None,
    };
    Some(parsed.ok_or(Error::BadArguments))
}

/// `install disk <name>`, which installs adkos on that disk once the person
/// confirms it, or with `--dry` shows what it would write. `--force` is
/// accepted and skips nothing: the step is irreversible. `--no-iommu` and
/// `--unproven-tpm` choose the install modes that are not fully secure
/// ([`InstallMode`]); naming both, or one twice, is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Install<'a> {
    pub disk: &'a str,
    pub dry: bool,
    pub mode: InstallMode,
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

#[must_use]
pub fn install(line: &str) -> Option<Result<Install<'_>, Error>> {
    let mut words = line.split_whitespace();
    if words.next() != Some("install") {
        return None;
    }
    let (Some("disk"), Some(disk)) = (words.next(), words.next()) else {
        return Some(Err(Error::BadArguments));
    };
    let (mut dry, mut mode) = (false, InstallMode::Strict);
    for flag in words {
        let asked = match flag {
            "--dry" => {
                dry = true;
                continue;
            }
            "--force" => continue,
            "--no-iommu" => InstallMode::NoIommu,
            "--unproven-tpm" => InstallMode::UnprovenTpm,
            _ => return Some(Err(Error::BadArguments)),
        };
        if mode != InstallMode::Strict {
            return Some(Err(Error::BadArguments));
        }
        mode = asked;
    }
    if disk.starts_with('-') {
        return Some(Err(Error::BadArguments));
    }
    Some(Ok(Install { disk, dry, mode }))
}

/// Whether `line` is `check sys`, which says whether adkos can be installed
/// on this machine.
#[must_use]
pub fn checks_the_machine(line: &str) -> bool {
    line.split_whitespace().eq(["check", "sys"])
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
        Some("this machine has an IOMMU: install without --no-iommu")
    } else if !no_iommu && (!has("iommu=yes") || !has("remapping=yes")) {
        Some(
            "no IOMMU with interrupt remapping: turn on VT-d or AMD-Vi in the firmware setup, \
or install with --no-iommu on a machine that has none",
        )
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account {
    Create,
    Unlock,
    Lock,
    Password,
    Remove,
    Erase,
    Get,
    Set,
    Keep,
    Recover,
    /// Replaces the recovery key, proved by the account's password.
    RenewRecovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub action: Account,
    pub name: &'a str,
    pub item: &'a str,
    pub text: &'a str,
}

/// The actions `do /user/<name> <action>` takes, by the word that names them.
const ACTIONS: &[(&str, Account)] = &[
    ("create", Account::Create),
    ("unlock", Account::Unlock),
    ("lock", Account::Lock),
    ("remove", Account::Remove),
    ("password", Account::Password),
    ("recover", Account::Recover),
    ("new-recovery", Account::RenewRecovery),
];

fn action(word: &str) -> Option<Account> {
    ACTIONS
        .iter()
        .find(|(name, _)| *name == word)
        .map(|&(_, action)| action)
}

/// What the shell echoes of a typed line. A line on a user, as `unlock
/// user ana`, shows only what [`users::write_shown`] does. A `do` on a user takes no
/// arguments, since its secrets are asked for afterwards, so only its verb,
/// its path and a known action are shown: any other word may be a password
/// typed by mistake. A `set` on a user shows its path but not the text it
/// seals, so the log and the history never keep an account's item; a `set`
/// on another path is shown whole, even when its text names a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echo<'a>(pub &'a str);

impl fmt::Display for Echo<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        if users::is_on_a_user(self.0) {
            return users::write_shown(self.0, out);
        }
        let mut words = self.0.split_whitespace();
        let verb = words.next();
        if !self.0.contains(USERS) {
            return out.write_str(self.0);
        }
        if verb == Some("set") {
            return write_set(self.0, words, out);
        }
        if verb != Some("do") {
            return out.write_str(self.0);
        }
        write!(out, "do {}", words.next().unwrap_or_default())?;
        match words.next().filter(|word| action(word).is_some()) {
            Some(word) => write!(out, " {word}"),
            None => Ok(()),
        }
    }
}

/// Writes `line`, a `set` followed by `words`, whole when its path lies
/// outside `/user/`, and otherwise without its text: an account's item, or
/// what follows a word typed in place of the path.
fn write_set<'a>(
    line: &str,
    mut words: impl Iterator<Item = &'a str>,
    out: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    let mut path = words.next().unwrap_or_default();
    let mut keep = "";
    if path == KEEP.trim_end() {
        keep = KEEP;
        path = words.next().unwrap_or_default();
    }
    if path.starts_with('/') && !path.starts_with(USERS) {
        return out.write_str(line);
    }
    write!(out, "set {keep}{path}")
}

#[must_use]
pub fn account(line: &str) -> Option<Result<Request<'_>, Error>> {
    let (verb, rest) = line.trim_start().split_once(' ')?;
    let rest = rest.trim_start();
    let (keep, rest) = rest
        .strip_prefix(KEEP)
        .map_or((false, rest), |rest| (true, rest));
    let Some(rest) = rest.trim_start().strip_prefix(USERS) else {
        return keep.then_some(Err(Error::BadArguments));
    };
    let (path, text) = rest.split_once(' ').unwrap_or((rest, ""));
    let (name, item) = path.split_once('/').unwrap_or((path, ""));
    let (action, text) = match (verb, keep, item.is_empty()) {
        ("get", false, false) if text.trim().is_empty() => (Account::Get, ""),
        ("set", false, false) => (Account::Set, text),
        ("set", true, false) => (Account::Keep, text),
        ("rm", false, false) if text.trim().is_empty() => (Account::Erase, ""),
        ("do", false, true) => match action(text.trim()) {
            Some(action) => (action, ""),
            None => return Some(Err(Error::BadArguments)),
        },
        _ => return Some(Err(Error::BadArguments)),
    };
    if name.is_empty() {
        return Some(Err(Error::BadArguments));
    }
    Some(Ok(Request {
        action,
        name,
        item,
        text,
    }))
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownVerb => "no command starts with that word; type help",
            Self::BadArguments => "the line does not follow its command's form",
            Self::BadFilter => {
                "a filter does not follow its form: where <field> <op> <value>, sort <field> [desc], pick <field>..., count, first <n> or last <n>"
            }
            Self::TooManyRecords => "more records than the shell holds; narrow them with where",
            Self::NoField => "no record shown has that field; help names the fields",
            Self::ReadOnly => "that place can only be read; help says what can change",
            Self::Output => "the console could not be written",
        })
    }
}

impl From<fmt::Error> for Error {
    fn from(_: fmt::Error) -> Self {
        Self::Output
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command<'a> {
    pub verb: Verb,
    path: Option<&'a str>,
    field: Option<&'a str>,
    filters: Option<&'a str>,
    text: &'a str,
}

impl<'a> Command<'a> {
    pub fn parse(line: &'a str) -> Result<Self, Error> {
        let line = line.trim_start();
        if let Some(rest) = line.strip_prefix("set ") {
            let rest = rest.trim_start();
            let (path, text) = rest.split_once(' ').unwrap_or((rest, ""));
            return Self::writing(Verb::Set, path, None, text);
        }
        let (head, filters) = line
            .split_once('|')
            .map_or((line, None), |(head, filters)| (head, Some(filters)));
        let mut words = head.split_whitespace();
        let verb = match words.next() {
            Some("help") => Verb::Help,
            Some("ls") => Verb::Ls,
            Some("get") => Verb::Get,
            Some("new") => Verb::New,
            Some("rm") => Verb::Remove,
            Some("mv") => Verb::Move,
            _ => return Err(Error::UnknownVerb),
        };
        let (path, field) = (words.next(), words.next());
        let valid = match verb {
            Verb::Get => path.is_some(),
            Verb::New => path.is_some() && field.is_none_or(|kind| kind == "dir"),
            Verb::Remove => path.is_some() && field.is_none(),
            Verb::Move => path.is_some() && field.is_some(),
            _ => field.is_none(),
        };
        if !valid || words.next().is_some() {
            return Err(Error::BadArguments);
        }
        match (verb, path) {
            (Verb::New | Verb::Remove, Some(path)) if filters.is_none() => {
                Self::writing(verb, path, field, "")
            }
            (Verb::Move, Some(path)) if filters.is_none() => {
                let target = field
                    .and_then(|target| target.strip_prefix(FILES))
                    .filter(|target| target.starts_with('/'))
                    .ok_or(Error::ReadOnly)?;
                Self::writing(verb, path, None, target)
            }
            (Verb::New | Verb::Remove | Verb::Move, _) => Err(Error::BadArguments),
            _ => Ok(Self {
                verb,
                path,
                field,
                filters,
                text: "",
            }),
        }
    }

    fn writing(
        verb: Verb,
        path: &'a str,
        field: Option<&'a str>,
        text: &'a str,
    ) -> Result<Self, Error> {
        if path.is_empty() {
            return Err(Error::BadArguments);
        }
        let command = Self {
            verb,
            path: Some(path),
            field,
            filters: None,
            text,
        };
        command.file().map(|_| command).ok_or(Error::ReadOnly)
    }

    #[must_use]
    pub fn file(&self) -> Option<&'a str> {
        let rest = self.path?.strip_prefix(FILES)?;
        match rest {
            "" => Some("/"),
            rest if rest.starts_with('/') => Some(rest),
            _ => None,
        }
    }

    #[must_use]
    pub const fn text(&self) -> &'a str {
        self.text
    }

    #[must_use]
    pub fn directory(&self) -> bool {
        self.verb == Verb::New && self.field.is_some()
    }

    #[must_use]
    pub fn query(&self) -> Option<&'a str> {
        match self.verb {
            Verb::Ls => Some(self.path.unwrap_or("/")),
            Verb::Help | Verb::Get => self.path,
            Verb::New | Verb::Set | Verb::Remove | Verb::Move => None,
        }
    }

    /// Whether this is `ls disk`, whose records `install` answers.
    #[must_use]
    pub fn lists_disks(&self) -> bool {
        self.verb == Verb::Ls && self.path == Some(DISKS)
    }

    pub fn render(&self, records: &str, out: &mut impl Write) -> Result<(), Error> {
        let mut lines = [""; MAX_RECORDS];
        let mut len = 0;
        for line in records.lines().filter(|line| !line.is_empty()) {
            *lines.get_mut(len).ok_or(Error::TooManyRecords)? = line;
            len = len.saturating_add(1);
        }
        match self.verb {
            Verb::Help => return help(lines.first().filter(|_| len > 0).copied(), out),
            Verb::New | Verb::Set | Verb::Remove | Verb::Move => {
                return Ok(writeln!(out, "ok")?);
            }
            Verb::Ls | Verb::Get => {}
        }
        let mut pick = None;
        let mut stages = self
            .filters
            .into_iter()
            .flat_map(|filters| filters.split('|'));
        while let Some(stage) = stages.next() {
            let mut words = stage.split_whitespace();
            match (words.next(), words.next()) {
                (Some("where"), Some(name)) => {
                    let (Some(operator), Some(value), None) =
                        (words.next(), words.next(), words.next())
                    else {
                        return Err(Error::BadFilter);
                    };
                    len = retain(shown(&mut lines, len), |line| {
                        field(line, name)
                            .map_or(Ok(false), |own| matches(operator, compare(own, value)))
                    })?;
                }
                (Some("sort"), Some(name)) => {
                    let descending = match (words.next(), words.next()) {
                        (None, _) => false,
                        (Some("desc"), None) => true,
                        _ => return Err(Error::BadFilter),
                    };
                    shown(&mut lines, len).sort_unstable_by(|a, b| {
                        let ordering = match (field(a, name), field(b, name)) {
                            (Some(a), Some(b)) => compare(a, b),
                            (a, b) => a.is_some().cmp(&b.is_some()).reverse(),
                        };
                        if descending {
                            ordering.reverse()
                        } else {
                            ordering
                        }
                    });
                }
                (Some("first"), Some(count)) if words.next().is_none() => {
                    len = len.min(count.parse().map_err(|_| Error::BadFilter)?);
                }
                (Some("pick"), Some(_)) => {
                    pick = stage.trim_start().strip_prefix("pick").map(str::trim);
                }
                (Some("count"), None) if stages.next().is_none() => {
                    writeln!(out, "count={len}")?;
                    return Ok(());
                }
                _ => return Err(Error::BadFilter),
            }
        }
        for line in shown(&mut lines, len).iter() {
            match (self.field, pick) {
                (Some(name), _) => writeln!(out, "{}", field(line, name).ok_or(Error::NoField)?)?,
                (None, Some(names)) => {
                    let mut separator = "";
                    for name in names.split_whitespace() {
                        if let Some(value) = field(line, name) {
                            write!(out, "{separator}{name}={value}")?;
                            separator = " ";
                        }
                    }
                    writeln!(out)?;
                }
                (None, None) => writeln!(out, "{line}")?,
            }
        }
        Ok(())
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

#[expect(
    clippy::indexing_slicing,
    reason = "`render` counts `len` while filling `lines`, so it never passes `MAX_RECORDS`"
)]
fn shown<'l, 'a>(lines: &'l mut [&'a str; MAX_RECORDS], len: usize) -> &'l mut [&'a str] {
    &mut lines[..len]
}

/// Moves the lines that `keep` accepts to the front, in order, and returns how many there are.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "`kept` never passes `index`, which stays below `lines.len()`"
)]
fn retain(
    lines: &mut [&str],
    mut keep: impl FnMut(&str) -> Result<bool, Error>,
) -> Result<usize, Error> {
    let mut kept = 0;
    for index in 0..lines.len() {
        if keep(lines[index])? {
            lines.swap(kept, index);
            kept += 1;
        }
    }
    Ok(kept)
}

fn help(record: Option<&str>, out: &mut impl Write) -> Result<(), Error> {
    out.write_str("fields:")?;
    for name in record
        .unwrap_or_default()
        .split(' ')
        .filter_map(|pair| Some(pair.split_once('=')?.0))
    {
        write!(out, " {name}")?;
    }
    Ok(writeln!(out)?)
}

/// Writes one record of `ls disk`: `name size serial own model`, the size
/// in bytes. A space in the end of the serial number or in the model is
/// written as `_`, so neither can split the record into fields of its own.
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
    text.chars()
        .try_for_each(|c| out.write_char(if c == ' ' { '_' } else { c }))
}

fn field<'a>(record: &'a str, name: &str) -> Option<&'a str> {
    record
        .split(' ')
        .find_map(|pair| pair.split_once('=').filter(|&(key, _)| key == name))
        .map(|(_, value)| value)
}

fn compare(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        _ => a.cmp(b),
    }
}

fn matches(operator: &str, ordering: Ordering) -> Result<bool, Error> {
    Ok(match operator {
        "=" => ordering.is_eq(),
        "!=" => ordering.is_ne(),
        "<" => ordering.is_lt(),
        ">" => ordering.is_gt(),
        "<=" => ordering.is_le(),
        ">=" => ordering.is_ge(),
        _ => return Err(Error::BadFilter),
    })
}

#[cfg(test)]
mod tests;
