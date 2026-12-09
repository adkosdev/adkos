//! The text of a test mode report, format `adkos-report-text 1`.
//!
//! A report starts with `FIRST_LINE` and `WARNING`, then a summary in
//! sections, each a `[name]` line followed by `key=value` lines, in the order
//! of [`Section`], and ends with the `[log]` line and the boot log. A section
//! holds only the keys it allows, and a value only printable ASCII, so the
//! summary carries nothing that was not chosen for it. Keys are only ever
//! added; removing one or changing its meaning makes a new format.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

#[cfg(test)]
mod tests;

/// The first line of every report.
pub const FIRST_LINE: &str = "adkos-report-text 1";
/// The second line of every report.
pub const WARNING: &str =
    "warning=test mode, not secure: for diagnosis only; disks and keys stay closed";
/// The line after the summary; the boot log follows it.
pub const LOG: &str = "[log]";
/// The line before the summary on the serial console.
pub const BEGIN: &str = "--- adkos report begin ---";
/// The line after the summary on the serial console.
pub const END: &str = "--- adkos report end ---";
/// The longest value a field keeps; the rest is left out.
pub const MAX_VALUE: usize = 96;

/// The keys the header may hold.
pub const HEADER_KEYS: [&str; 9] = [
    "commit",
    "tree",
    "arch",
    "mode",
    "machine",
    "board",
    "cpu",
    "firmware-clock",
    "secure-boot",
];

/// The keys the totals may hold.
pub const TOTALS_KEYS: [&str; 3] = ["checks", "failed", "time-ms"];

/// The header keys the kernel's own log lines give, after these prefixes.
const FROM_LOG: [(&str, &str); 5] = [
    ("adkos: machine ", "machine"),
    ("adkos: board ", "board"),
    ("adkos: cpu ", "cpu"),
    ("adkos: firmware clock ", "firmware-clock"),
    ("adkos: secure-boot ", "secure-boot"),
];

/// The sections of the summary, in the order they appear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    /// What booted and where: the build, the architecture and the machine.
    Header,
    /// Each check as `ok`, `failed` or `missing`.
    Checks,
    /// The keys of `TOTALS_KEYS`: how many checks ran, how many failed and
    /// the milliseconds since the timer started.
    Totals,
}

impl Section {
    /// The name written between brackets.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Checks => "checks",
            Self::Totals => "totals",
        }
    }

    /// Whether the section may hold `key`. A check is named in lowercase
    /// letters, digits and `-`.
    #[must_use]
    pub fn allows(self, key: &str) -> bool {
        match self {
            Self::Header => HEADER_KEYS.contains(&key),
            Self::Totals => TOTALS_KEYS.contains(&key),
            Self::Checks => {
                !key.is_empty()
                    && key.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            }
        }
    }
}

/// Why a summary refused a section or a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The section comes before one already written, or no section is open.
    OutOfOrder,
    /// The open section does not allow the key.
    Key,
}

/// A summary being written.
#[derive(Debug)]
pub struct Summary {
    text: String,
    section: Option<Section>,
}

impl Default for Summary {
    fn default() -> Self {
        Self::new()
    }
}

impl Summary {
    /// A summary with the first line and the warning.
    #[must_use]
    pub fn new() -> Self {
        let mut text = String::new();
        for line in [FIRST_LINE, WARNING] {
            text.push_str(line);
            text.push('\n');
        }
        Self {
            text,
            section: None,
        }
    }

    /// Opens `section`, which must come after the one open.
    pub fn section(&mut self, section: Section) -> Result<(), Refused> {
        if self.section.is_some_and(|open| open >= section) {
            return Err(Refused::OutOfOrder);
        }
        self.section = Some(section);
        self.text.push('[');
        self.text.push_str(section.name());
        self.text.push_str("]\n");
        Ok(())
    }

    /// Adds `key=value` to the open section, with the value made printable.
    pub fn field(&mut self, key: &str, value: &str) -> Result<(), Refused> {
        let section = self.section.ok_or(Refused::OutOfOrder)?;
        if !section.allows(key) {
            return Err(Refused::Key);
        }
        self.text.push_str(key);
        self.text.push('=');
        self.text.push_str(&printable(value));
        self.text.push('\n');
        Ok(())
    }

    /// The summary so far.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// `value` with each byte outside printable ASCII as `?`, cut at
/// `MAX_VALUE` bytes and without spaces at either end.
fn printable(value: &str) -> String {
    let kept: String = value
        .trim()
        .bytes()
        .take(MAX_VALUE)
        .map(|byte| {
            if byte == b' ' || byte.is_ascii_graphic() {
                char::from(byte)
            } else {
                '?'
            }
        })
        .collect();
    String::from(kept.trim_end())
}

/// The header fields the kernel's own lines in `log` give, the first line of
/// each, in the order of `FROM_LOG`. Lines that programs wrote are never
/// read, since they start with `adkos: process`.
#[must_use]
pub fn header_from_log(log: &[u8]) -> Vec<(&'static str, String)> {
    let lines: Vec<&str> = log
        .split(|&byte| byte == b'\n')
        .filter_map(|line| core::str::from_utf8(line).ok())
        .collect();
    FROM_LOG
        .iter()
        .filter_map(|&(prefix, key)| {
            let value = lines.iter().find_map(|line| line.strip_prefix(prefix))?;
            Some((key, String::from(value)))
        })
        .collect()
}

/// A report read back: its summary, section by section, and its log.
#[derive(Debug, PartialEq, Eq)]
pub struct Parsed<'a> {
    /// Each section's name and its fields in order.
    pub sections: Vec<(&'a str, Vec<(&'a str, &'a str)>)>,
    /// What follows the `[log]` line, empty without one.
    pub log: &'a str,
}

/// Reads `text` as a report, or `None` if it does not start with
/// `FIRST_LINE`. Lines of the summary that are neither a section nor a
/// field are skipped.
#[must_use]
pub fn parse(text: &str) -> Option<Parsed<'_>> {
    let rest = text.strip_prefix(FIRST_LINE)?.strip_prefix('\n')?;
    let (summary, log) = split_at_log(rest);
    let mut sections: Vec<(&str, Vec<(&str, &str)>)> = Vec::new();
    for line in summary.lines() {
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            sections.push((name, Vec::new()));
        } else if let (Some((_, fields)), Some(field)) = (sections.last_mut(), line.split_once('='))
        {
            fields.push(field);
        }
    }
    Some(Parsed { sections, log })
}

/// `rest` cut at its `[log]` line: what comes before it, and what after.
fn split_at_log(rest: &str) -> (&str, &str) {
    if let Some(log) = rest.strip_prefix("[log]\n") {
        return ("", log);
    }
    match rest.split_once("\n[log]\n") {
        Some((summary, log)) => (summary, log),
        None => (rest.strip_suffix("\n[log]").unwrap_or(rest), ""),
    }
}
