//! The text of a test mode report, format `adkos-report-text 1`.
//!
//! A report starts with `FIRST_LINE` and `WARNING`, then a summary in
//! sections, each a `[name]` line followed by `key=value` lines, in the order
//! of [`Section`], and ends with the `[log]` line and the boot log. A section
//! holds only the keys it allows, and a value only printable ASCII, so the
//! summary carries nothing that was not chosen for it. Keys are only ever
//! added; removing one or changing its meaning makes a new format.
//!
//! Attack: none, formats the test-mode report; its parser runs only in `cargo
//! xtask report`, on reports a developer chose

#![no_std]
#![forbid(unsafe_code)]

#[expect(
    unused_imports,
    reason = "`vec!` is for cargo-mutants, which replaces a body that returns a `Vec` with one"
)]
#[macro_use]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

mod boots;
mod cpu;
mod crash;
mod devices;
mod display;
mod evidence;
pub mod records;
mod spread;
#[cfg(test)]
mod tests;
mod timing;
mod tpm;
mod usb;
mod verdict;

pub use boots::{BOOTS_KEYS, MOST_BOOTS, RESTART, Run, boots, boots_in_log, shell_ready};
pub use cpu::{CPU_KEYS, cpu};
pub use crash::{
    CRASH_FOLLOWS, LOG_FULL, NOT_CRASHED, NOT_SAVED, SERVICE_LOST, came_back, crash, crashable,
};
pub use devices::{Device, Support, devices, kind};
pub use display::{DISPLAY_KEYS, display};
pub use evidence::{NOT_FORGED, PROOF_KEYS, interrupts, proofs, remaps_interrupts};
pub use spread::{MOST_SHOWN, NEAR_PERCENT, REPETITIONS, SLOW_TIMES, Spread};
pub use timing::{MEMORY_KEYS, TIMING_KEYS, dma_map, memory, round_trips, timing, wakes};
pub use tpm::{TPM_KEYS, lists_no_tpm, tpm_interface, tpm_place};
pub use usb::usb;
pub use verdict::{VERDICT_KEYS, verdict};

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
pub const HEADER_KEYS: &[&str] = &[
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
pub const TOTALS_KEYS: &[&str] = &["checks", "failed", "time-ms"];

/// The header keys the kernel's own log lines give, after these prefixes.
const FROM_LOG: &[(&str, &str)] = &[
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
    /// The keys of `BOOTS_KEYS`: how the boots of a run went so far, with the
    /// `loop=` option.
    Boots,
    /// The keys of `VERDICT_KEYS`: whether the machine meets the minimums
    /// of the `strict`, `no-iommu` and `unproven-tpm` install modes, and how
    /// to fix each one it misses.
    Verdict,
    /// The keys of `PROOF_KEYS`: how each guarantee was checked on this
    /// boot, by an attack, a computation, only a reading, or not at all.
    Proofs,
    /// The keys of `CPU_KEYS`: the processor's vendor, model, microcode and
    /// what it offers.
    Cpu,
    /// The keys of `TIMING_KEYS`: the clock, the timer's rate, the TSC's
    /// rate with who reported and measured it, how long
    /// each boot stage took and what `selftest` measures with the cycle
    /// counter.
    Timing,
    /// The keys of `MEMORY_KEYS`: the usable memory, what the base uses and
    /// whether it corrects errors.
    Memory,
    /// The keys of `TPM_KEYS`: the TPM's interface, place, maker, firmware, lockout
    /// counter, PCR banks, which endorsement key certificate slots hold
    /// something and whether the P-256 one chains to a manufacturer.
    Tpm,
    /// Each PCI function by its address: its ids, class, kind and driver.
    Devices,
    /// Each USB controller, by its PCI address, and each device on its
    /// ports, by the address, `/` and the port, with what its driver said.
    Usb,
    /// The keys of `DISPLAY_KEYS`: the screen's mode, format, text grid and
    /// scale, and how long drawing on it took.
    Display,
    /// Each PCI function no driver took, by its address, with what the base
    /// offers for its kind.
    Missing,
}

impl Section {
    /// The name written between brackets.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Checks => "checks",
            Self::Totals => "totals",
            Self::Boots => "boots",
            Self::Verdict => "verdict",
            Self::Proofs => "proofs",
            Self::Cpu => "cpu",
            Self::Timing => "timing",
            Self::Memory => "memory",
            Self::Tpm => "tpm",
            Self::Devices => "devices",
            Self::Usb => "usb",
            Self::Display => "display",
            Self::Missing => "missing",
        }
    }

    /// Whether the section may hold `key`. A check is named in lowercase
    /// letters, digits and `-`, a device by its PCI address, as `00:1f.3`, and
    /// a USB device by its controller's address and its port, as `00:14.0/2.1`.
    #[must_use]
    pub fn allows(self, key: &str) -> bool {
        match self {
            Self::Header => HEADER_KEYS.contains(&key),
            Self::Totals => TOTALS_KEYS.contains(&key),
            Self::Boots => BOOTS_KEYS.contains(&key),
            Self::Verdict => VERDICT_KEYS.contains(&key),
            Self::Proofs => PROOF_KEYS.contains(&key),
            Self::Cpu => CPU_KEYS.contains(&key),
            Self::Timing => TIMING_KEYS.contains(&key),
            Self::Memory => MEMORY_KEYS.contains(&key),
            Self::Tpm => TPM_KEYS.contains(&key),
            Self::Devices | Self::Missing => devices::is_address(key),
            Self::Usb => usb::is_usb_key(key),
            Self::Display => DISPLAY_KEYS.contains(&key),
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

/// The prefix the kernel gives each line that process `process` writes,
/// followed by `service` and a space: `adkos: process <id> says <service> `,
/// or `None` when `process` is not a number.
fn said_by(process: &str, service: &str) -> Option<String> {
    let digits = !process.is_empty() && process.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| alloc::format!("adkos: process {process} says {service} "))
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

/// The summary after the last `BEGIN` mark in a serial console log, up to
/// the `END` mark that follows it, as report text, or `None` without both.
/// Only the lines with the prefix of the `BEGIN` line, such as
/// `adkos: process 19 says `, the one the kernel gives a program's line, are
/// read, and each without it, so other programs' and the kernel's lines in
/// between are left out. A program that prints both marks after `selftest`
/// is still read instead of it.
#[must_use]
pub fn from_console(log: &str) -> Option<String> {
    let lines: Vec<&str> = log.lines().collect();
    let begin = lines.iter().rposition(|line| line.ends_with(BEGIN))?;
    let prefix = lines.get(begin)?.strip_suffix(BEGIN)?;
    let mut text = String::new();
    for body in lines
        .get(begin..)?
        .iter()
        .skip(1)
        .filter_map(|line| line.strip_prefix(prefix))
    {
        if body == END {
            return Some(text);
        }
        text.push_str(body);
        text.push('\n');
    }
    None
}

/// A difference between two summaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change<'a> {
    pub section: &'a str,
    pub key: &'a str,
    /// The value in the first summary, `None` if it lacks the key.
    pub before: Option<&'a str>,
    /// The value in the second summary, `None` if it lacks the key.
    pub after: Option<&'a str>,
}

/// How much longer a time may get before a change counts as worse, in
/// percent of the time before.
pub const SLOWER_PERCENT: u64 = 25;

impl Change<'_> {
    /// Whether the change is a regression: a check that was `ok` and no
    /// longer is, an install mode the verdict no longer allows, a guarantee
    /// a boot proved that a later one left untested, one that newly failed, more failed
    /// checks, more boots of a run that failed or were never ready, or a time in milliseconds (a key
    /// ending in `-ms`) or the memory the base uses (`base-used-kib`) more
    /// than `SLOWER_PERCENT` larger. How a time spread is only shown.
    #[must_use]
    pub fn is_worse(&self) -> bool {
        let number = |value: Option<&str>| value.and_then(|value| value.parse::<u64>().ok());
        match (self.section, number(self.before), number(self.after)) {
            ("checks", _, _) => self.before == Some("ok") && self.after != Some("ok"),
            ("verdict", _, _) if self.key == "dma-refused" => self.before.is_none(),
            ("verdict", _, _) => self.before == Some("yes") && self.after == Some("no"),
            ("proofs", _, _) => self.after.is_some() && shown(self.after) < shown(self.before),
            ("totals", Some(before), Some(after)) if self.key == "failed" => after > before,
            ("boots", Some(before), Some(after)) if ["failed", "not-ready"].contains(&self.key) => {
                after > before
            }
            (_, Some(before), Some(after))
                if self.key.ends_with("-ms") || self.key == "base-used-kib" =>
            {
                // In `u128`, which neither product can overflow.
                u128::from(after).saturating_mul(100)
                    > u128::from(before).saturating_mul(u128::from(100 + SLOWER_PERCENT))
            }
            _ => false,
        }
    }
}

/// How much a proof's `value` shows: least a guarantee that failed, then one
/// that is untested or missing, then one that was checked.
fn shown(value: Option<&str>) -> u8 {
    match value {
        Some(value) if value.starts_with("failed") => 0,
        Some(value) if !value.starts_with("untested") => 2,
        _ => 1,
    }
}

/// Every key whose value differs between the summaries `before` and
/// `after`, or that only one has: those of `before` in its order, then
/// those only `after` has. A key that appears more than once in a section
/// is paired by its repetition: the second with the second.
#[must_use]
pub fn compare<'a>(before: &Parsed<'a>, after: &Parsed<'a>) -> Vec<Change<'a>> {
    let (first, second) = (fields(before), fields(after));
    let mut changes: Vec<Change<'a>> = first
        .iter()
        .map(|field| Change {
            section: field.section,
            key: field.key,
            before: Some(field.value),
            after: field.value_in(&second),
        })
        .filter(|change| change.before != change.after)
        .collect();
    changes.extend(
        second
            .iter()
            .filter(|field| field.value_in(&first).is_none())
            .map(|field| Change {
                section: field.section,
                key: field.key,
                before: None,
                after: Some(field.value),
            }),
    );
    changes
}

/// A field of a summary.
struct Field<'a> {
    section: &'a str,
    key: &'a str,
    /// How many times the key came before it in the section.
    repetition: usize,
    value: &'a str,
}

impl<'a> Field<'a> {
    /// The value of the same key and repetition in `list`, if it has one.
    fn value_in(&self, list: &[Field<'a>]) -> Option<&'a str> {
        list.iter()
            .find(|other| {
                (other.section, other.key, other.repetition)
                    == (self.section, self.key, self.repetition)
            })
            .map(|other| other.value)
    }
}

/// Every field of `parsed`, in order.
fn fields<'a>(parsed: &Parsed<'a>) -> Vec<Field<'a>> {
    let mut list: Vec<Field<'a>> = Vec::new();
    for (section, fields) in &parsed.sections {
        for &(key, value) in fields {
            let repetition = list
                .iter()
                .filter(|field| field.section == *section && field.key == key)
                .count();
            list.push(Field {
                section,
                key,
                repetition,
                value,
            });
        }
    }
    list
}
