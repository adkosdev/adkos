//! How long the boot stages took and how memory is spent, from the
//! kernel's own lines in a boot log.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The keys of the timing section.
pub const TIMING_KEYS: [&str; 6] = [
    "clock",
    "timer-hz",
    "threads-ms",
    "user-mode-ms",
    "stress-ms",
    "drivers-ms",
];

/// The keys of the memory section.
pub const MEMORY_KEYS: [&str; 5] = [
    "usable-kib",
    "above-4g-kib",
    "reclaimable-kib",
    "free-kib",
    "base-used-kib",
];

/// The stages the kernel times, after `adkos: time `.
const STAGES: [&str; 4] = ["threads", "user-mode", "stress", "drivers"];

/// The clock the kernel counts time with and its timer's rate, then how
/// many milliseconds each stage after the timer started took, from the
/// first of the kernel's lines that give them.
#[must_use]
pub fn timing(log: &str) -> Vec<(&'static str, String)> {
    let mut fields = Vec::new();
    if let Some(line) = log.lines().find(|line| line.starts_with("adkos: cpus=")) {
        fields.extend(word(line, "clock=").map(|clock| ("clock", String::from(clock))));
        fields.extend(word(line, "timer=").map(|hz| ("timer-hz", String::from(hz))));
    }
    for (stage, key) in STAGES.iter().zip(&TIMING_KEYS[2..]) {
        let prefix = format!("adkos: time {stage} ms=");
        if let Some(ms) = log
            .lines()
            .find_map(|line| line.strip_prefix(prefix.as_str()))
        {
            fields.push((*key, String::from(ms)));
        }
    }
    fields
}

/// The usable memory, the part of it above 4 GiB, the memory the firmware
/// gives back after boot, the memory free once the drivers were started,
/// before they set up their devices, and the difference, what the base uses
/// as it starts: the kernel, its tables and the programs started at boot,
/// all in KiB.
#[must_use]
pub fn memory(log: &str) -> Vec<(&'static str, String)> {
    let mut fields = Vec::new();
    let summary = log
        .lines()
        .find(|line| line.starts_with("adkos: memory usable="));
    if let Some(line) = summary {
        for (name, key) in [
            ("usable=", "usable-kib"),
            ("above-4g=", "above-4g-kib"),
            ("reclaimable=", "reclaimable-kib"),
        ] {
            fields.extend(word(line, name).map(|kib| (key, String::from(kib))));
        }
    }
    let free = log
        .lines()
        .find_map(|line| line.strip_prefix("adkos: memory free="))
        .and_then(|rest| rest.split(' ').next());
    if let Some(free) = free {
        fields.push(("free-kib", String::from(free)));
    }
    let usable = summary.and_then(|line| word(line, "usable="));
    let number = |text: Option<&str>| text?.parse::<u64>().ok();
    if let (Some(usable), Some(free)) = (number(usable), number(free)) {
        fields.push(("base-used-kib", format!("{}", usable.saturating_sub(free))));
    }
    fields
}

/// The value of the word of `line` that starts with `name`.
fn word<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split(' ').find_map(|word| word.strip_prefix(name))
}
