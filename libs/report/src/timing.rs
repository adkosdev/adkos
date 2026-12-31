//! How long the boot stages took and how memory is spent, from the
//! kernel's own lines in a boot log. Of the lines programs wrote, which
//! start with `adkos: process <id> says`, only these are read: `ping`'s and
//! `pong`'s, by the fixed process ids the kernel's user-mode check gives them, how late a program woke, by the one its `wakes` check gives it, and what a page of DMA memory cost a driver, by the process id the
//! kernel says it started the driver as.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::{REPETITIONS, Spread, evidence};

/// The keys of the timing section: the kernel's clock and stages, then
/// what the kernel, `ping`, a disk driver and `selftest` measure with the CPU's cycle
/// counter.
pub const TIMING_KEYS: &[&str] = &[
    "clock",
    "timer-hz",
    "tsc-hz",
    "tsc-source",
    "tsc-reported",
    "tsc-measured",
    "tsc-difference-ppm",
    "firmware-ms",
    "loader-to-kernel-ms",
    "loader-to-hardware-ms",
    "loader-to-drivers-ms",
    "threads-ms",
    "user-mode-ms",
    "stress-ms",
    "drivers-ms",
    "ibpb-cycles",
    "verw-cycles",
    "cr3-cycles",
    "bhi-cycles",
    "user-mode-calls",
    "user-mode-lock-wait",
    "user-mode-lock-hold",
    "stress-lock-wait",
    "stress-lock-hold",
    "cycles-per-us",
    "syscall-ns",
    "old-syscall-ns",
    "new-syscall-ns",
    "old-ipc-rtt-ns",
    "new-ipc-rtt-ns",
    "unlock-ns",
    "disk-password-us",
    "tpm-answer-ns",
    "tpm-counter-ns",
    "memory-map-ns",
    "dma-map-cycles",
    "xhci-restart-ms",
    "xhci-restarts-ms",
    "service-restart-ns",
    "xts-4k-ns",
    "ipc-rtt-ns",
    "ipc-busy-rtt-ns",
    "ipc-ping-entries",
    "ipc-pong-entries",
    "user-mode-allocations",
    "stress-allocations",
    "user-mode-wake-here",
    "user-mode-wake-elsewhere",
    "stress-wake-here",
    "stress-wake-elsewhere",
    "wakes-ms",
    "busy-wake-ns",
    "busy-wake-slowest-ns",
    "busy-wake-tries",
];

/// How a `selftest` boot's log starts the line on which `ping`, process 5,
/// gives the spread of its timed round trips to `pong` and its kernel
/// entries for each; 5 is the kernel's `PING`, and the kernel's prefix
/// keeps any other program from starting a line with it.
const ROUND_TRIPS: &str = "adkos: process 5 says ping rtt-ns=";
/// How the log starts the line on which `pong`, process 6, the kernel's
/// `PONG`, gives its kernel entries for each ping it answered.
const PONG_ENTRIES: &str = "adkos: process 6 says pong entries=";

/// How the log starts the line on which the program of the kernel's `wakes`
/// check that sleeps, process 20, the kernel's `SLEEPER`, says how late it
/// woke while every CPU was busy.
const WAKES: &str = "adkos: process 20 says stress wakes ";

/// The keys of the memory section.
pub const MEMORY_KEYS: &[&str] = &[
    "usable-kib",
    "above-4g-kib",
    "reclaimable-kib",
    "free-kib",
    "base-used-kib",
    "ecc",
    "ecc-modules",
];

/// Each mark of the boot the kernel times from the loader's start, as
/// `adkos: loader to <mark> ms=<n>`, and its key.
const MARKS: &[(&str, &str)] = &[
    ("kernel", "loader-to-kernel-ms"),
    ("hardware", "loader-to-hardware-ms"),
    ("drivers", "loader-to-drivers-ms"),
];

/// Each stage the kernel times, as `adkos: time <stage> ms=<n>`, and its key.
const STAGES: &[(&str, &str)] = &[
    ("threads", "threads-ms"),
    ("user-mode", "user-mode-ms"),
    ("stress", "stress-ms"),
    ("wakes", "wakes-ms"),
    ("drivers", "drivers-ms"),
];

/// The clock the kernel counts time with and its timer's rate, the TSC's
/// rate with who reported and who measured it and how far apart they are, how long
/// the firmware took, how many
/// milliseconds after the loader's start the boot reached each mark, how many
/// milliseconds each stage after the timer started took, then, in a
/// `selftest` boot, how many cycles each barrier against speculation takes
/// and how many system calls the user-mode check made and how the cycles
/// each waited for and held the process table's lock, the kernel heap
/// allocations each made and the cycles a woken thread waited to run, on
/// the CPU that woke it or on another, spread, in that check and in the
/// stress check,
/// from the first of the kernel's lines that give them.
#[must_use]
pub fn timing(log: &str) -> Vec<(&'static str, String)> {
    let hardware = line_after(log, "adkos: cpus=").unwrap_or_default();
    let mut fields = words(hardware, &[("clock=", "clock"), ("timer=", "timer-hz")]);
    let counter = line_after(log, "adkos: tsc ").unwrap_or_default();
    fields.extend(words(
        counter,
        &[
            ("hz=", "tsc-hz"),
            ("source=", "tsc-source"),
            ("reported=", "tsc-reported"),
            ("measured=", "tsc-measured"),
            ("difference-ppm=", "tsc-difference-ppm"),
        ],
    ));
    if let Some(ms) = line_after(log, "adkos: firmware ms=") {
        fields.push(("firmware-ms", String::from(ms)));
    }
    for (mark, key) in MARKS {
        if let Some(ms) = line_after(log, &format!("adkos: loader to {mark} ms=")) {
            fields.push((key, String::from(ms)));
        }
    }
    for (stage, key) in STAGES {
        if let Some(ms) = line_after(log, &format!("adkos: time {stage} ms=")) {
            fields.push((key, String::from(ms)));
        }
    }
    let barriers = line_after(log, "adkos: barrier cycles ").unwrap_or_default();
    fields.extend(words(
        barriers,
        &[
            ("ibpb=", "ibpb-cycles"),
            ("verw=", "verw-cycles"),
            ("cr3=", "cr3-cycles"),
            ("bhi=", "bhi-cycles"),
        ],
    ));
    let user_mode = line_after(log, "adkos: lock cycles user-mode ").unwrap_or_default();
    fields.extend(words(
        user_mode,
        &[
            ("calls=", "user-mode-calls"),
            ("wait=", "user-mode-lock-wait"),
            ("hold=", "user-mode-lock-hold"),
            ("allocations=", "user-mode-allocations"),
            ("wake-here=", "user-mode-wake-here"),
            ("wake-elsewhere=", "user-mode-wake-elsewhere"),
        ],
    ));
    let stress = line_after(log, "adkos: lock cycles stress ").unwrap_or_default();
    fields.extend(words(
        stress,
        &[
            ("wait=", "stress-lock-wait"),
            ("hold=", "stress-lock-hold"),
            ("allocations=", "stress-allocations"),
            ("wake-here=", "stress-wake-here"),
            ("wake-elsewhere=", "stress-wake-elsewhere"),
        ],
    ));
    fields
}

/// The spread of `ping`'s timed round trips to `pong` through a
/// channel, in nanoseconds, and how many times each side entered the
/// kernel for a round trip on average, as `ping` and `pong` give them.
#[must_use]
pub fn round_trips(log: &str) -> Vec<(&'static str, String)> {
    let mut fields = Vec::new();
    if let Some(line) = line_after(log, ROUND_TRIPS) {
        let times = line.split(' ').next().unwrap_or_default();
        fields.push(("ipc-rtt-ns", String::from(times)));
        fields.extend(words(
            line,
            &[
                ("busy-rtt-ns=", "ipc-busy-rtt-ns"),
                ("old-rtt-ns=", "old-ipc-rtt-ns"),
                ("new-rtt-ns=", "new-ipc-rtt-ns"),
                ("entries=", "ipc-ping-entries"),
            ],
        ));
    }
    let pong =
        line_after(log, PONG_ENTRIES).map(|entries| ("ipc-pong-entries", String::from(entries)));
    fields.extend(pong);
    fields
}

/// How late a program woke from its sleep while every CPU was busy, in
/// nanoseconds: the spread, the slowest of all and how many there were.
#[must_use]
pub fn wakes(log: &str) -> Vec<(&'static str, String)> {
    words(
        line_after(log, WAKES).unwrap_or_default(),
        &[
            ("late-ns=", "busy-wake-ns"),
            ("slowest-ns=", "busy-wake-slowest-ns"),
            ("tries=", "busy-wake-tries"),
        ],
    )
}

/// The spread of the cycles the kernel took to give a driver one page its
/// device may use, as the first driver that timed it says; `none`
/// when none did.
#[must_use]
pub fn dma_map(log: &str) -> (&'static str, String) {
    let said = evidence::said(log, "dma ");
    let spread = said.into_iter().find_map(|line| {
        let cycles = word(line, "map-cycles=")?;
        let mut cycles: Vec<u64> = cycles
            .split(',')
            .map(|taken| taken.parse().ok())
            .collect::<Option<_>>()?;
        (cycles.len() == REPETITIONS).then(|| Spread::of(&mut cycles))?
    });
    let shown = spread.map_or_else(|| String::from("none"), |spread| format!("{spread}"));
    ("dma-map-cycles", shown)
}

/// In KiB: the usable memory, the part of it at or above 4 GiB, the memory
/// the firmware gives back after boot, the memory still free before the
/// drivers start, and `base-used-kib`, the usable memory less the free: the
/// frames the kernel took for its heap and tables, those the boot checks
/// left in use, the frame map and the first MiB, which is never handed out.
/// Then how the firmware says the memory corrects errors, and how many of its
/// modules have the bits for it.
#[must_use]
pub fn memory(log: &str) -> Vec<(&'static str, String)> {
    let summary = log
        .lines()
        .find(|line| line.starts_with("adkos: memory usable="))
        .unwrap_or_default();
    let mut fields = words(
        summary,
        &[
            ("usable=", "usable-kib"),
            ("above-4g=", "above-4g-kib"),
            ("reclaimable=", "reclaimable-kib"),
        ],
    );
    let free = line_after(log, "adkos: memory free=").and_then(|rest| rest.split(' ').next());
    fields.extend(free.map(|free| ("free-kib", String::from(free))));
    let number = |text: Option<&str>| text?.parse::<u64>().ok();
    if let (Some(usable), Some(free)) = (number(word(summary, "usable=")), number(free)) {
        fields.push(("base-used-kib", format!("{}", usable.saturating_sub(free))));
    }
    let correction = line_after(log, "adkos: ecc ").unwrap_or_default();
    fields.extend(words(correction, &[("array=", "ecc")]));
    if let (Some(wider), Some(modules)) = (word(correction, "wider="), word(correction, "modules="))
    {
        fields.push(("ecc-modules", format!("{wider}/{modules}")));
    }
    fields
}

/// The rest of the first line of `log` that starts with `start`.
fn line_after<'a>(log: &'a str, start: &str) -> Option<&'a str> {
    log.lines().find_map(|line| line.strip_prefix(start))
}

/// Each key whose `name` starts a word of `line`, with the rest of the word.
fn words(line: &str, names: &[(&str, &'static str)]) -> Vec<(&'static str, String)> {
    names
        .iter()
        .filter_map(|&(name, key)| Some((key, String::from(word(line, name)?))))
        .collect()
}

/// The rest of the first word of `line` that starts with `name`.
fn word<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split(' ').find_map(|word| word.strip_prefix(name))
}
