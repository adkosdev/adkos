//! Started by the `selftest` boot option once every check has run: reads the
//! boot log, shows each check it reports as `ok` or `FAIL`, on the screen and
//! the console, then each expected check that is missing as a failure, and a
//! summary. Its argument is the shell's process id in the low 32 bits and
//! the number of its reports channels, one per USB controller, above them.
//! Once the log has gone quiet it adds the log, without the shell's lines
//! and with network addresses scrubbed, as a report to the reports zone of
//! the USB stick on the first controller that has one, and says whether it
//! did. Then it tells the shell, which waits for it in test mode.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;

use adkos_user::block::{Client, Disk};
use adkos_user::checks::{self, EXPECTED};
use adkos_user::report::{self, Fault};
use adkos_user::{Error, MAX_MESSAGE, clock, read_record, screen, send, sleep, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const LOG: u64 = 1;
const DONE: u64 = 2;
/// The first reports channel; the screen's comes after the last.
const REPORTS: u64 = 3;
/// How long the log must stay unchanged before the report is saved.
const QUIET: u64 = 3000;
/// The longest the report waits for the log to go quiet.
const MOST: u64 = 60_000;
/// The parts of a boot log line that mark it as one `show_devices` shows.
const DEVICE_LINES: [&str; 5] = [
    "adkos: iommu",
    "adkos: dma",
    "adkos: pci groups",
    "adkos: drivers started",
    "says xhci",
];
/// The most lines `show_devices` shows, so they fit on the screen.
const MAX_DEVICE_LINES: usize = 30;
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const PLAIN: &str = "\x1b[0m";

struct Tally {
    checks: u64,
    failed: u64,
    screen: u64,
}

fn main(argument: u64) -> u64 {
    let shell = argument & u64::from(u32::MAX);
    let reports = REPORTS..REPORTS.saturating_add(argument >> 32);
    let screen = reports.end;
    let mut tally = Tally {
        checks: 0,
        failed: 0,
        screen,
    };
    let log = read_all().unwrap_or_else(|_| {
        tally.add("log", false);
        Vec::new()
    });
    let mut seen = Vec::new();
    for line in log.split(|&byte| byte == b'\n') {
        let found = core::str::from_utf8(line).ok().and_then(checks::parse);
        if let Some(check) = found {
            tally.add(check.name, check.passed);
            seen.push(check.name);
        }
    }
    for missing in EXPECTED.iter().filter(|name| !seen.contains(name)) {
        tally.add(&format!("{missing} missing"), false);
    }
    show(screen, &format!("selftest time ms={}", clock()));
    show(
        screen,
        &format!(
            "selftest done checks={} failed={}",
            tally.checks, tally.failed
        ),
    );
    show(screen, "saving the report");
    let saved = match save(shell, reports) {
        Ok(()) => "report saved",
        Err(Saving::NoStick) => "report not saved: no stick with a reports zone",
        Err(Saving::Report(Fault::Full)) => "report not saved: the reports zone is full",
        Err(Saving::Report(Fault::TooLong)) => "report not saved: the log is too long",
        Err(Saving::Report(Fault::Disk)) => "report not saved: the stick failed",
        Err(Saving::Log) => "report not saved: the log could not be read",
    };
    show(screen, saved);
    if saved != "report saved" {
        show_devices(screen);
    }
    let _ = send(DONE, b"done", None);
    0
}

/// Why the report was not saved.
enum Saving {
    NoStick,
    Log,
    Report(Fault),
}

/// Adds the boot log, once it stops growing, to the reports zone served on
/// the first of the `reports` channels whose controller has a stick with one.
/// The shell's lines are left out, since they can hold what its user was
/// shown, such as a recovery key, and network addresses are scrubbed.
fn save(shell: u64, mut reports: core::ops::Range<u64>) -> Result<(), Saving> {
    let log = report::leave_out(&quiet_log().map_err(|_| Saving::Log)?, shell);
    let log = report::scrub(&log);
    let mut stick = reports.find_map(stick).ok_or(Saving::NoStick)?;
    report::append(&mut stick, &log).map_err(Saving::Report)
}

/// The reports zone served on `channel`, unless its driver found none.
fn stick(channel: u64) -> Option<Stick> {
    let client = Client::open(channel).ok()?;
    let sectors = client.sectors()?;
    Some(Stick { client, sectors })
}

/// The boot log once it has not changed for `QUIET` milliseconds, or after
/// `MOST` milliseconds.
fn quiet_log() -> Result<Vec<u8>, Error> {
    let until = clock().saturating_add(MOST);
    let mut log = read_all()?;
    while clock() < until {
        sleep(QUIET);
        let now = read_all()?;
        if now.len() == log.len() {
            return Ok(now);
        }
        log = now;
    }
    Ok(log)
}

/// The reports zone, served by the USB driver.
struct Stick {
    client: Client,
    sectors: u64,
}

impl Disk for Stick {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        if self.client.transfer(write, sector, data) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.client.flush() {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }
}

/// The whole boot log.
fn read_all() -> Result<Vec<u8>, Error> {
    let (mut log, mut chunk) = (Vec::new(), [0; MAX_MESSAGE]);
    loop {
        let read = read_record(LOG, log.len() as u64, &mut chunk)?;
        if read == 0 {
            return Ok(log);
        }
        log.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
}

impl Tally {
    fn add(&mut self, name: &str, passed: bool) {
        self.checks = self.checks.saturating_add(1);
        let (verdict, color) = if passed {
            ("ok  ", GREEN)
        } else {
            self.failed = self.failed.saturating_add(1);
            ("FAIL", RED)
        };
        let _ = write(CONSOLE, format!("{verdict} {name}").as_bytes());
        let shown = format!("{color}{verdict}{PLAIN} {name}\n");
        let _ = screen::text(self.screen, shown.as_bytes());
    }
}

/// The boot log lines that tell how the USB controllers and the IOMMU fared,
/// shown on the screen when the report could not be saved, since then the
/// screen is the only place to read them without a serial cable.
fn show_devices(screen: u64) {
    let log = read_all().unwrap_or_default();
    let lines = log
        .split(|&byte| byte == b'\n')
        .filter_map(|line| core::str::from_utf8(line).ok())
        .filter(|line| DEVICE_LINES.iter().any(|start| line.contains(start)))
        .take(MAX_DEVICE_LINES);
    for line in lines {
        let _ = screen::text(screen, format!("{line}\n").as_bytes());
    }
}

fn show(screen: u64, line: &str) {
    let _ = write(CONSOLE, line.as_bytes());
    let _ = screen::text(screen, format!("{line}\n").as_bytes());
}
