//! Started by the `selftest` boot option once every check has run: reads the
//! boot log, shows each check it reports as `ok` or `FAIL`, on the screen and
//! the console, then each expected check that is missing as a failure, and a
//! summary. Its argument is the shell's process id. Once the log has gone
//! quiet it adds the log, without the shell's lines and with network
//! addresses scrubbed, as a report to
//! the reports zone of the USB stick, if there is one, and says whether it
//! did. When it did not, it shows the USB driver's last lines instead.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_user::block::{Client, Disk};
use adkos_user::checks::{self, EXPECTED};
use adkos_user::report::{self, Fault};
use adkos_user::{Error, MAX_MESSAGE, clock, read_record, screen, sleep, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const LOG: u64 = 1;
const REPORTS: u64 = 2;
const SCREEN: u64 = 3;
/// How long the log must stay unchanged before the report is saved.
const QUIET: u64 = 3000;
/// The longest the report waits for the log to go quiet.
const MOST: u64 = 60_000;
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const PLAIN: &str = "\x1b[0m";

#[derive(Default)]
struct Tally {
    checks: u64,
    failed: u64,
}

fn main(shell: u64) -> u64 {
    let mut tally = Tally::default();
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
    show(&format!("selftest time ms={}", clock()));
    show(&format!(
        "selftest done checks={} failed={}",
        tally.checks, tally.failed
    ));
    show("saving the report");
    let saved = save(shell);
    show(match &saved {
        Ok(()) => "report saved",
        Err(Saving::NoStick) => "report not saved: no stick with a reports zone",
        Err(Saving::Report(Fault::Full)) => "report not saved: the reports zone is full",
        Err(Saving::Report(Fault::TooLong)) => "report not saved: the log is too long",
        Err(Saving::Report(Fault::Disk)) => "report not saved: the stick failed",
        Err(Saving::Log) => "report not saved: the log could not be read",
    });
    if saved.is_err() {
        show_usb_lines(shell);
    }
    0
}

/// The most lines of the USB driver shown when the report cannot be saved.
const USB_LINES: usize = 44;

/// Shows the last `USB_LINES` lines the USB driver logged, without the
/// shell's lines and with network addresses scrubbed as in the report, so
/// a machine whose stick or keyboard is not found says why on its screen.
fn show_usb_lines(shell: u64) {
    let Ok(log) = read_all() else {
        return;
    };
    let log = report::scrub(&report::leave_out(&log, shell));
    let lines: Vec<&[u8]> = log
        .split(|&byte| byte == b'\n')
        .filter_map(usb_line)
        .collect();
    let first = lines.len().saturating_sub(USB_LINES);
    for line in lines.iter().skip(first) {
        show(&String::from_utf8_lossy(line));
    }
}

/// What a process wrote on a console line of the log, if it starts with
/// `xhci `, as every line of the USB driver does. Only the kernel's console
/// lines count, since the kernel keeps their text to printable ASCII.
fn usb_line(line: &[u8]) -> Option<&[u8]> {
    if let Some(audit) = line.strip_prefix(b"adkos: audit dma ") {
        return Some(audit);
    }
    let device_line = [
        &b"adkos: pci "[..],
        b"adkos: dma refused",
        b"adkos: registers refused",
        b"adkos: iommu",
        b"adkos: boot path",
    ]
    .iter()
    .any(|prefix| line.starts_with(prefix));
    if device_line && !line.ends_with(b"class=0600") {
        return line.strip_prefix(b"adkos: ");
    }
    let id_and_text = line.strip_prefix(b"adkos: process ")?;
    let digits = id_and_text
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let text = id_and_text.get(digits..)?.strip_prefix(b" says ")?;
    text.starts_with(b"xhci ").then_some(text)
}

/// Why the report was not saved.
enum Saving {
    NoStick,
    Log,
    Report(Fault),
}

/// Adds the boot log to the stick's reports zone once it stops growing.
/// The shell's lines are left out, since they can hold what its user was
/// shown, such as a recovery key, and network addresses are scrubbed.
fn save(shell: u64) -> Result<(), Saving> {
    let log = report::leave_out(&quiet_log().map_err(|_| Saving::Log)?, shell);
    let log = report::scrub(&log);
    let client = Client::open(REPORTS).map_err(|_| Saving::NoStick)?;
    let sectors = client.sectors().ok_or(Saving::NoStick)?;
    report::append(&mut Stick { client, sectors }, &log).map_err(Saving::Report)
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
        let _ = screen::text(SCREEN, shown.as_bytes());
    }
}

fn show(line: &str) {
    let _ = write(CONSOLE, line.as_bytes());
    let _ = screen::text(SCREEN, format!("{line}\n").as_bytes());
}
