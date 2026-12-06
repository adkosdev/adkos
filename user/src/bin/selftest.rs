//! Started by the `selftest` boot option once every check has run: reads the
//! boot log, shows each check it reports as `ok` or `FAIL`, on the screen and
//! the console, then each expected check that is missing as a failure, and a
//! summary.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;

use adkos_user::checks::{self, EXPECTED};
use adkos_user::{Error, MAX_MESSAGE, read_log, screen, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const LOG: u64 = 1;
const SCREEN: u64 = 2;
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const PLAIN: &str = "\x1b[0m";

#[derive(Default)]
struct Tally {
    checks: u64,
    failed: u64,
}

fn main(_: u64) -> u64 {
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
    show(&format!(
        "selftest done checks={} failed={}",
        tally.checks, tally.failed
    ));
    0
}

/// The whole boot log.
fn read_all() -> Result<Vec<u8>, Error> {
    let (mut log, mut chunk) = (Vec::new(), [0; MAX_MESSAGE]);
    loop {
        let read = read_log(LOG, log.len() as u64, &mut chunk)?;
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
