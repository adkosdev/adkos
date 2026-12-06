//! Started by the `selftest` boot option: shows each check the boot reports
//! in its log as `ok` or `FAIL`, on the screen and the console, and a
//! summary once the log goes quiet.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;

use adkos_user::checks::{self, Check};
use adkos_user::{MAX_MESSAGE, clock, read_log, screen, sleep, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const LOG: u64 = 1;
const SCREEN: u64 = 2;
/// The boot counts as finished once its log has not grown for this long.
const QUIET_MS: u64 = 5_000;
/// Or after this long, if the log never goes quiet.
const LONGEST_MS: u64 = 120_000;
const POLL_MS: u64 = 250;
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const PLAIN: &str = "\x1b[0m";

#[derive(Default)]
struct Tally {
    checks: u64,
    failed: u64,
}

fn main(_: u64) -> u64 {
    let start = clock();
    let mut quiet_since = start;
    let (mut offset, mut pending) = (0, Vec::new());
    let mut tally = Tally::default();
    while clock().saturating_sub(quiet_since) < QUIET_MS
        && clock().saturating_sub(start) < LONGEST_MS
    {
        let read = read_more(offset, &mut pending);
        if read > 0 {
            offset = offset.saturating_add(read as u64);
            quiet_since = clock();
        }
        while let Some(end) = pending.iter().position(|&byte| byte == b'\n') {
            let line = pending.drain(..=end).collect::<Vec<_>>();
            let line = line.strip_suffix(b"\n").unwrap_or(&line);
            let found = core::str::from_utf8(line).ok().and_then(checks::parse);
            if let Some(check) = found {
                tally.add(check);
            }
        }
        sleep(POLL_MS);
    }
    let summary = format!(
        "selftest done checks={} failed={}",
        tally.checks, tally.failed
    );
    show(&summary);
    0
}

/// Appends what the log gained since `offset` to `pending` and returns how
/// many bytes that was.
fn read_more(offset: u64, pending: &mut Vec<u8>) -> usize {
    let mut chunk = [0; MAX_MESSAGE];
    let mut total = 0_usize;
    while let Ok(read @ 1..) = read_log(LOG, offset.saturating_add(total as u64), &mut chunk) {
        pending.extend_from_slice(chunk.get(..read).unwrap_or_default());
        total = total.saturating_add(read);
    }
    total
}

impl Tally {
    fn add(&mut self, check: Check<'_>) {
        self.checks = self.checks.saturating_add(1);
        let (verdict, color) = if check.passed {
            ("ok  ", GREEN)
        } else {
            self.failed = self.failed.saturating_add(1);
            ("FAIL", RED)
        };
        let _ = write(CONSOLE, format!("{verdict} {}", check.name).as_bytes());
        let shown = format!("{color}{verdict}{PLAIN} {}\n", check.name);
        let _ = screen::text(SCREEN, shown.as_bytes());
    }
}

fn show(line: &str) {
    let _ = write(CONSOLE, line.as_bytes());
    let _ = screen::text(SCREEN, format!("{line}\n").as_bytes());
}
