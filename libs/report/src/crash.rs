//! What the log says of the driver test mode crashed on purpose: whether
//! the kernel killed it and started it again, and whether anything else
//! stopped meanwhile.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::format;
use alloc::string::String;

use crate::evidence;

/// The outcome in the report saved just before the crash.
pub const CRASH_FOLLOWS: &str =
    "untested: saved before xhci is crashed; a later report says how it went";
/// The outcome when no driver could be crashed: a driver whose DMA no IOMMU
/// was seen to block could write to memory freed while it is down.
pub const NOT_CRASHED: &str = "untested: no xhci with a reports zone and its stray DMA blocked";

/// The process id of the `index`th `xhci` driver the kernel started, when
/// its IOMMU was seen to block its stray DMA, so that crashing it is safe.
#[must_use]
pub fn crashable(log: &str, index: usize) -> Option<&str> {
    let (process, said) = evidence::started(log)
        .filter(|(kind, _)| *kind == "xhci")
        .nth(index)
        .and_then(|(kind, process)| Some((process, crate::said_by(process, kind)?)))?;
    (evidence::blocked_dma(log, &said) == Some("yes")).then_some(process)
}

/// Whether `after`, the log from the crash on, has the kernel starting
/// `xhci` as `process` again and then the driver serving its reports zone.
#[must_use]
pub fn came_back(after: &str, process: &str) -> bool {
    let restarted = format!("adkos: process {process} restarted ");
    let serves = format!("adkos: process {process} says xhci reports zone ");
    after
        .lines()
        .skip_while(|line| !line.starts_with(&restarted))
        .any(|line| line.starts_with(&serves))
}

/// How the crash of `xhci` as `process` went, from `after`, the log from
/// the crash on, and whether its stick gave the report saved before the
/// crash (`read_again`).
#[must_use]
pub fn crash(after: &str, process: &str, read_again: bool) -> String {
    let killed = |line| ended(line) == Some((process, "killed"));
    let others = |line| ended(line).is_some_and(|(other, _)| other != process);
    String::from(if !after.lines().any(killed) {
        "untested: the log shows no crash of xhci"
    } else if !came_back(after, process) {
        "failed: xhci did not come back from a crash"
    } else if !read_again {
        "failed: xhci came back from a crash without its stick"
    } else if after.lines().any(others) {
        "failed: another process ended while xhci came back from a crash"
    } else {
        "attack: xhci crashed and came back, its stick read again, nothing else ended"
    })
}

/// The process whose end the kernel's `line` tells, and how it ended.
fn ended(line: &str) -> Option<(&str, &str)> {
    let mut words = line.strip_prefix("adkos: process ")?.split(' ');
    let (process, how) = (words.next()?, words.next()?);
    ["killed", "exited"]
        .contains(&how)
        .then_some((process, how))
}
