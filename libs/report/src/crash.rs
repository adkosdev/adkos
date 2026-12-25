//! What the log says of the driver test mode crashed on purpose: whether
//! the kernel killed it once and started it again, and whether another
//! process was killed meanwhile.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::format;
use alloc::string::String;

use crate::evidence;

/// The outcome in the report saved just before the crash.
pub const CRASH_FOLLOWS: &str =
    "untested: saved before xhci is crashed; a later report says how it went";
/// The outcome when the report before the crash could not be saved, so the
/// driver was left running.
pub const NOT_SAVED: &str = "untested: xhci not crashed, as the report could not be saved";
/// The outcome when the boot log is nearly full, so that the crash could
/// not be followed in it.
pub const LOG_FULL: &str = "untested: xhci not crashed, as the boot log is nearly full";
/// The outcome when no driver could be crashed: a driver whose DMA no IOMMU
/// was seen to block could write to memory freed while it is down.
pub const NOT_CRASHED: &str =
    "untested: no uncrashed xhci with a reports zone and its stray DMA blocked";

/// The process id of the `index`th `xhci` driver the kernel started, when
/// its IOMMU was seen to block its stray DMA, so that crashing it is safe,
/// and it has not crashed on its own before.
#[must_use]
pub fn crashable(log: &str, index: usize) -> Option<&str> {
    let (process, said) = evidence::started(log)
        .filter(|(kind, _)| *kind == "xhci")
        .nth(index)
        .and_then(|(kind, process)| Some((process, crate::said_by(process, kind)?)))?;
    let restarted = restart_line(process);
    let crashed = log.lines().any(|line| line.starts_with(&restarted));
    (!crashed && evidence::blocked_dma(log, &said) == Some("yes")).then_some(process)
}

/// Whether `after`, the log from just before the crash on, has the kernel starting
/// `xhci` as `process` again and then the driver saying whether it serves a
/// reports zone, the last it says as it starts.
#[must_use]
pub fn came_back(after: &str, process: &str) -> bool {
    let restarted = restart_line(process);
    let zone = ["reports zone ", "found no reports zone"]
        .map(|said| format!("adkos: process {process} says xhci {said}"));
    after
        .lines()
        .skip_while(|line| !line.starts_with(&restarted))
        .any(|line| zone.iter().any(|said| line.starts_with(said)))
}

/// How the kernel's line that it started `process` again begins.
fn restart_line(process: &str) -> String {
    format!("adkos: process {process} restarted ")
}

/// How the crash of `xhci` as `process` went, from `after`, the log from
/// the crash on, and whether its stick gave the report saved before the
/// crash (`read_again`). A process that ends on its own meanwhile, as the
/// disk drivers do after their proof, is no failure.
#[must_use]
pub fn crash(after: &str, process: &str, read_again: bool) -> String {
    let crashes = after.lines().filter(|line| killed(line) == Some(process));
    let others = |line| killed(line).is_some_and(|other| other != process);
    String::from(match crashes.count() {
        0 => "untested: the log shows no crash of xhci",
        1 if !came_back(after, process) => "failed: xhci did not come back from a crash",
        1 if !read_again => "failed: xhci came back from a crash without its stick",
        1 if after.lines().any(others) => {
            "failed: another process was killed while xhci came back from a crash"
        }
        1 => "attack: xhci crashed and came back, its stick read again, nothing else killed",
        _ => "failed: xhci crashed again while it came back from a crash",
    })
}

/// The process that the kernel's `line` says it killed.
fn killed(line: &str) -> Option<&str> {
    let (process, how) = line.strip_prefix("adkos: process ")?.split_once(' ')?;
    how.starts_with("killed ").then_some(process)
}
