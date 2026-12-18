//! What the kernel audits about a process. In test mode a line carries the
//! details: the operation, the handle a process named, a count. Outside it
//! a line names only the process and the kind of event, never a number the
//! process chose, and each process gets at most one line every
//! [`QUIET_INTERVAL`] milliseconds, so a program cannot send what it holds
//! out through the serial port a few bytes per line.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`
//!
//! Size: at most 30 code lines

use core::cell::Cell;
use core::fmt;

use super::UserAccess;

/// The least time between two lines about one process outside test mode,
/// in milliseconds.
pub const QUIET_INTERVAL: u64 = 1000;

/// When a process was last audited outside test mode.
pub type Quiet = Cell<Option<u64>>;

/// Audits an event of process `id`, whose last quiet line `quiet` records:
/// with its `detail` when `testing`, otherwise as its `kind` alone, and not
/// at all if the process was audited less than [`QUIET_INTERVAL`] ago or is
/// gone.
pub fn audit(
    user: &mut impl UserAccess,
    (id, quiet): (u32, Option<&Quiet>),
    testing: bool,
    kind: &str,
    detail: fmt::Arguments<'_>,
) {
    if testing {
        return user.audit(format_args!("process {id} {detail}"));
    }
    let now = user.clock();
    let recent = |last: u64| now < last.saturating_add(QUIET_INTERVAL);
    if let Some(quiet) = quiet
        && !quiet.get().is_some_and(recent)
    {
        quiet.set(Some(now));
        user.audit(format_args!("process {id} {kind}"));
    }
}
