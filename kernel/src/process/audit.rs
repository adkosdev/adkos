//! What the kernel audits about a process. In test mode a line carries the
//! details: the operation, the handle a process named, a count. Outside it
//! a line names only the process and the kind of event, never a number the
//! process chose, and each family of processes (a process and every program
//! it launched, theirs included) gets at most one line every
//! [`QUIET_INTERVAL`] milliseconds, so a program cannot send what it holds
//! out through the serial port a few bytes per line, nor get a fresh
//! allowance by launching a new child.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`
//!
//! Size: at most 30 code lines

use alloc::sync::Arc;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use super::UserAccess;

/// The least time between two lines about one process outside test mode,
/// in milliseconds.
pub const QUIET_INTERVAL: u64 = 1000;

/// The time of a family that was never audited.
const NEVER: u64 = u64::MAX;

/// When a process's family was last audited outside test mode: one mark,
/// shared by the process and every program it launched.
#[derive(Debug)]
pub struct Quiet(Arc<AtomicU64>);

impl Quiet {
    /// The mark of a process that starts a family of its own.
    pub fn new() -> Self {
        Self(Arc::new(AtomicU64::new(NEVER)))
    }

    /// The same mark, for a program this process launches.
    pub fn shared(&self) -> Self {
        Self(Arc::clone(&self.0))
    }

    /// Whether the family may have a line at `now`, which then counts as its
    /// last one.
    fn take(&self, now: u64) -> bool {
        let last = self.0.load(Ordering::Relaxed);
        if last != NEVER && now < last.saturating_add(QUIET_INTERVAL) {
            return false;
        }
        self.0.store(now, Ordering::Relaxed);
        true
    }
}

/// Audits an event of process `id`, whose family's last quiet line `quiet`
/// records: with its `detail` when `testing`, otherwise as its `kind` alone,
/// and not at all if the family was audited less than [`QUIET_INTERVAL`] ago
/// or the process is gone.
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
    if quiet.is_some_and(|quiet| quiet.take(user.clock())) {
        user.audit(format_args!("process {id} {kind}"));
    }
}
