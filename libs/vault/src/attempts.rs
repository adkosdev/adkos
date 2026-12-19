//! The wait between wrong password attempts. The count of failures lives on
//! disk with each account; the time of the last one is kept here, for the
//! last [`KEPT`] names that failed.
//!
//! Attack: pending AUD-2, account logic moved to a library with host tests

use alloc::string::String;
use alloc::vec::Vec;

/// Wrong attempts in a row that need no wait; every attempt after them waits.
pub const FREE: u32 = 3;
const FIRST_DELAY: u64 = 1000;
const MAX_DELAY: u64 = 3_600_000;

/// Milliseconds to wait after `failures` wrong attempts in a row: none
/// before [`FREE`], then one second, doubling up to an hour.
#[must_use]
pub fn delay(failures: u32) -> u64 {
    failures
        .checked_sub(FREE)
        .map_or(0, |extra| (FIRST_DELAY << extra.min(12)).min(MAX_DELAY))
}

/// Names whose last wrong attempt is remembered.
pub const KEPT: usize = 8;

/// When each of the last [`KEPT`] names to fail last failed, and the latest
/// time among those dropped to make room, which stands for every name not
/// kept.
#[derive(Debug)]
pub struct Attempts {
    last: Vec<(String, u64)>,
    dropped: u64,
}

impl Attempts {
    /// Starts at `now`, as if every name had just failed: what failed
    /// before is not known.
    #[must_use]
    pub const fn new(now: u64) -> Self {
        Self {
            last: Vec::new(),
            dropped: now,
        }
    }

    /// Whether `name`, after `failures` wrong attempts in a row, must still
    /// wait at `now`.
    #[must_use]
    pub fn waiting(&self, name: &str, failures: u32, now: u64) -> bool {
        let last = self
            .last
            .iter()
            .find(|entry| entry.0 == name)
            .map_or(self.dropped, |entry| entry.1);
        now < last.saturating_add(delay(failures))
    }

    /// Records a wrong attempt of `name` at `now`.
    pub fn failed(&mut self, name: &str, now: u64) {
        self.forget(name);
        if self.last.len() >= KEPT {
            let (_, oldest) = self.last.remove(0);
            self.dropped = self.dropped.max(oldest);
        }
        self.last.push((String::from(name), now));
    }

    /// Forgets `name`, once its password was right.
    pub fn forget(&mut self, name: &str) {
        self.last.retain(|entry| entry.0 != name);
    }
}

#[cfg(test)]
mod limits;
#[cfg(test)]
mod tests;
