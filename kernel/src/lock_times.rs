//! How long system calls wait for and hold the lock on the process table,
//! which a `selftest` boot times for its report.
//!
//! Attack: none, measures the kernel's own lock hold times
//!
//! Size: at most 71 code lines

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use adkos_report::Spread;

/// How many calls of a stage keep their times: the first ones after the
/// last [`LockTimes::take`]; later calls are only counted.
pub const KEPT_CALLS: usize = 1024;

/// The cycles each call waited for and held the lock, gathered from every
/// CPU without a lock of its own.
#[derive(Debug)]
pub struct LockTimes {
    calls: AtomicU64,
    waited: [AtomicU64; KEPT_CALLS],
    held: [AtomicU64; KEPT_CALLS],
}

impl LockTimes {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            calls: AtomicU64::new(0),
            waited: [const { AtomicU64::new(0) }; KEPT_CALLS],
            held: [const { AtomicU64::new(0) }; KEPT_CALLS],
        }
    }

    /// Adds a call that waited `waited` cycles for the lock and held it
    /// `held` cycles.
    pub fn count(&self, waited: u64, held: u64) {
        let index = self.calls.fetch_add(1, Ordering::Relaxed);
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        if let (Some(wait), Some(hold)) = (self.waited.get(index), self.held.get(index)) {
            wait.store(waited, Ordering::Relaxed);
            hold.store(held, Ordering::Relaxed);
        }
    }

    /// The calls counted since the last call, and how the kept ones
    /// spread; it starts counting again. Taken after a check's programs
    /// have stopped, so no call is still storing its times.
    pub fn take(&self) -> LockCycles {
        let calls = self.calls.swap(0, Ordering::Relaxed);
        let kept = usize::try_from(calls).unwrap_or(usize::MAX);
        let spread = |times: &[AtomicU64; KEPT_CALLS]| {
            let mut samples: Vec<u64> = times
                .iter()
                .take(kept)
                .map(|time| time.load(Ordering::Relaxed))
                .collect();
            Spread::of(&mut samples)
        };
        LockCycles {
            calls,
            wait: spread(&self.waited),
            hold: spread(&self.held),
        }
    }
}

impl Default for LockTimes {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`crate::Platform::take_lock_cycles`] gives: how many calls took
/// the lock, and how the cycles they waited for and held it spread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LockCycles {
    pub calls: u64,
    pub wait: Option<Spread>,
    pub hold: Option<Spread>,
}

impl LockCycles {
    /// The line that says, for `stage`, how many calls there were and how
    /// their wait and hold cycles spread (`none` without calls).
    #[must_use]
    pub fn line(self, stage: &str) -> String {
        let shown =
            |spread: Option<Spread>| spread.map_or(String::from("none"), |s| format!("{s}"));
        format!(
            "adkos: lock cycles {stage} calls={} wait={} hold={}",
            self.calls,
            shown(self.wait),
            shown(self.hold)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_first_calls_and_counts_them_all() {
        let times = LockTimes::new();
        for call in 0..2000 {
            times.count(call, 100);
        }
        let cycles = times.take();
        assert_eq!(cycles.calls, 2000);
        let wait = cycles.wait.unwrap();
        assert_eq!((wait.min, wait.max), (0, 1023));
        assert_eq!(cycles.hold.unwrap().mean, 100);
        assert_eq!(times.take(), LockCycles::default());
    }

    #[test]
    fn the_line_gives_the_spread_of_each_stage() {
        let times = LockTimes::new();
        for held in [100, 100, 100, 300] {
            times.count(10, held);
        }
        assert_eq!(
            times.take().line("stress"),
            "adkos: lock cycles stress calls=4 \
             wait=min:10,avg:10,p99:10,max:10,slow:0.0% \
             hold=min:100,avg:150,p99:100,max:300,slow:25.0%"
        );
        assert_eq!(
            LockCycles::default().line("user-mode"),
            "adkos: lock cycles user-mode calls=0 wait=none hold=none"
        );
    }
}
