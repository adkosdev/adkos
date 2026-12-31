//! How long system calls wait for and hold the lock on the process table,
//! and how many kernel heap allocations each makes, which a `selftest` boot
//! measures for its report.
//!
//! Attack: none, measures the kernel's own lock hold times

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use adkos_report::Spread;

use crate::Platform;

/// How many values of each figure a stage keeps: the first ones after the
/// last [`LockTimes::take`]; later ones are only counted.
pub const KEPT_CALLS: usize = 1024;

/// Values added from every CPU without a lock of their own, of which the
/// first [`KEPT_CALLS`] are kept.
#[derive(Debug)]
struct Kept {
    count: AtomicU64,
    values: [AtomicU64; KEPT_CALLS],
}

impl Kept {
    const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            values: [const { AtomicU64::new(0) }; KEPT_CALLS],
        }
    }

    fn add(&self, value: u64) {
        let index = self.count.fetch_add(1, Ordering::Relaxed);
        let index = usize::try_from(index).unwrap_or(usize::MAX);
        if let Some(slot) = self.values.get(index) {
            slot.store(value, Ordering::Relaxed);
        }
    }

    /// How many values were added since the last call, and how the kept
    /// ones spread; it starts counting again.
    fn take(&self) -> (u64, Option<Spread>) {
        let count = self.count.swap(0, Ordering::Relaxed);
        let kept = usize::try_from(count).unwrap_or(usize::MAX);
        let mut samples: Vec<u64> = self
            .values
            .iter()
            .take(kept)
            .map(|value| value.load(Ordering::Relaxed))
            .collect();
        (count, Spread::of(&mut samples))
    }
}

/// The cycles each call waited for and held the lock and the heap
/// allocations it made, and the cycles each woken thread waited until a
/// CPU ran it, split by whether the CPU that woke it ran it.
#[derive(Debug)]
pub struct LockTimes {
    waited: Kept,
    held: Kept,
    allocated: Kept,
    woken_here: Kept,
    woken_elsewhere: Kept,
}

impl LockTimes {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            waited: Kept::new(),
            held: Kept::new(),
            allocated: Kept::new(),
            woken_here: Kept::new(),
            woken_elsewhere: Kept::new(),
        }
    }

    /// Adds a call that waited `waited` cycles for the lock, held it `held`
    /// cycles and made `allocations` heap allocations.
    pub fn count(&self, waited: u64, held: u64, allocations: u64) {
        self.waited.add(waited);
        self.held.add(held);
        self.allocated.add(allocations);
    }

    /// Adds a thread that a CPU ran `cycles` after it was woken, on the CPU
    /// that woke it when `same_cpu`.
    pub fn count_wake(&self, cycles: u64, same_cpu: bool) {
        if same_cpu {
            self.woken_here.add(cycles);
        } else {
            self.woken_elsewhere.add(cycles);
        }
    }

    /// The calls counted since the last call, and how the kept figures
    /// spread; it starts counting again. Taken after a check's programs
    /// have stopped, so nothing is still adding.
    pub fn take(&self) -> LockCycles {
        let (calls, wait) = self.waited.take();
        LockCycles {
            calls,
            wait,
            hold: self.held.take().1,
            allocations: self.allocated.take().1,
            wake_here: self.woken_here.take().1,
            wake_elsewhere: self.woken_elsewhere.take().1,
        }
    }
}

impl Default for LockTimes {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`crate::Platform::take_lock_cycles`] gives: how many calls took
/// the lock, and how the cycles they waited for and held it and the heap
/// allocations they made spread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LockCycles {
    pub calls: u64,
    pub wait: Option<Spread>,
    pub hold: Option<Spread>,
    pub allocations: Option<Spread>,
    pub wake_here: Option<Spread>,
    pub wake_elsewhere: Option<Spread>,
}

impl LockCycles {
    /// The line that says, for `stage`, how many calls there were and how
    /// their wait and hold cycles, their allocations and the wake cycles
    /// spread (`none` without any).
    #[must_use]
    pub fn line(self, stage: &str) -> String {
        let shown =
            |spread: Option<Spread>| spread.map_or(String::from("none"), |s| format!("{s}"));
        format!(
            "adkos: lock cycles {stage} calls={} wait={} hold={} allocations={} wake-here={} wake-elsewhere={}",
            self.calls,
            shown(self.wait),
            shown(self.hold),
            shown(self.allocations),
            shown(self.wake_here),
            shown(self.wake_elsewhere)
        )
    }
}

/// Logs the lock cycles of the calls made during `stage`, when the platform
/// times them.
pub(crate) fn log(platform: &mut impl Platform, stage: &str) -> fmt::Result {
    match platform.take_lock_cycles() {
        Some(cycles) => writeln!(platform, "{}", cycles.line(stage)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_first_calls_and_counts_them_all() {
        let times = LockTimes::new();
        for call in 0..2000 {
            times.count(call, 100, 2);
        }
        let cycles = times.take();
        assert_eq!(cycles.calls, 2000);
        let wait = cycles.wait.unwrap();
        assert_eq!((wait.min, wait.max, wait.p99), (50, 972, 1012));
        assert_eq!(cycles.hold.unwrap().mean, 100);
        assert_eq!(cycles.allocations.unwrap().max, 2);
        times.count_wake(1, true);
        times.count_wake(2, false);
        let woken = times.take();
        assert_eq!(woken.calls, 0);
        assert_eq!(
            (
                woken.wake_here.unwrap().max,
                woken.wake_elsewhere.unwrap().max
            ),
            (1, 2)
        );
        assert_eq!(times.take(), LockCycles::default());
    }

    #[test]
    fn a_line_with_the_largest_numbers_is_written_whole() {
        let most = u64::MAX;
        let spread = Some(Spread {
            min: most,
            mean: most,
            p90: most,
            max: most,
            p99: most,
            near: 10,
            repetitions: 10,
            slow_per_mille: 1000,
        });
        let cycles = LockCycles {
            calls: most,
            wait: spread,
            hold: spread,
            allocations: spread,
            wake_here: spread,
            wake_elsewhere: spread,
        };
        let line = cycles.line("user-mode");
        assert!(line.len() < crate::MAX_LINE, "{line}");
    }

    #[test]
    fn the_line_gives_the_spread_of_each_stage() {
        let times = LockTimes::new();
        for held in [100, 100, 100, 300] {
            times.count(10, held, 1);
        }
        times.count_wake(5000, false);
        assert_eq!(
            times.take().line("stress"),
            "adkos: lock cycles stress calls=4 \
             wait=min:10,avg:10,p90:10,max:10,near:4/4,p99:10,slow:0.0% \
             hold=min:100,avg:150,p90:100,max:300,near:1/4,p99:100,slow:25.0% \
             allocations=min:1,avg:1,p90:1,max:1,near:4/4,p99:1,slow:0.0% \
             wake-here=none \
             wake-elsewhere=min:5000,avg:5000,p90:5000,max:5000,near:1/1,p99:5000,slow:0.0%"
        );
        assert_eq!(
            LockCycles::default().line("user-mode"),
            "adkos: lock cycles user-mode calls=0 wait=none hold=none allocations=none \
             wake-here=none wake-elsewhere=none"
        );
    }
}
