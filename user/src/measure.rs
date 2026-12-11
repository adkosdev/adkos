//! Short measurements for test mode's report: how long an operation takes,
//! as the fastest, mean, 99th percentile and slowest of many tries and how
//! often a try was slow, timed
//! with the CPU's cycle counter and converted to nanoseconds with its rate
//! against the system clock. The figures compare versions on one machine;
//! test mode relaxes some rules, so they are never published.

use alloc::vec::Vec;

use crate::{arch, clock, yield_now};

/// How long, in milliseconds of the system clock, the counter's rate is
/// measured over.
pub const CALIBRATION_MS: u64 = 100;

/// The largest value a report shows, so that a whole [`Spread`] fits a
/// report value of 96 bytes; a larger one shows as this.
pub const MOST_SHOWN: u64 = 999_999_999_999;
/// How many times the median a try must take to count as slow.
pub const SLOW_TIMES: u64 = 2;

/// How a measurement's tries spread: the fastest, the mean, the 99th
/// percentile and the slowest, and how many per mille of the tries were
/// slow, taking more than [`SLOW_TIMES`] the median, so that a report shows
/// whether the slowest is rare or common.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spread {
    pub min: u64,
    pub mean: u64,
    pub p99: u64,
    pub max: u64,
    pub slow_per_mille: u64,
}

impl Spread {
    /// The spread of `samples`, which it sorts; `None` when empty.
    #[must_use]
    pub fn of(samples: &mut [u64]) -> Option<Self> {
        samples.sort_unstable();
        let last = samples.len().checked_sub(1)?;
        let at = |per_mille: usize| samples.get(last.saturating_mul(per_mille) / 1000).copied();
        let count = u64::try_from(samples.len()).unwrap_or(u64::MAX);
        let total = samples
            .iter()
            .map(|&sample| u128::from(sample))
            .sum::<u128>();
        let mean = total.checked_div(u128::from(count))?;
        let mean = u64::try_from(mean).unwrap_or(u64::MAX);
        let slow_above = at(500)?.saturating_mul(SLOW_TIMES);
        let slow = samples
            .iter()
            .filter(|&&sample| sample > slow_above)
            .count();
        let slow = u64::try_from(slow).unwrap_or(u64::MAX);
        Some(Self {
            min: *samples.first()?,
            mean,
            p99: at(990)?,
            max: *samples.last()?,
            slow_per_mille: slow.saturating_mul(1000).checked_div(count)?,
        })
    }

    /// The spread of a measurement in counter cycles, in nanoseconds at
    /// `cycles_per_us` cycles a microsecond.
    #[must_use]
    pub fn nanoseconds(self, cycles_per_us: u64) -> Self {
        let convert = |cycles: u64| {
            let nanoseconds = u128::from(cycles)
                .saturating_mul(1000)
                .checked_div(u128::from(cycles_per_us.max(1)))
                .unwrap_or(u128::MAX);
            u64::try_from(nanoseconds).unwrap_or(u64::MAX)
        };
        Self {
            min: convert(self.min),
            mean: convert(self.mean),
            p99: convert(self.p99),
            max: convert(self.max),
            slow_per_mille: self.slow_per_mille,
        }
    }
}

impl core::fmt::Display for Spread {
    /// As a report value: `min:1300,avg:1340,p99:1350,max:1700,slow:0.2%`,
    /// each time at most [`MOST_SHOWN`].
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let shown = |value: u64| value.min(MOST_SHOWN);
        write!(
            formatter,
            "min:{},avg:{},p99:{},max:{},slow:{}.{}%",
            shown(self.min),
            shown(self.mean),
            shown(self.p99),
            shown(self.max),
            self.slow_per_mille / 10,
            self.slow_per_mille % 10
        )
    }
}

/// How many cycles the CPU's counter counts a microsecond, measured over
/// [`CALIBRATION_MS`] of the system clock from one of its ticks to another;
/// `None` without a counter or with one slower than a cycle a microsecond.
#[must_use]
pub fn cycles_per_microsecond() -> Option<u64> {
    let first = next_tick(clock());
    let start = arch::cycles()?;
    let last = next_tick(first.saturating_add(CALIBRATION_MS).saturating_sub(1));
    let counted = arch::cycles()?.saturating_sub(start);
    let microseconds = last.saturating_sub(first).saturating_mul(1000);
    counted.checked_div(microseconds).filter(|&rate| rate > 0)
}

/// The first system clock reading after `after`.
fn next_tick(after: u64) -> u64 {
    loop {
        let now = clock();
        if now > after {
            return now;
        }
        yield_now();
    }
}

/// Runs `operation` `tries` times and gives the spread of how many
/// counter cycles each took, keeping `tries` samples on the heap; `None`
/// without a counter or with no tries.
pub fn cycles_of(tries: usize, mut operation: impl FnMut()) -> Option<Spread> {
    let mut samples = Vec::with_capacity(tries);
    for _ in 0..tries {
        let start = arch::cycles()?;
        operation();
        samples.push(arch::cycles()?.saturating_sub(start));
    }
    Spread::of(&mut samples)
}

#[cfg(test)]
mod tests {
    use super::Spread;

    #[test]
    fn the_spread_gives_the_fastest_mean_and_slowest() {
        let mut samples: alloc::vec::Vec<u64> = (1..=1000).rev().collect();
        let found = Spread::of(&mut samples).unwrap();
        assert_eq!(
            (found.min, found.mean, found.p99, found.max),
            (1, 500, 990, 1000)
        );
        assert_eq!(found.slow_per_mille, 0);
        assert_eq!(Spread::of(&mut []), None);
        let one = Spread::of(&mut [7]).unwrap();
        assert_eq!((one.min, one.mean, one.max), (7, 7, 7));
    }

    #[test]
    fn slow_tries_are_counted_against_the_median() {
        let mut samples = alloc::vec![100; 990];
        samples.extend([201; 10]);
        let found = Spread::of(&mut samples).unwrap();
        assert_eq!(found.slow_per_mille, 10);
        assert_eq!(
            alloc::format!("{found}"),
            "min:100,avg:101,p99:100,max:201,slow:1.0%"
        );
    }

    #[test]
    fn cycles_convert_to_nanoseconds_and_every_value_fits_a_report() {
        let cycles = Spread {
            min: 300,
            mean: 600,
            p99: 3000,
            max: u64::MAX,
            slow_per_mille: 1000,
        };
        let nanoseconds = cycles.nanoseconds(3000);
        assert_eq!((nanoseconds.min, nanoseconds.p99), (100, 1000));
        assert_eq!(nanoseconds.max, u64::MAX / 3);
        let widest = alloc::format!("{}", cycles.nanoseconds(0));
        assert_eq!(
            widest,
            "min:300000,avg:600000,p99:3000000,max:999999999999,slow:100.0%"
        );
        let all_wide = Spread {
            min: u64::MAX,
            mean: u64::MAX,
            p99: u64::MAX,
            max: u64::MAX,
            slow_per_mille: 1000,
        };
        assert!(alloc::format!("{all_wide}").len() <= 96);
    }
}
