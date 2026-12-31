//! How a measurement's tries spread, as test mode's report shows it.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

/// The largest value a report shows, so that a whole [`Spread`] fits a
/// report value of 96 bytes; a larger one shows as this.
pub const MOST_SHOWN: u64 = 999_999_999;
/// How many times the median a try must take to count as slow.
pub const SLOW_TIMES: u64 = 2;
/// How many repetitions a measurement's tries are split into, in the order
/// they were taken.
pub const REPETITIONS: usize = 10;
/// How close to the slowest repetition, in percent, another must come to
/// count as near it.
pub const NEAR_PERCENT: u64 = 10;

/// How a measurement spread, in two views. Its tries, in the order they
/// were taken, are split into [`REPETITIONS`] repetitions, each worth the
/// median of its tries: `min`, `mean`, `p90` and `max` are over those
/// repetitions, and `near` counts the repetitions, the slowest included,
/// within [`NEAR_PERCENT`] of the slowest, so that a report shows whether
/// the slowest repetition recurs. `p99` and `slow_per_mille` are over every
/// try: the 99th percentile and how many per mille took more than
/// [`SLOW_TIMES`] the median of all tries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spread {
    pub min: u64,
    pub mean: u64,
    pub p90: u64,
    pub max: u64,
    pub near: usize,
    pub repetitions: usize,
    pub p99: u64,
    pub slow_per_mille: u64,
}

impl Spread {
    /// The spread of `samples`, given in the order they were taken, which
    /// it sorts; `None` when empty. The repetitions take consecutive tries
    /// and differ in size by at most one; with fewer than [`REPETITIONS`]
    /// tries, each try is a repetition.
    #[must_use]
    pub fn of(samples: &mut [u64]) -> Option<Self> {
        let tries = samples.len();
        let repetitions = tries.min(REPETITIONS);
        let start = |repetition: usize| {
            repetition
                .saturating_mul(tries)
                .checked_div(repetitions)
                .unwrap_or(0)
        };
        let mut medians = [0; REPETITIONS];
        for (repetition, median) in medians.iter_mut().enumerate().take(repetitions) {
            let tries = samples.get_mut(start(repetition)..start(repetition.saturating_add(1)))?;
            *median = percentile(tries, 500)?;
        }
        let medians = medians.get_mut(..repetitions)?;
        let max = percentile(medians, 1000)?;
        let near = medians
            .iter()
            .filter(|&&median| is_near(median, max))
            .count();
        let slow_above = percentile(samples, 500)?.saturating_mul(SLOW_TIMES);
        let slow = samples
            .iter()
            .filter(|&&sample| sample > slow_above)
            .count();
        Some(Self {
            min: percentile(medians, 0)?,
            mean: mean(medians)?,
            p90: percentile(medians, 900)?,
            max,
            near,
            repetitions,
            p99: percentile(samples, 990)?,
            slow_per_mille: per_mille(slow, samples.len())?,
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
        self.each(convert)
    }

    /// The spread of a measurement in counter cycles, in microseconds at
    /// `cycles_per_us` cycles a microsecond, for one that can take over the
    /// second that [`MOST_SHOWN`] nanoseconds are.
    #[must_use]
    pub fn microseconds(self, cycles_per_us: u64) -> Self {
        self.each(|cycles| cycles.checked_div(cycles_per_us.max(1)).unwrap_or(u64::MAX))
    }

    /// Every time in it through `convert`.
    fn each(self, convert: impl Fn(u64) -> u64) -> Self {
        Self {
            min: convert(self.min),
            mean: convert(self.mean),
            p90: convert(self.p90),
            max: convert(self.max),
            p99: convert(self.p99),
            ..self
        }
    }
}

/// The value at `per_mille` of `samples`, which it sorts.
fn percentile(samples: &mut [u64], per_mille: usize) -> Option<u64> {
    samples.sort_unstable();
    let last = samples.len().checked_sub(1)?;
    samples.get(last.saturating_mul(per_mille) / 1000).copied()
}

/// Whether `value` is within [`NEAR_PERCENT`] of `slowest`.
fn is_near(value: u64, slowest: u64) -> bool {
    let near_share = 100_u128.saturating_sub(u128::from(NEAR_PERCENT));
    u128::from(value).saturating_mul(100) >= u128::from(slowest).saturating_mul(near_share)
}

/// The mean of `samples`; `None` when empty.
fn mean(samples: &[u64]) -> Option<u64> {
    let total = samples
        .iter()
        .map(|&sample| u128::from(sample))
        .sum::<u128>();
    let count = u128::try_from(samples.len()).ok()?;
    u64::try_from(total.checked_div(count)?).ok()
}

/// How many per mille of `whole` `part` is; `None` when `whole` is 0.
fn per_mille(part: usize, whole: usize) -> Option<u64> {
    let part = u64::try_from(part).ok()?;
    part.saturating_mul(1000)
        .checked_div(u64::try_from(whole).ok()?)
}

impl core::fmt::Display for Spread {
    /// As a report value:
    /// `min:1300,avg:1340,p90:1350,max:1700,near:1/10,p99:2100,slow:0.2%`,
    /// each time at most [`MOST_SHOWN`].
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let shown = |value: u64| value.min(MOST_SHOWN);
        write!(
            formatter,
            "min:{},avg:{},p90:{},max:{},near:{}/{},p99:{},slow:{}.{}%",
            shown(self.min),
            shown(self.mean),
            shown(self.p90),
            shown(self.max),
            self.near,
            self.repetitions,
            shown(self.p99),
            self.slow_per_mille / 10,
            self.slow_per_mille % 10
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{MOST_SHOWN, Spread};
    use alloc::format;
    use alloc::vec::Vec;

    #[test]
    fn repetitions_are_the_medians_of_consecutive_tries() {
        let mut samples: Vec<u64> = (0..1000).collect();
        let found = Spread::of(&mut samples).unwrap();
        assert_eq!(
            (found.min, found.mean, found.p90, found.max),
            (49, 499, 849, 949)
        );
        assert_eq!((found.near, found.repetitions), (1, 10));
        assert_eq!((found.p99, found.slow_per_mille), (989, 1));
        assert_eq!(Spread::of(&mut []), None);
        let one = Spread::of(&mut [7]).unwrap();
        assert_eq!((one.min, one.mean, one.max, one.repetitions), (7, 7, 7, 1));
    }

    #[test]
    fn a_slowest_repetition_that_recurs_is_counted_as_near() {
        let mut samples = alloc::vec![100; 700];
        samples.extend([300; 100]);
        samples.extend([100; 100]);
        samples.extend([280; 100]);
        let found = Spread::of(&mut samples).unwrap();
        assert_eq!((found.max, found.near), (300, 2));
        assert_eq!(found.slow_per_mille, 200);
        assert_eq!(
            format!("{found}"),
            "min:100,avg:138,p90:280,max:300,near:2/10,p99:300,slow:20.0%"
        );
    }

    #[test]
    fn a_lone_slow_try_shows_in_the_tail_not_in_the_repetitions() {
        let mut samples = alloc::vec![100; 999];
        samples.push(5000);
        let found = Spread::of(&mut samples).unwrap();
        assert_eq!((found.max, found.near, found.repetitions), (100, 10, 10));
        assert_eq!(found.slow_per_mille, 1);
    }

    #[test]
    fn tries_left_over_after_an_even_split_join_the_repetitions() {
        let mut samples = alloc::vec![100; 10];
        samples.extend([1000; 9]);
        let found = Spread::of(&mut samples).unwrap();
        assert_eq!((found.max, found.near, found.repetitions), (1000, 4, 10));
        for tries in 1..40 {
            let found = Spread::of(&mut alloc::vec![5; tries]).unwrap();
            assert_eq!((found.min, found.max), (5, 5));
            assert_eq!(found.near, found.repetitions);
            assert_eq!(found.slow_per_mille, 0);
        }
    }

    #[test]
    fn the_slowest_repetitions_are_near_even_at_the_largest_values() {
        let mut samples = alloc::vec![u64::MAX / 100 * 95; 9];
        samples.push(u64::MAX);
        assert_eq!(Spread::of(&mut samples).unwrap().near, 10);
        let found = Spread::of(&mut alloc::vec![u64::MAX; 25]).unwrap();
        assert_eq!((found.mean, found.near), (u64::MAX, 10));
    }

    #[test]
    fn every_timed_value_converts_to_nanoseconds_and_the_counts_stay() {
        let cycles = Spread {
            min: 200,
            mean: 400,
            p90: 600,
            max: 800,
            near: 3,
            repetitions: 10,
            p99: 1000,
            slow_per_mille: 7,
        };
        assert_eq!(
            cycles.nanoseconds(2000),
            Spread {
                min: 100,
                mean: 200,
                p90: 300,
                max: 400,
                near: 3,
                repetitions: 10,
                p99: 500,
                slow_per_mille: 7,
            }
        );
    }

    #[test]
    fn a_long_time_converts_to_microseconds() {
        let cycles = Spread::of(&mut alloc::vec![6_000_000_000; 10]).unwrap();
        let microseconds = cycles.microseconds(3000);
        assert_eq!((microseconds.min, microseconds.near), (2_000_000, 10));
        assert_eq!(cycles.microseconds(0).max, 6_000_000_000);
    }

    #[test]
    fn cycles_convert_to_nanoseconds_and_every_value_fits_a_report() {
        let mut samples = alloc::vec![300; 10];
        let cycles = Spread::of(&mut samples).unwrap();
        let nanoseconds = cycles.nanoseconds(3000);
        assert_eq!(
            (nanoseconds.min, nanoseconds.p99, nanoseconds.near),
            (100, 100, 10)
        );
        let all_wide = Spread {
            min: u64::MAX,
            mean: u64::MAX,
            p90: u64::MAX,
            max: u64::MAX,
            near: 10,
            repetitions: 10,
            p99: u64::MAX,
            slow_per_mille: 1000,
        };
        let shown = format!("{all_wide}");
        assert!(shown.len() <= crate::MAX_VALUE);
        assert!(shown.starts_with(&format!("min:{MOST_SHOWN},")));
    }
}
