//! Short measurements for test mode's report: how long an operation takes,
//! as the median and the 99th and 99.9th percentiles of many tries, timed
//! with the CPU's cycle counter and converted to nanoseconds with its rate
//! against the system clock. The figures compare versions on one machine;
//! test mode relaxes some rules, so they are never published.

use alloc::vec::Vec;

use crate::{arch, clock, yield_now};

/// How long, in milliseconds of the system clock, the counter's rate is
/// measured over.
pub const CALIBRATION_MS: u64 = 100;

/// The median, the 99th and the 99.9th percentile of a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Percentiles {
    pub p50: u64,
    pub p99: u64,
    pub p999: u64,
}

impl Percentiles {
    /// The percentiles of `samples`, which it sorts; `None` when empty.
    #[must_use]
    pub fn of(samples: &mut [u64]) -> Option<Self> {
        samples.sort_unstable();
        let at = |per_mille: usize| {
            let last = samples.len().checked_sub(1)?;
            let index = last.saturating_mul(per_mille) / 1000;
            samples.get(index).copied()
        };
        Some(Self {
            p50: at(500)?,
            p99: at(990)?,
            p999: at(999)?,
        })
    }

    /// The percentiles of a measurement in counter cycles, in nanoseconds
    /// at `cycles_per_us` cycles a microsecond.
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
            p50: convert(self.p50),
            p99: convert(self.p99),
            p999: convert(self.p999),
        }
    }
}

impl core::fmt::Display for Percentiles {
    /// As a report value: `p50:180,p99:250,p999:900`.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "p50:{},p99:{},p999:{}",
            self.p50, self.p99, self.p999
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

/// Runs `operation` `tries` times and gives the percentiles of how many
/// counter cycles each took, keeping `tries` samples on the heap; `None`
/// without a counter or with no tries.
pub fn cycles_of(tries: usize, mut operation: impl FnMut()) -> Option<Percentiles> {
    let mut samples = Vec::with_capacity(tries);
    for _ in 0..tries {
        let start = arch::cycles()?;
        operation();
        samples.push(arch::cycles()?.saturating_sub(start));
    }
    Percentiles::of(&mut samples)
}

#[cfg(test)]
mod tests {
    use super::Percentiles;

    #[test]
    fn percentiles_pick_the_sorted_samples() {
        let mut samples: alloc::vec::Vec<u64> = (1..=1000).rev().collect();
        let found = Percentiles::of(&mut samples).unwrap();
        assert_eq!(
            found,
            Percentiles {
                p50: 500,
                p99: 990,
                p999: 999
            }
        );
        assert_eq!(Percentiles::of(&mut []), None);
        let one = Percentiles::of(&mut [7]).unwrap();
        assert_eq!((one.p50, one.p999), (7, 7));
    }

    #[test]
    fn cycles_convert_to_nanoseconds_and_print_as_a_report_value() {
        let cycles = Percentiles {
            p50: 300,
            p99: 3000,
            p999: u64::MAX,
        };
        let nanoseconds = cycles.nanoseconds(3000);
        assert_eq!((nanoseconds.p50, nanoseconds.p99), (100, 1000));
        assert_eq!(nanoseconds.p999, u64::MAX / 3);
        assert_eq!(
            alloc::format!("{}", cycles.nanoseconds(0)),
            alloc::format!("p50:300000,p99:3000000,p999:{}", u64::MAX)
        );
        let widest = Percentiles {
            p50: u64::MAX,
            p99: u64::MAX,
            p999: u64::MAX,
        };
        assert!(alloc::format!("{widest}").len() <= 96);
    }
}
