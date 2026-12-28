//! Short measurements for test mode's report: how long an operation takes,
//! as the fastest, mean, 99th percentile and slowest of many tries and how
//! often a try was slow ([`Spread`]), timed with the CPU's cycle counter and
//! converted to nanoseconds with its rate against the system clock. The
//! figures compare versions on one machine; test mode relaxes some rules,
//! so they are never published.
//!
//! Attack: none, reads the processor's clock

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub use adkos_report::{MOST_SHOWN, NEAR_PERCENT, REPETITIONS, SLOW_TIMES, Spread};

use crate::{clock, cycles, yield_now};

/// How long, in milliseconds of the system clock, the counter's rate is
/// measured over.
pub const CALIBRATION_MS: u64 = 100;

/// The first of the rounds `ping` and `pong` take in turns, so that the CPUs
/// they run on favour no entry: two enter the kernel by `syscall`, then two
/// by interrupt.
pub const IN_TURNS: u64 = 1 << 32;

/// Whether `ping` and `pong` call by interrupt during `round`.
#[must_use]
pub const fn by_interrupt(round: u64) -> bool {
    round >= IN_TURNS && round & 2 != 0
}

/// How many cycles the CPU's counter counts a microsecond, measured over
/// [`CALIBRATION_MS`] of the system clock from one of its ticks to another;
/// `None` without a counter or with one slower than a cycle a microsecond.
#[must_use]
pub fn cycles_per_microsecond() -> Option<u64> {
    let first = next_tick(clock());
    let start = cycles()?;
    let last = next_tick(first.saturating_add(CALIBRATION_MS).saturating_sub(1));
    let counted = cycles()?.saturating_sub(start);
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
        let start = cycles()?;
        operation();
        samples.push(cycles()?.saturating_sub(start));
    }
    Spread::of(&mut samples)
}

/// As [`cycles_of`], for the two ways `operation` does its work, which it is
/// told by `false` or `true` and which take turns. Each turn runs it twice and
/// times the second, so that no part of the other way is left in it.
pub fn cycles_in_turns(tries: usize, mut operation: impl FnMut(bool)) -> Option<[Spread; 2]> {
    let mut samples = [Vec::with_capacity(tries), Vec::with_capacity(tries)];
    for _ in 0..tries {
        for (way, samples) in [false, true].into_iter().zip(&mut samples) {
            operation(way);
            let start = cycles()?;
            operation(way);
            samples.push(cycles()?.saturating_sub(start));
        }
    }
    let [first, second] = &mut samples;
    Some([Spread::of(first)?, Spread::of(second)?])
}

/// `total` over `count`, with two decimals, as a report shows an average
/// count such as kernel entries a round trip; `0.00` without a count.
#[must_use]
pub fn average(total: u64, count: u64) -> String {
    let hundredths = total.saturating_mul(100).checked_div(count).unwrap_or(0);
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}
