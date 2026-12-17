//! The rate of a counter measured against a reference clock, from readings of the two taken in
//! pairs. A CPU that pauses while it measures, as a virtual CPU does when its host runs
//! something else, lets both run on, so the pause cancels out instead of adding to one side.
//! Of several pairs the narrowest counts, so a pause inside one is dropped, and the measured
//! span grows with the narrowest pair, so a slow reference, such as a port a hypervisor
//! emulates, adds about two thousandths at most, one at each end, unless the span reaches its
//! longest. A pause longer than the reference takes to wrap
//! (4.7 s for a 24-bit PM timer) is not caught.
//!
//! Attack: none, measures the machine's own counters before any program runs

use core::num::NonZeroU128;

/// A reading of the counter being measured, and of the reference just before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair {
    pub counter: u64,
    pub reference: u64,
}

/// How many pairs [`read_pair`] reads, of which it keeps the narrowest.
pub const PAIR_TRIES: u32 = 16;

/// The span to measure over, as a multiple of the narrowest pair's width: each of the two pairs
/// then adds at most a thousandth to the rate.
pub const PAIR_SHARE: u64 = 1000;

/// Reads `counter` between two readings of `reference`, whose width `mask` gives, several times,
/// and returns the first pair whose reference readings lay closest, with how far apart they lay.
pub fn read_pair(
    mut counter: impl FnMut() -> u64,
    mut reference: impl FnMut() -> u64,
    mask: u64,
) -> (Pair, u64) {
    let mut read_one = || {
        let before = reference();
        let reading = counter();
        let width = reference().wrapping_sub(before) & mask;
        let pair = Pair {
            counter: reading,
            reference: before,
        };
        (pair, width)
    };
    let mut narrowest = read_one();
    for _ in 1..PAIR_TRIES {
        let next = read_one();
        if next.1 < narrowest.1 {
            narrowest = next;
        }
    }
    narrowest
}

/// The span to measure over: at least `least` reference ticks, and enough that a pair of
/// `width` adds at most a thousandth, but never more than `most`, which callers keep within
/// half the reference's wrap so that a late look cannot wrap past it.
#[must_use]
pub fn span(least: u64, width: u64, most: u64) -> u64 {
    width
        .saturating_mul(PAIR_SHARE)
        .clamp(least, most.max(least))
}

/// Counter ticks per second from `start` to `end`, for a reference of `reference_hz` ticks per
/// second that wraps at `mask`; `None` when the reference did not move or the rate does not fit.
#[must_use]
pub fn per_second(start: Pair, end: Pair, reference_hz: u64, mask: u64) -> Option<u64> {
    let counted = end.counter.wrapping_sub(start.counter);
    let elapsed = NonZeroU128::new(u128::from(
        end.reference.wrapping_sub(start.reference) & mask,
    ))?;
    let rate = u128::from(counted).checked_mul(u128::from(reference_hz))? / elapsed;
    u64::try_from(rate).ok()
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::*;

    #[test]
    fn a_pause_between_pairs_cancels_out() {
        let start = Pair {
            counter: 0,
            reference: 0,
        };
        let paused = Pair {
            counter: 62_500_000 * 3,
            reference: 3_579_545 * 3,
        };
        assert_eq!(
            per_second(start, paused, 3_579_545, u64::MAX),
            Some(62_500_000)
        );
    }

    #[test]
    fn counts_across_a_reference_that_wraps() {
        let mask = 0x00ff_ffff;
        let start = Pair {
            counter: 10,
            reference: mask - 99,
        };
        let end = Pair {
            counter: 210,
            reference: 100,
        };
        assert_eq!(per_second(start, end, 1000, mask), Some(1000));
    }

    #[test]
    fn refuses_a_reference_that_did_not_move_or_a_rate_that_does_not_fit() {
        let pair = Pair {
            counter: 5,
            reference: 7,
        };
        assert_eq!(per_second(pair, pair, 1000, u64::MAX), None);
        let end = Pair {
            counter: u64::MAX,
            reference: 8,
        };
        assert_eq!(per_second(pair, end, u64::MAX, u64::MAX), None);
    }

    #[test]
    fn keeps_the_pair_no_pause_split() {
        let clock = Cell::new(0_u64);
        let pauses = Cell::new(2_u32);
        let reference = || {
            let now = clock.get();
            clock.set(now + 1);
            now
        };
        let counter = || {
            if pauses.get() > 0 {
                pauses.set(pauses.get() - 1);
                clock.set(clock.get() + 1000);
            }
            clock.get()
        };
        let (pair, width) = read_pair(counter, reference, u64::MAX);
        assert_eq!(width, 1);
        assert_eq!(pair.counter, pair.reference + 1);
        assert_eq!(pair.reference, 2004, "the first of the narrowest pairs");
    }

    #[test]
    fn grows_the_span_with_a_slow_reference() {
        assert_eq!(span(35_795, 4, 3_579_545), 35_795);
        assert_eq!(span(35_795, 100, 3_579_545), 100_000);
        assert_eq!(span(35_795, u64::MAX, 3_579_545), 3_579_545);
    }
}
