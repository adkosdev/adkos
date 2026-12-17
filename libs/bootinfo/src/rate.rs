//! The rate of a counter measured against a reference clock, from readings of the two taken in
//! pairs. A CPU that pauses while it measures, as a virtual CPU does when its host runs
//! something else, lets both run on, so the pause cancels out instead of adding to one side;
//! only a pause inside a pair could skew it, and such a pair is read again.
//!
//! Attack: none, measures the machine's own counters before any program runs

use core::num::NonZeroU128;

/// A reading of the counter being measured, and of the reference just before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pair {
    pub counter: u64,
    pub reference: u64,
}

/// How many pairs [`read_pair`] reads at most before it gives up.
pub const PAIR_TRIES: u32 = 1000;

/// The most a pair's reference readings may lie apart, as a share of the measured span: a
/// thousandth, so a pair adds at most 0.1 % to the rate.
pub const PAIR_SHARE: u64 = 1000;

/// Reads `counter` between two readings of `reference`, whose width `mask` gives, and keeps the
/// first pair whose two reference readings lie at most `gap` ticks apart.
pub fn read_pair(
    mut counter: impl FnMut() -> u64,
    mut reference: impl FnMut() -> u64,
    mask: u64,
    gap: u64,
) -> Option<Pair> {
    (0..PAIR_TRIES).find_map(|_| {
        let before = reference();
        let reading = counter();
        let after = reference();
        (after.wrapping_sub(before) & mask <= gap).then_some(Pair {
            counter: reading,
            reference: before,
        })
    })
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
    fn rereads_a_pair_the_cpu_paused_inside() {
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
        let pair = read_pair(counter, reference, u64::MAX, 4).expect("a quiet pair");
        assert_eq!(pauses.get(), 0);
        assert_eq!(pair.counter, pair.reference + 1);
    }

    #[test]
    fn gives_up_when_every_pair_is_paused() {
        let clock = Cell::new(0_u64);
        let reference = || {
            clock.set(clock.get() + 100);
            clock.get()
        };
        assert_eq!(read_pair(|| 0, reference, u64::MAX, 4), None);
    }
}
