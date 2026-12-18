//! Turns counts of a free-running counter into the milliseconds of the kernel's clock. Each
//! architecture reads its own counter (the time-stamp counter on `x86_64`, `CNTVCT_EL0` on
//! `aarch64`) and keeps the counts since the clock started; the conversion is the same.
//!
//! Attack: none, arithmetic on a rate the hardware reported or the loader measured and counts the CPU gives
//!
//! Size: at most 25 code lines

use core::ops::RangeInclusive;

/// The counter rates taken: below 1 MHz or above 20 GHz a reported or measured rate is wrong.
pub const RATES: RangeInclusive<u64> = 1_000_000..=20_000_000_000;

/// Milliseconds per count of a counter, as a fraction of 2^64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scale(u64);

impl Scale {
    /// The scale of a counter that counts `per_second`, if that rate is in [`RATES`].
    #[must_use]
    pub fn new(per_second: u64) -> Option<Self> {
        if !RATES.contains(&per_second) {
            return None;
        }
        let scale = (1000_u128 << 64).checked_div(u128::from(per_second))?;
        u64::try_from(scale).ok().map(Self)
    }

    /// The scale as a number, to keep in an atomic.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The whole milliseconds that `counts` counts make at the scale `raw`, which
    /// [`Self::get`] gave, rounded down; the product of two `u64` always fits, so neither
    /// bound acts.
    #[must_use]
    pub fn milliseconds(raw: u64, counts: u64) -> u64 {
        let product = u128::from(counts).saturating_mul(u128::from(raw));
        u64::try_from(product >> 64).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_milliseconds_at_the_measured_rate() {
        let scale = Scale::new(2_602_411_800).unwrap().get();
        assert_eq!(Scale::milliseconds(scale, 2_602_411_800), 999);
        assert_eq!(Scale::milliseconds(scale, 2_602_411_801), 1000);
        assert_eq!(Scale::milliseconds(scale, 0), 0);
        let slow = Scale::new(1_000_000).unwrap().get();
        assert_eq!(Scale::milliseconds(slow, 1000), 0);
        assert_eq!(Scale::milliseconds(slow, 1001), 1);
        assert_eq!(Scale::milliseconds(slow, 3_600_000_000), 3_600_000 - 1);
    }

    #[test]
    fn never_overflows() {
        for rate in [*RATES.start(), *RATES.end()] {
            let scale = Scale::new(rate).unwrap().get();
            assert!(Scale::milliseconds(scale, u64::MAX) <= u64::MAX / (rate / 1000));
        }
        assert_eq!(Scale::milliseconds(u64::MAX, u64::MAX), u64::MAX - 1);
    }

    #[test]
    fn refuses_implausible_rates() {
        for rate in [0, 1, 999_999, 20_000_000_001, u64::MAX] {
            assert_eq!(Scale::new(rate), None, "{rate}");
        }
    }
}
