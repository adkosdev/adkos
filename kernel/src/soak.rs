//! The long test of a `selftest` boot: the user-mode and stress checks over
//! and over for the minutes the `long=<minutes>` option gives, with programs
//! killed and started again and the programs' share of the memory taken to
//! the last page, and then whether any memory was lost.
//!
//! Attack: none, runs the kernel's own checks again and counts free frames

use alloc::format;
use alloc::string::String;

use crate::{Platform, UserCheckError, check_stress, check_user};

/// The most minutes a long test may run: three days.
pub(crate) const MOST_MINUTES: u64 = 3 * 24 * 60;

/// How many times longer than at boot one check of a round may take, since
/// its programs take and clear all the memory they may have.
const ROUND_PATIENCE: u64 = 6;

/// The fewest rounds that tell a leak from memory the kernel keeps for its
/// next round.
const FEWEST_ROUNDS: u64 = 4;

#[derive(Debug)]
#[expect(dead_code, reason = "the fields are only shown through Debug")]
pub(crate) enum SoakError {
    Failed { round: u64, error: UserCheckError },
    LeakedPages { rounds: u64, pages: u64 },
    TooFewRounds(u64),
}

/// The minutes the boot option `option` asks the long test to run, when it
/// is `long=` and a number from 1 to [`MOST_MINUTES`].
pub(crate) fn minutes(option: &str) -> Option<u64> {
    let minutes = option.strip_prefix("long=")?.parse().ok()?;
    (1..=MOST_MINUTES).contains(&minutes).then_some(minutes)
}

/// The fewest pages free after the rounds of the first half of the test and
/// after those of the second. The kernel's heap keeps what a round made it
/// grow by, so the first rounds lose some pages for good; pages that go on
/// being lost leave fewer in the second half.
struct Lowest {
    first: u64,
    second: u64,
}

impl Lowest {
    const NONE: Self = Self {
        first: u64::MAX,
        second: u64::MAX,
    };

    fn note(&mut self, halfway: bool, free: u64) {
        let lowest = if halfway {
            &mut self.second
        } else {
            &mut self.first
        };
        *lowest = free.min(*lowest);
    }

    fn lost(&self) -> u64 {
        self.first.saturating_sub(self.second)
    }
}

/// Runs the checks for `minutes`, each within six times `timeout` ticks, and
/// returns what the check's line says of them. The boot log keeps none of
/// the lines the rounds write, which would fill it.
pub(crate) fn check(
    platform: &mut impl Platform,
    initrd: &'static [u8],
    timeout: u64,
    minutes: u64,
) -> Result<String, SoakError> {
    platform.keep_log(false);
    let rounds = run(platform, initrd, timeout, minutes.saturating_mul(60_000));
    platform.keep_log(true);
    rounds.map(|rounds| format!("minutes={minutes} rounds={rounds}"))
}

fn run(
    platform: &mut impl Platform,
    initrd: &'static [u8],
    timeout: u64,
    duration: u64,
) -> Result<u64, SoakError> {
    let timeout = timeout.saturating_mul(ROUND_PATIENCE);
    let start = platform.milliseconds();
    let (mut rounds, mut lowest) = (0_u64, Lowest::NONE);
    loop {
        let spent = platform.milliseconds().saturating_sub(start);
        if spent >= duration {
            break;
        }
        rounds = rounds.saturating_add(1);
        check_user(platform, initrd, timeout, 0)
            .and_then(|_| check_stress(platform, initrd, timeout, true))
            .map_err(|error| SoakError::Failed {
                round: rounds,
                error,
            })?;
        platform.wait_for_interrupt();
        lowest.note(spent >= duration / 2, platform.free_frames().total());
    }
    match lowest.lost() {
        _ if rounds < FEWEST_ROUNDS => Err(SoakError::TooFewRounds(rounds)),
        0 => Ok(rounds),
        pages => Err(SoakError::LeakedPages { rounds, pages }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_number_of_minutes_up_to_three_days_asks_for_the_long_test() {
        assert_eq!(minutes("long=1"), Some(1));
        assert_eq!(minutes("long=4320"), Some(MOST_MINUTES));
        let refused = [
            "long",
            "long=",
            "long=0",
            "long=4321",
            "long=-1",
            "long=1h",
            "long=99999999999999999999999",
            "selftest",
        ];
        for option in refused {
            assert_eq!(minutes(option), None, "{option}");
        }
    }

    #[test]
    fn memory_kept_at_first_is_no_leak_and_memory_lost_to_the_end_is() {
        let lost = |free: [u64; 6]| {
            let mut lowest = Lowest::NONE;
            for (round, free) in free.into_iter().enumerate() {
                lowest.note(round >= 3, free);
            }
            lowest.lost()
        };
        assert_eq!(lost([100, 90, 90, 90, 90, 90]), 0);
        assert_eq!(lost([100, 90, 95, 90, 95, 91]), 0);
        assert_eq!(lost([100, 99, 98, 97, 96, 95]), 3);
    }
}
