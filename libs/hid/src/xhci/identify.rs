//! How often the driver tries a device that does not answer after its port
//! is reset. Some keyboards miss their first request after a reset that
//! finds them already configured, as when the driver starts again after a
//! crash, and answer after one more reset with a longer pause.
//!
//! Attack: `libs/hid/src/xhci/identify.rs::a_device_that_never_answers_is_given_up`

/// The pause after each attempt's reset, in milliseconds, so also how many
/// attempts a device gets: the 10 ms of USB 2.0 (7.1.7.5), and then longer
/// for a device that needs more than the specification allows it.
pub const RECOVERIES_MS: [u64; 3] = [10, 50, 200];

/// One try at a device: the pause after its port's reset, and whether an
/// earlier try failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub recovery_ms: u64,
    pub again: bool,
}

/// Why an attempt failed, and whether the device can be tried again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed<E> {
    Again(E),
    Final(E),
}

/// Runs `attempt`, which resets the device's port and then pauses, until it
/// succeeds, fails for good or has had every pause of [`RECOVERIES_MS`].
/// Gives the last attempt's error.
pub fn identify<T, E>(mut attempt: impl FnMut(Attempt) -> Result<T, Failed<E>>) -> Result<T, E> {
    let [first, later @ ..] = RECOVERIES_MS;
    let mut last = attempt(Attempt {
        recovery_ms: first,
        again: false,
    });
    for recovery_ms in later {
        if !matches!(last, Err(Failed::Again(_))) {
            break;
        }
        last = attempt(Attempt {
            recovery_ms,
            again: true,
        });
    }
    last.map_err(|failed| match failed {
        Failed::Again(error) | Failed::Final(error) => error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The completion code of a device that does not answer.
    const TRANSACTION_ERROR: u32 = 4;

    /// A device that answers only when its reset is followed by a pause of
    /// `needs` milliseconds, and how often it was reset.
    struct Device {
        needs: u64,
        resets: usize,
    }

    impl Device {
        fn answer(&mut self, attempt: Attempt) -> Result<(), Failed<u32>> {
            assert_eq!(attempt.again, self.resets > 0);
            self.resets = self.resets.saturating_add(1);
            if attempt.recovery_ms >= self.needs {
                Ok(())
            } else {
                Err(Failed::Again(TRANSACTION_ERROR))
            }
        }
    }

    fn identified(needs: u64) -> (Result<(), u32>, usize) {
        let mut device = Device { needs, resets: 0 };
        let answer = identify(|attempt| device.answer(attempt));
        (answer, device.resets)
    }

    #[test]
    fn a_device_that_misses_its_first_request_is_tried_again() {
        for needs in 0..=RECOVERIES_MS[2] {
            let attempts = RECOVERIES_MS.iter().filter(|&&ms| ms < needs).count() + 1;
            assert_eq!(identified(needs), (Ok(()), attempts), "{needs} ms");
        }
    }

    #[test]
    fn a_device_that_never_answers_is_given_up() {
        let given_up = (Err(TRANSACTION_ERROR), RECOVERIES_MS.len());
        assert_eq!(identified(u64::MAX), given_up);
    }

    #[test]
    fn a_device_that_cannot_be_tried_again_is_not() {
        let mut attempts = 0;
        let failed: Result<(), u32> = identify(|_| {
            attempts += 1;
            Err(Failed::Final(attempts))
        });
        assert_eq!((failed, attempts), (Err(1), 1));
    }

    #[test]
    fn pauses_start_at_the_specification_and_only_grow() {
        assert_eq!(RECOVERIES_MS[0], 10);
        assert!(RECOVERIES_MS.is_sorted_by(|a, b| a < b));
    }
}
