//! What record 13 decides: which release may open the volume, and what an
//! update writes before and after it raises the TPM's release index
//! ([the final volume](../../../../docs/volume.md#sealing-to-the-tpm)).
//!
//! Attack: `mutants libs/vault/src/header/release.rs`

use super::ReleaseSeen;

/// A release's key list version and security floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    pub key_list: u64,
    pub floor: u64,
}

/// What a volume without record 13 has seen: no release yet.
pub const NOTHING_SEEN: ReleaseSeen = ReleaseSeen {
    key_list: 0,
    floor: 0,
    index_key_list: 0,
    index_floor: 0,
    failed_raises: 0,
};

/// Whether `running` may be given the machine secret: not when either of
/// its values is below those of the highest release that opened the volume
/// (`users unavailable reason=newer release seen`).
#[must_use]
pub const fn admits(seen: &ReleaseSeen, running: Release) -> bool {
    running.key_list >= seen.key_list && running.floor >= seen.floor
}

/// The record an update writes before it raises the index: the highest of
/// each value, the index as last proved, and the failed raises so far.
#[must_use]
pub fn before_raise(seen: &ReleaseSeen, running: Release) -> ReleaseSeen {
    ReleaseSeen {
        key_list: seen.key_list.max(running.key_list),
        floor: seen.floor.max(running.floor),
        ..*seen
    }
}

/// The record after an attempt to raise the index: the values the TPM was
/// proved to hold and no failure, or one more failed raise in a row.
#[must_use]
pub fn after_raise(seen: ReleaseSeen, proved: Option<Release>) -> ReleaseSeen {
    match proved {
        Some(index) => ReleaseSeen {
            index_key_list: index.key_list,
            index_floor: index.floor,
            failed_raises: 0,
            ..seen
        },
        None => ReleaseSeen {
            failed_raises: seen.failed_raises.saturating_add(1),
            ..seen
        },
    }
}

/// What the record becomes on an open that read `index` from the TPM's
/// release index under the release `running`: the highest values seen, and
/// the index proved to hold the values seen before, or one more failed raise
/// when it holds less.
#[must_use]
pub fn on_open(seen: &ReleaseSeen, index: Release, running: Release) -> ReleaseSeen {
    let raised = index.key_list >= seen.key_list && index.floor >= seen.floor;
    after_raise(before_raise(seen, running), raised.then_some(index))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: Release = Release {
        key_list: 3,
        floor: 5,
    };
    const NEW: Release = Release {
        key_list: 4,
        floor: 6,
    };

    #[test]
    fn a_release_below_either_value_seen_is_refused() {
        let seen = before_raise(&NOTHING_SEEN, NEW);
        assert!(admits(&NOTHING_SEEN, OLD));
        assert!(admits(&seen, NEW));
        assert!(!admits(&seen, OLD));
        assert!(!admits(
            &seen,
            Release {
                key_list: 9,
                floor: 5
            }
        ));
        assert!(!admits(
            &seen,
            Release {
                key_list: 3,
                floor: 9
            }
        ));
    }

    #[test]
    fn the_previous_release_with_the_same_values_still_opens() {
        let seen = before_raise(&NOTHING_SEEN, OLD);
        assert!(admits(&seen, OLD));
    }

    #[test]
    fn a_raise_never_lowers_what_was_seen() {
        let seen = before_raise(&NOTHING_SEEN, NEW);
        let again = before_raise(&seen, OLD);
        assert_eq!((again.key_list, again.floor), (NEW.key_list, NEW.floor));
    }

    #[test]
    fn an_update_records_its_values_and_then_whether_the_raise_held() {
        let first = on_open(&NOTHING_SEEN, OLD, OLD);
        assert_eq!(
            first,
            after_raise(before_raise(&NOTHING_SEEN, OLD), Some(OLD))
        );
        let update = on_open(&first, OLD, NEW);
        assert_eq!((update.key_list, update.floor), (4, 6));
        assert_eq!((update.index_key_list, update.failed_raises), (3, 0));
        let failed = on_open(&on_open(&update, OLD, NEW), OLD, NEW);
        assert_eq!(failed.failed_raises, 2);
        assert!(!admits(&failed, OLD));
        let raised = on_open(&failed, NEW, NEW);
        assert_eq!((raised.index_key_list, raised.index_floor), (4, 6));
        assert_eq!(raised.failed_raises, 0);
        assert_eq!(on_open(&raised, NEW, NEW), raised);
    }

    #[test]
    fn an_index_below_either_value_seen_is_a_failed_raise() {
        let seen = on_open(&NOTHING_SEEN, NEW, NEW);
        for index in [
            Release {
                key_list: 4,
                floor: 5,
            },
            Release {
                key_list: 3,
                floor: 6,
            },
        ] {
            let after = on_open(&seen, index, NEW);
            assert_eq!(after.failed_raises, 1);
            assert_eq!((after.index_key_list, after.index_floor), (4, 6));
        }
    }

    #[test]
    fn failures_count_in_a_row_until_a_raise_is_proved() {
        let seen = before_raise(&NOTHING_SEEN, NEW);
        let failed = after_raise(after_raise(seen, None), None);
        assert_eq!(failed.failed_raises, 2);
        assert_eq!((failed.index_key_list, failed.index_floor), (0, 0));
        let raised = after_raise(failed, Some(NEW));
        assert_eq!(raised.failed_raises, 0);
        assert_eq!((raised.index_key_list, raised.index_floor), (4, 6));
        let max = ReleaseSeen {
            failed_raises: u32::MAX,
            ..seen
        };
        assert_eq!(after_raise(max, None).failed_raises, u32::MAX);
    }
}
