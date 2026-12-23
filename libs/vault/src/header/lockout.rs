//! What `users` does with the TPM's lockout auth when a volume opens, as
//! record 11 and the TPM's own state decide it
//! ([the final volume](../../../docs/volume.md#the-tpms-lockout-auth)).

/// What the open does with the lockout hierarchy's auth value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lockout {
    /// Nothing: the volume is not open with `M` and accepted, or the TPM
    /// holds a value this volume did not set, or the one it keeps.
    Keep,
    /// Set the limits, write a new value into record 11, flush, then set
    /// it in the TPM.
    Take,
    /// The record holds a value the TPM lost, as after a power loss
    /// between the flush and the change: set it in the TPM again.
    SetAgain,
}

/// What to do on an open: `accepted` when the volume, in state 0, is open
/// with `M` and accepted; `recorded` when record 11 opens under `M`;
/// `tpm_has_auth` from the TPM's permanent attributes.
#[must_use]
pub const fn on_open(accepted: bool, recorded: bool, tpm_has_auth: bool) -> Lockout {
    match (accepted, recorded, tpm_has_auth) {
        (true, false, false) => Lockout::Take,
        (true, true, false) => Lockout::SetAgain,
        _ => Lockout::Keep,
    }
}

/// Whether an open may reset the dictionary-attack count: only after the
/// TPM released `M` to a typed secret, the volume was accepted, and a
/// single password slot uses the TPM; with more, one user could clear the
/// count while guessing another's password.
#[must_use]
pub const fn may_reset_count(typed: bool, accepted: bool, password_slots_on_tpm: usize) -> bool {
    typed && accepted && password_slots_on_tpm == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_takes_only_an_empty_lockout_auth() {
        assert_eq!(on_open(true, false, false), Lockout::Take);
        assert_eq!(on_open(true, false, true), Lockout::Keep);
        assert_eq!(on_open(true, true, true), Lockout::Keep);
    }

    #[test]
    fn a_value_recorded_but_lost_by_the_tpm_is_set_again() {
        assert_eq!(on_open(true, true, false), Lockout::SetAgain);
    }

    #[test]
    fn nothing_changes_before_the_volume_is_accepted() {
        for recorded in [false, true] {
            for tpm_has_auth in [false, true] {
                assert_eq!(on_open(false, recorded, tpm_has_auth), Lockout::Keep);
            }
        }
    }

    #[test]
    fn only_a_lone_typed_password_resets_the_count() {
        assert!(may_reset_count(true, true, 1));
        assert!(!may_reset_count(false, true, 1));
        assert!(!may_reset_count(true, false, 1));
        assert!(!may_reset_count(true, true, 0));
        assert!(!may_reset_count(true, true, 2));
        assert!(!may_reset_count(true, true, usize::MAX));
    }
}
