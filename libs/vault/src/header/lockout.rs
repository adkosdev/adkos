//! What `users` does with the TPM's lockout auth when a volume opens with
//! `M`, as record 11 and the TPM's own state decide it
//! ([the final volume](../../../../docs/volume.md#the-tpms-lockout-auth)).
//!
//! Attack: `mutants libs/vault/src/header/lockout.rs`

/// What the open does with the lockout hierarchy's auth value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lockout {
    /// Nothing: the TPM holds a value, this volume's or another.
    Keep,
    /// Write a new value into record 11 and set it in the TPM once the
    /// disk stored the header.
    Take,
    /// The record holds a value the TPM lost, as after a power loss
    /// between the store and the change: set it in the TPM again.
    SetAgain,
}

/// What to do on an open: `recorded` when record 11 opens under `M`;
/// `tpm_has_auth` from the TPM's permanent attributes.
#[must_use]
pub const fn on_open(recorded: bool, tpm_has_auth: bool) -> Lockout {
    match (recorded, tpm_has_auth) {
        (false, false) => Lockout::Take,
        (true, false) => Lockout::SetAgain,
        (_, true) => Lockout::Keep,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_takes_only_an_empty_lockout_auth() {
        assert_eq!(on_open(false, false), Lockout::Take);
        assert_eq!(on_open(false, true), Lockout::Keep);
        assert_eq!(on_open(true, true), Lockout::Keep);
    }

    #[test]
    fn a_value_recorded_but_lost_by_the_tpm_is_set_again() {
        assert_eq!(on_open(true, false), Lockout::SetAgain);
    }
}
