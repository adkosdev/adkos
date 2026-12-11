//! What `users` does with a TPM before its first seal: by how the TPM is
//! reached, what its endorsement key showed and what the owner chose (see
//! [TPM hardening](../../../docs/tpm.md#the-tpm-bus)).
//!
//! A device on a discrete TPM's bus can always make the certificate's
//! verdict [`Verdict::Unknown`], so on such a TPM only a genuine
//! certificate, for the key the credential was activated with, lets the
//! TPM seal unasked; otherwise the owner chooses between the disk's secret
//! alone and the TPM used unverified. A firmware TPM has no bus to reach.

use crate::certificate::Verdict;

/// How the TPM is reached, by the interface the firmware's ACPI `TPM2`
/// table names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interface {
    /// The TIS FIFO: a discrete TPM, on a bus a device can sit on.
    Discrete,
    /// A CRB, taken for a firmware TPM, which has no bus. A discrete TPM
    /// behind a CRB is taken for one too.
    Firmware,
}

/// What the endorsement key showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// The TPM made no endorsement key, or answered another one.
    NoEndorsementKey,
    /// The certificate's verdict for the key, and whether the TPM then
    /// gave back the credential made for that key and the storage primary
    /// (never asked for a forged certificate).
    Checked { verdict: Verdict, proved: bool },
}

impl Evidence {
    /// A few words for the console.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NoEndorsementKey => "no endorsement key",
            Self::Checked {
                verdict: verdict @ Verdict::Forged(_),
                ..
            } => verdict.reason(),
            Self::Checked { proved: false, .. } => "credential not activated",
            Self::Checked { verdict, .. } => verdict.reason(),
        }
    }
}

/// What the owner chose for a discrete TPM that is not verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Not asked yet.
    Unasked,
    /// Leave the TPM unused, the default.
    Without,
    /// Use the TPM unverified, confirmed by a typed word.
    Unverified,
}

/// What to do before the first seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Seal with the TPM.
    Seal,
    /// Seal with the TPM and warn that it could not be checked: a firmware
    /// TPM that makes no endorsement key.
    SealWarned,
    /// Seal with the TPM and mark the disk as sealed to a TPM not verified.
    SealUnverified,
    /// Leave the TPM unused: the disk is protected by its secret alone.
    WithoutTpm,
    /// Ask the owner.
    Ask,
    /// Seal nothing: the TPM is not genuine.
    Refuse,
}

/// The owner's decision for a TPM reached through `interface` that showed
/// `evidence`, once the owner made `choice`.
#[must_use]
pub const fn decide(interface: Interface, evidence: Evidence, choice: Choice) -> Action {
    match (evidence, interface, choice) {
        (
            Evidence::Checked {
                verdict: Verdict::Forged(_),
                ..
            }
            | Evidence::Checked { proved: false, .. },
            _,
            _,
        ) => Action::Refuse,
        (Evidence::NoEndorsementKey, Interface::Firmware, _) => Action::SealWarned,
        (
            Evidence::Checked {
                verdict: Verdict::Genuine(_),
                ..
            },
            _,
            _,
        )
        | (_, Interface::Firmware, _) => Action::Seal,
        (_, Interface::Discrete, Choice::Unasked) => Action::Ask,
        (_, Interface::Discrete, Choice::Without) => Action::WithoutTpm,
        (_, Interface::Discrete, Choice::Unverified) => Action::SealUnverified,
    }
}

#[cfg(test)]
mod tests;
