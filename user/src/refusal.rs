//! What `users` answers for what it was refused: what the TPM's codes mean
//! and which code the shell gets, while the detailed reason stays in `users`.
//!
//! Attack: `mutants user/src/refusal.rs`

use adkos_protocols::{account, clock};
use adkos_vault::account::{DEVICE_PHRASE, MISTYPED};

use crate::protocol::Fault;
use crate::time::NotSet;

type Failure = &'static str;

/// Why a reseal cannot keep the release index an old seal requires: this
/// TPM does not hold it, as a new or cleared TPM, a deleted index, or one
/// defined again for another writer.
pub const NOT_HELD: Failure = "release index not held";

/// Why a TPM that did not start keeps the machine secret.
pub const NOT_STARTED: Failure = "tpm not started";

/// What the disk prompt answers when the TPM keeps the machine secret for
/// `failure`.
#[must_use]
pub fn unreleased(failure: Failure) -> Failure {
    match failure {
        "boot options" | NOT_STARTED => failure,
        _ => "tpm changed",
    }
}

/// The code the shell gets for a failure; the detailed reason stays here.
#[must_use]
pub fn code(failure: Failure) -> account::Failure {
    use account::Failure as Code;
    match failure {
        "bad request" => Code::BadRequest,
        "bad name" => Code::BadName,
        "exists" => Code::Exists,
        "not found" => Code::NotFound,
        "locked" => Code::Locked,
        "wrong password" => Code::WrongPassword,
        "too many attempts, wait" => Code::TooManyAttempts,
        "too many unlocked" => Code::TooManyUnlocked,
        "too large" => Code::TooLarge,
        "past the end" => Code::PastTheEnd,
        "tampered" | "corrupt seal" | "older account format" => Code::Tampered,
        "storage" => Code::Storage,
        "storage full" => Code::StorageFull,
        "storage device" => Code::StorageDevice,
        "storage corrupt" => Code::StorageCorrupt,
        "no storage" => Code::NoStorage,
        "weak password" => Code::WeakPassword,
        "short without a tpm" => Code::ShortWithoutTpm,
        "tpm changed" => Code::TpmChanged,
        "reseal" => Code::Reseal,
        "boot options" => Code::BootOptions,
        "first unlock" => Code::FirstUnlock,
        "out of step" => Code::OutOfStep,
        "only read" => Code::OnlyRead,
        "wrong code" => Code::WrongCode,
        "opened by recovery code" => Code::OpenedByCode,
        "bad time" => Code::BadTime,
        MISTYPED => Code::MistypedKey,
        DEVICE_PHRASE => Code::DevicePhrase,
        _ => Code::Unavailable,
    }
}

/// Why the time service did not set the time.
#[must_use]
pub fn unset(why: NotSet) -> Failure {
    match why {
        Fault::Failed(clock::Failure::Refused) => "bad time",
        _ => "no time service",
    }
}

/// Why the TPM did not make the writer persistent: no room for another
/// persistent object, an owner hierarchy with an auth value, as another
/// system may set, or another refusal.
#[must_use]
pub fn persist(code: u32) -> Failure {
    if code == adkos_tpm::NV_SPACE {
        "tpm full"
    } else if adkos_tpm::refused_auth(code) {
        "owner auth set"
    } else {
        "refused"
    }
}

/// Why the TPM refused to read the release index for a writer:
/// [`NOT_HELD`] when the index is missing or the session's HMAC, which
/// covers the index's name and so its writer, does not match, as for an
/// index another writer defined; any other code is a plain refusal.
#[must_use]
pub fn read(code: u32) -> Failure {
    if adkos_tpm::index_missing(code) || adkos_tpm::refused_auth(code) {
        NOT_HELD
    } else {
        "refused"
    }
}

#[cfg(test)]
mod tests {
    use account::Failure as Code;

    use super::*;

    #[test]
    fn a_time_that_is_refused_is_told_from_no_service() {
        let refused = unset(Fault::Failed(clock::Failure::Refused));
        assert_eq!(code(refused), Code::BadTime);
        let gone = unset(Fault::Channel(crate::Error::PeerClosed));
        assert_eq!(code(gone), Code::Unavailable);
    }

    #[test]
    fn every_reason_a_person_can_act_on_has_a_code_of_its_own() {
        for (failure, answer) in [
            ("bad request", Code::BadRequest),
            ("bad name", Code::BadName),
            ("exists", Code::Exists),
            ("not found", Code::NotFound),
            ("locked", Code::Locked),
            ("wrong password", Code::WrongPassword),
            ("too many attempts, wait", Code::TooManyAttempts),
            ("too many unlocked", Code::TooManyUnlocked),
            ("too large", Code::TooLarge),
            ("past the end", Code::PastTheEnd),
            ("tampered", Code::Tampered),
            ("corrupt seal", Code::Tampered),
            ("older account format", Code::Tampered),
            ("storage", Code::Storage),
            ("storage full", Code::StorageFull),
            ("storage device", Code::StorageDevice),
            ("storage corrupt", Code::StorageCorrupt),
            ("no storage", Code::NoStorage),
            ("weak password", Code::WeakPassword),
            ("short without a tpm", Code::ShortWithoutTpm),
            ("tpm changed", Code::TpmChanged),
            ("reseal", Code::Reseal),
            ("boot options", Code::BootOptions),
            ("first unlock", Code::FirstUnlock),
            ("out of step", Code::OutOfStep),
            ("bad time", Code::BadTime),
            ("mistyped recovery key", Code::MistypedKey),
            ("device phrase", Code::DevicePhrase),
            ("only read", Code::OnlyRead),
            ("wrong code", Code::WrongCode),
            ("opened by recovery code", Code::OpenedByCode),
            ("no memory", Code::Unavailable),
            ("anything else", Code::Unavailable),
        ] {
            assert_eq!(code(failure), answer, "{failure}");
        }
    }

    #[test]
    fn a_secret_kept_back_means_a_changed_tpm_unless_the_boot_had_options() {
        assert_eq!(unreleased("boot options"), "boot options");
        assert_eq!(unreleased("refused"), "tpm changed");
    }

    #[test]
    fn the_tpms_codes_say_why_the_writer_was_not_kept_or_the_index_not_read() {
        const BAD_AUTH: u32 = 0x9a2;
        const NO_HANDLE: u32 = 0x28b;
        assert_eq!(persist(adkos_tpm::NV_SPACE), "tpm full");
        assert_eq!(persist(BAD_AUTH), "owner auth set");
        assert_eq!(persist(1), "refused");
        assert_eq!(read(NO_HANDLE), NOT_HELD);
        assert_eq!(read(BAD_AUTH), NOT_HELD);
        assert_eq!(read(1), "refused");
    }
}
