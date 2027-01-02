//! Calls to the users service over the `account` protocol, at its first level,
//! and how it empties the directory of an account.
//!
//! Attack: pending AUD-2, account logic moved to a library with host tests

use alloc::vec::Vec;

pub use adkos_protocols::account::*;
use adkos_wire::MAX_MESSAGE;

use super::protocol;

/// Why a call did not succeed.
pub type Fault = protocol::Fault<Failure>;

/// Sends `request` to the users service on `channel` and decodes its answer as `T`.
pub fn call<'b, T: adkos_wire::Wire<'b>>(
    channel: u64,
    request: &Request<'_>,
    buffer: &'b mut [u8; MAX_MESSAGE],
    slot: &'b mut u64,
) -> Result<T, Fault> {
    protocol::ask(
        channel,
        protocol::patience::USERS,
        |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
        (buffer, slot),
        SINCE,
        Failure::from_value,
    )
}

/// The reason the shell prints for a failure.
#[must_use]
pub const fn reason(failure: Failure) -> &'static str {
    match failure {
        Failure::BadRequest => "bad request",
        Failure::BadName => "bad name",
        Failure::Exists => "exists",
        Failure::NotFound => "not found",
        Failure::Locked => "locked",
        Failure::WrongPassword => "wrong password",
        Failure::TooManyAttempts => "too many attempts, wait",
        Failure::TooManyUnlocked => "too many unlocked",
        Failure::TooLarge => "too large",
        Failure::PastTheEnd => "past the end",
        Failure::Tampered => "tampered",
        Failure::Storage => "storage",
        Failure::StorageFull => "storage full",
        Failure::StorageDevice => "storage device",
        Failure::StorageCorrupt => "storage corrupt",
        Failure::NoStorage => "no storage: the files service has ended; its last line says why",
        Failure::Unavailable => "unavailable",
        Failure::WeakPassword => {
            "weak password, use eight characters with letters and digits, or fourteen letters, not a common word"
        }
        Failure::ShortWithoutTpm => {
            "without a tpm the disk password needs fourteen characters: several words do"
        }
        Failure::TpmChanged => "tpm changed, type the recovery code",
        Failure::BootOptions => {
            "boot options keep the tpm secret: remove them or type the recovery code"
        }
        Failure::Reseal => "tpm changed, the disk recovery code seals the disk again",
        Failure::FirstUnlock => "first unlock, set a password",
        Failure::OutOfStep => "the disk is not as this machine left it",
        Failure::OnlyRead => {
            "the disk takes no writes, or refused its new seal: on this boot it can only be read"
        }
        Failure::BadTime => "the time cannot be before 2026",
        Failure::MistypedKey => {
            "that is not a recovery key: look for a word that is missing, misspelt or out of its place, and run the command again"
        }
        Failure::DevicePhrase => {
            "those are the words of the machine: run the command again and type those of the recovery key of this user"
        }
        Failure::WrongCode => "that is not the end of the code",
        Failure::OpenedByCode => {
            "the disk was opened with its recovery code, so the tpm keeps its secret: restart and type the disk password, or forgot if nobody knows it"
        }
        _ => "unknown failure",
    }
}

/// The account every request names first.
#[must_use]
pub fn name_of<'r>(request: &Request<'r>) -> &'r str {
    match *request {
        Request::Create(CreateRequest { name, .. })
        | Request::Claim(ClaimRequest { name, .. })
        | Request::Unlock(UnlockRequest { name, .. })
        | Request::Password(PasswordRequest { name, .. })
        | Request::Remove(RemoveRequest { name, .. })
        | Request::Recover(RecoverRequest { name, .. })
        | Request::RenewRecovery(RenewRecoveryRequest { name, .. }) => name.0,
        _ => "",
    }
}

/// The most pages of a directory [`remove_all`] empties, fewer under Miri.
pub const MAX_PAGES: u32 = if cfg!(miri) { 1 << 8 } else { 1 << 16 };

/// Empties a directory: `first` gives the names on its first page and says
/// whether more follow, and `remove` removes one. It asks for [`MAX_PAGES`]
/// pages at most, whatever the service that lists them answers: false says
/// that a page without names promised more, or that more followed the last.
pub fn remove_all<N, E>(
    mut first: impl FnMut() -> Result<(Vec<N>, bool), E>,
    mut remove: impl FnMut(&N) -> Result<(), E>,
) -> Result<bool, E> {
    for _ in 0..MAX_PAGES {
        let (names, more) = first()?;
        for name in &names {
            remove(name)?;
        }
        if !more {
            return Ok(true);
        }
        if names.is_empty() {
            return Ok(false);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;

    use adkos_wire::Text;

    use super::*;

    #[test]
    fn every_failure_has_a_reason_of_its_own() {
        let known = (0..100).filter_map(Failure::from_value);
        let reasons: BTreeSet<&str> = known.clone().map(reason).collect();
        assert_eq!(reasons.len(), known.count());
        assert!(!reasons.contains("unknown failure"));
    }

    #[test]
    fn only_a_request_about_an_account_names_one() {
        let unlock = UnlockRequest::default().with_name(Text("ana"));
        let remove = RemoveRequest::default().with_name(Text("bob"));
        assert_eq!(name_of(&Request::Unlock(unlock)), "ana");
        assert_eq!(name_of(&Request::Remove(remove)), "bob");
        assert_eq!(name_of(&Request::Disk(DiskRequest::default())), "");
    }
}
