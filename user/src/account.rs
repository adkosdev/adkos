//! Calls to the users service over the `account` protocol, at its first level.
//!
//! Attack: pending AUD-2, account logic moved to a library with host tests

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
        |bytes, handles| request.encode(protocol::CALL, SINCE, bytes, handles),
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
        Failure::WeakPassword => "weak password, use eight characters with letters and digits",
        Failure::TpmChanged => "tpm changed, type the recovery code",
        Failure::BootOptions => {
            "boot options keep the tpm secret: remove them or type the recovery code"
        }
        Failure::Reseal => "tpm changed, the disk recovery code seals the disk again",
        Failure::FirstUnlock => "first unlock, set a password",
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

#[cfg(test)]
mod tests {
    use adkos_wire::Text;

    use super::*;

    #[test]
    fn only_a_request_about_an_account_names_one() {
        let unlock = UnlockRequest::default().with_name(Text("ana"));
        let remove = RemoveRequest::default().with_name(Text("bob"));
        assert_eq!(name_of(&Request::Unlock(unlock)), "ana");
        assert_eq!(name_of(&Request::Remove(remove)), "bob");
        assert_eq!(name_of(&Request::Disk(DiskRequest::default())), "");
    }
}
