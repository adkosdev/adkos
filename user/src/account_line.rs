//! What a line on a user at the shell asks of the users service, and how
//! dangerous a step on one of the user's files is.
//!
//! Attack: `mutants user/src/account_line.rs`

use adkos_shell::danger::Level;
use adkos_shell::home::{self, Action};
use adkos_shell::{Account, Request};
use adkos_wire::Text;

use crate::account::{
    CreateRequest, EraseRequest, Failure, Fault, GetRequest, KeepRequest, PasswordRequest,
    RecoverRequest, RemoveRequest, RenewRecoveryRequest, Request as Call, SetRequest,
    UnlockRequest,
};

/// The call to the users service that `request` asks for, with the secrets
/// typed at its prompts: `old` is the current password, the recovery key or
/// the proof that allows creating or removing an account, `new` the password
/// to set. `lock` needs no call, since ending the session locks the account.
#[must_use]
pub fn call_for<'r>(request: &Request<'r>, old: &'r str, new: &'r str) -> Option<Call<'r>> {
    let (name, old, new) = (Text(request.name), Text(old), Text(new));
    let call = match request.action {
        Account::Create => Call::Create(CreateRequest::default().with_name(name).with_proof(old)),
        Account::Unlock => {
            Call::Unlock(UnlockRequest::default().with_name(name).with_password(old))
        }
        Account::Remove => Call::Remove(RemoveRequest::default().with_name(name).with_proof(old)),
        Account::Password => Call::Password(
            PasswordRequest::default()
                .with_name(name)
                .with_old(old)
                .with_new(new),
        ),
        Account::Recover => Call::Recover(
            RecoverRequest::default()
                .with_name(name)
                .with_code(Text(old.0))
                .with_new(new),
        ),
        Account::RenewRecovery => Call::RenewRecovery(
            RenewRecoveryRequest::default()
                .with_name(name)
                .with_password(old),
        ),
        Account::Lock => return None,
    };
    Some(call)
}

/// The call on the account's session that `request`, a line on one of the
/// user's files, asks for.
#[must_use]
pub fn item_call<'r>(request: &home::Request<'r>) -> Call<'r> {
    let item = Text(request.item);
    match request.action {
        Action::Get => Call::Get(GetRequest::default().with_item(item)),
        Action::Set { text, keep: false } => {
            Call::Set(SetRequest::default().with_item(item).with_text(Text(text)))
        }
        Action::Set { text, keep: true } => {
            Call::Keep(KeepRequest::default().with_item(item).with_text(Text(text)))
        }
        Action::Remove => Call::Erase(EraseRequest::default().with_item(item)),
    }
}

/// The danger of a step that replaces, or that `erases`, an item that reading
/// gave as `found`: one that exists is destroyed, also when it no longer
/// opens. A new one is written over nothing, and there is nothing to erase
/// without one.
///
/// # Errors
///
/// Fails with why the item could not be read when that also stops the step.
pub fn item_level(erases: bool, found: Result<(), Fault>) -> Result<Level, Fault> {
    match found {
        Ok(())
        | Err(Fault::Failed(
            Failure::Tampered
            | Failure::TooLarge
            | Failure::StorageDevice
            | Failure::StorageCorrupt,
        )) => Ok(Level::Destructive),
        Err(Fault::Failed(Failure::NotFound)) if !erases => Ok(Level::Normal),
        Err(fault) => Err(fault),
    }
}

#[cfg(test)]
mod tests {
    use adkos_shell::danger::Care;

    use super::*;

    #[test]
    fn a_line_asks_for_its_own_call_with_its_own_words() {
        let (name, old, new) = (Text("ana"), Text("old"), Text("new"));
        for (action, call) in [
            (
                Account::Create,
                Some(Call::Create(
                    CreateRequest::default().with_name(name).with_proof(old),
                )),
            ),
            (
                Account::Unlock,
                Some(Call::Unlock(
                    UnlockRequest::default().with_name(name).with_password(old),
                )),
            ),
            (Account::Lock, None),
            (
                Account::Remove,
                Some(Call::Remove(
                    RemoveRequest::default().with_name(name).with_proof(old),
                )),
            ),
            (
                Account::Password,
                Some(Call::Password(
                    PasswordRequest::default()
                        .with_name(name)
                        .with_old(old)
                        .with_new(new),
                )),
            ),
            (
                Account::Recover,
                Some(Call::Recover(
                    RecoverRequest::default()
                        .with_name(name)
                        .with_code(Text("old"))
                        .with_new(new),
                )),
            ),
            (
                Account::RenewRecovery,
                Some(Call::RenewRecovery(
                    RenewRecoveryRequest::default()
                        .with_name(name)
                        .with_password(old),
                )),
            ),
        ] {
            let request = Request {
                action,
                name: "ana",
            };
            assert_eq!(call_for(&request, "old", "new"), call, "{action:?}");
        }
    }

    const fn set(keep: bool) -> Action<'static> {
        Action::Set {
            text: "words",
            keep,
        }
    }

    #[test]
    fn a_line_on_an_item_asks_for_its_own_call() {
        let (item, text) = (Text("notes"), Text("words"));
        for (action, call) in [
            (
                Action::Get,
                Call::Get(GetRequest::default().with_item(item)),
            ),
            (
                set(false),
                Call::Set(SetRequest::default().with_item(item).with_text(text)),
            ),
            (
                set(true),
                Call::Keep(KeepRequest::default().with_item(item).with_text(text)),
            ),
            (
                Action::Remove,
                Call::Erase(EraseRequest::default().with_item(item)),
            ),
        ] {
            let request = home::Request {
                action,
                item: "notes",
                care: Care::default(),
            };
            assert_eq!(item_call(&request), call, "{action:?}");
        }
    }

    #[test]
    fn only_an_item_that_exists_is_in_danger() {
        let failed = |failure| Err(Fault::Failed(failure));
        for erases in [false, true] {
            for found in [
                Ok(()),
                failed(Failure::Tampered),
                failed(Failure::TooLarge),
                failed(Failure::StorageDevice),
                failed(Failure::StorageCorrupt),
            ] {
                assert_eq!(item_level(erases, found), Ok(Level::Destructive));
            }
            let locked = || failed(Failure::Locked);
            assert_eq!(item_level(erases, locked()).map(drop), locked(), "{erases}");
        }
        let missing = || failed(Failure::NotFound);
        assert_eq!(item_level(false, missing()), Ok(Level::Normal));
        assert_eq!(item_level(true, missing()).map(drop), missing());
    }
}
