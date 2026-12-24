//! What a line on a user at the shell asks of the users service, and when a
//! step on one of the user's items asks the person first.
//!
//! Attack: `mutants user/src/account_line.rs`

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
/// to set. Item calls go on the account's session and name only the item;
/// `lock` needs no call, since ending the session locks the account.
#[must_use]
pub fn call_for<'r>(request: &Request<'r>, old: &'r str, new: &'r str) -> Option<Call<'r>> {
    let (old, new) = (Text(old), Text(new));
    let (name, item) = (Text(request.name), Text(request.item));
    let call = match request.action {
        Account::Create => Call::Create(CreateRequest::default().with_name(name).with_proof(old)),
        Account::Unlock => {
            Call::Unlock(UnlockRequest::default().with_name(name).with_password(old))
        }
        Account::Remove => Call::Remove(RemoveRequest::default().with_name(name).with_proof(old)),
        Account::Erase => Call::Erase(EraseRequest::default().with_item(item)),
        Account::Password => Call::Password(
            PasswordRequest::default()
                .with_name(name)
                .with_old(old)
                .with_new(new),
        ),
        Account::Get => Call::Get(GetRequest::default().with_item(item)),
        Account::Set => Call::Set(
            SetRequest::default()
                .with_item(item)
                .with_text(Text(request.text)),
        ),
        Account::Keep => Call::Keep(
            KeepRequest::default()
                .with_item(item)
                .with_text(Text(request.text)),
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

/// Whether `action` works on an item, which only the account's session reaches.
#[must_use]
pub const fn is_item(action: Account) -> bool {
    matches!(
        action,
        Account::Get | Account::Set | Account::Keep | Account::Erase
    )
}

/// Whether `action` replaces or erases an item that exists.
#[must_use]
pub const fn replaces(action: Account) -> bool {
    matches!(action, Account::Set | Account::Keep | Account::Erase)
}

/// What the shell does before a step on an item.
#[derive(Debug, PartialEq, Eq)]
pub enum ItemStep {
    Ahead,
    /// Go ahead once the person confirms this question.
    Ask(&'static str),
    /// Say why and stop.
    Refuse(Fault),
}

/// What comes before `action`, one that [`replaces`], after reading its item
/// gave `found`: an item that exists is replaced or erased only once the
/// person confirms, also when it no longer opens. A new one is written
/// without a question, and there is nothing to erase without one.
#[must_use]
pub fn item_step(action: Account, found: Result<(), Fault>) -> ItemStep {
    let erases = action == Account::Erase;
    match found {
        Ok(())
        | Err(Fault::Failed(
            Failure::Tampered
            | Failure::TooLarge
            | Failure::StorageDevice
            | Failure::StorageCorrupt,
        )) => ItemStep::Ask(if erases { "remove it" } else { "replace it" }),
        Err(Fault::Failed(Failure::NotFound)) if !erases => ItemStep::Ahead,
        Err(fault) => ItemStep::Refuse(fault),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIONS: [Account; 11] = [
        Account::Create,
        Account::Unlock,
        Account::Lock,
        Account::Remove,
        Account::Password,
        Account::Recover,
        Account::RenewRecovery,
        Account::Get,
        Account::Set,
        Account::Keep,
        Account::Erase,
    ];

    #[test]
    fn a_line_asks_for_its_own_call_with_its_own_words() {
        let (name, old, new) = (Text("ana"), Text("old"), Text("new"));
        let (item, text) = (Text("notes"), Text("words"));
        let calls = [
            Some(Call::Create(
                CreateRequest::default().with_name(name).with_proof(old),
            )),
            Some(Call::Unlock(
                UnlockRequest::default().with_name(name).with_password(old),
            )),
            None,
            Some(Call::Remove(
                RemoveRequest::default().with_name(name).with_proof(old),
            )),
            Some(Call::Password(
                PasswordRequest::default()
                    .with_name(name)
                    .with_old(old)
                    .with_new(new),
            )),
            Some(Call::Recover(
                RecoverRequest::default()
                    .with_name(name)
                    .with_code(Text("old"))
                    .with_new(new),
            )),
            Some(Call::RenewRecovery(
                RenewRecoveryRequest::default()
                    .with_name(name)
                    .with_password(old),
            )),
            Some(Call::Get(GetRequest::default().with_item(item))),
            Some(Call::Set(
                SetRequest::default().with_item(item).with_text(text),
            )),
            Some(Call::Keep(
                KeepRequest::default().with_item(item).with_text(text),
            )),
            Some(Call::Erase(EraseRequest::default().with_item(item))),
        ];
        for (action, call) in ACTIONS.into_iter().zip(calls) {
            let request = Request {
                action,
                name: "ana",
                item: "notes",
                text: "words",
            };
            assert_eq!(call_for(&request, "old", "new"), call, "{action:?}");
        }
    }

    #[test]
    fn only_an_item_that_exists_asks_before_it_changes() {
        for action in ACTIONS {
            let last = ACTIONS.iter().rposition(|&other| other == action).unwrap();
            assert_eq!(is_item(action), last >= 7, "{action:?}");
            assert_eq!(replaces(action), last >= 8, "{action:?}");
        }
        let failed = |failure| Err(Fault::Failed(failure));
        for (action, question) in [
            (Account::Set, "replace it"),
            (Account::Keep, "replace it"),
            (Account::Erase, "remove it"),
        ] {
            for found in [
                Ok(()),
                failed(Failure::Tampered),
                failed(Failure::TooLarge),
                failed(Failure::StorageDevice),
                failed(Failure::StorageCorrupt),
            ] {
                assert_eq!(item_step(action, found), ItemStep::Ask(question));
            }
            let locked = item_step(action, failed(Failure::Locked));
            assert_eq!(locked, ItemStep::Refuse(Fault::Failed(Failure::Locked)));
        }
        let missing = || failed(Failure::NotFound);
        assert_eq!(item_step(Account::Set, missing()), ItemStep::Ahead);
        assert_eq!(item_step(Account::Keep, missing()), ItemStep::Ahead);
        assert!(matches!(
            item_step(Account::Erase, missing()),
            ItemStep::Refuse(_)
        ));
    }
}
