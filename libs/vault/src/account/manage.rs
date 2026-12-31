//! Making, claiming, binding and removing accounts: the order in which their
//! records are written, so that a power loss after any write leaves an
//! account that works, one still to be claimed, or none. Two steps cut short
//! are asked for again: a removal, whose account may have lost its files and
//! recovery code, and a recovery on a new machine secret, whose account opens
//! only with the code.
//!
//! Attack: `mutants libs/vault/src/account/manage.rs`

use alloc::format;
use alloc::string::String;

use adkos_crypto::{Cost, Secret};

use super::{
    Attempt, Failure, NOT_FOUND, OLDER, ROOT, Record, Store, TAMPERED, TPM_CHANGED, WAIT,
    WORDS_VERSION, WRONG, bound_to, machine_tag, path, recovery_tie, rewrap, wrapped,
};
use crate::{KEY, Key, RECOVERY, WRAP_RANDOM, home, recovery_code};

/// The account is there already.
pub const EXISTS: Failure = "exists";

/// A store that also holds each account's directory.
pub trait Homes: Store {
    /// Makes the directory `path`, which may be there already.
    fn directory(&self, path: &str) -> Result<(), Failure>;
    /// Removes the file or the empty directory at `path`, with a key or without,
    /// which may be gone already.
    fn remove(&self, path: &str) -> Result<(), Failure>;
    /// Removes every file in the directory with a key at `path`, which may be
    /// gone already. It takes no key of the account.
    fn empty(&self, path: &str) -> Result<(), Failure>;
}

/// Whether the machine's owner may still remove an account whose own password
/// failed as `failure` says: a wrong or delayed one, or an account that no
/// password opens. Storage or memory that failed is not the account's doing.
#[must_use]
pub fn owner_may_remove(failure: Failure) -> bool {
    [WRONG, WAIT, TPM_CHANGED, NOT_FOUND, TAMPERED, OLDER].contains(&failure)
}

/// What the records of an account say of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It waits for its first unlock.
    Pending,
    /// It has a key.
    Ready,
    /// No password opens it: its record is damaged or older, or it has none,
    /// since its making or its removal was cut short.
    Broken,
}

/// An account and what binds its key: its password and the machine secret.
#[derive(Clone, Copy)]
pub struct Owner<'a> {
    pub name: &'a str,
    pub password: &'a str,
    pub machine: &'a [u8],
}

/// Shows the name only: the password and machine secret stay out of any log.
impl core::fmt::Debug for Owner<'_> {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Owner")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The accounts in `store`, whose new keys and codes come from `random`,
/// which fills a buffer, and whose records are wrapped at `cost`.
#[derive(Debug)]
pub struct Accounts<'a, S, R> {
    pub store: &'a S,
    pub random: R,
    pub cost: Cost,
}

impl<S: Homes, R: FnMut(&mut [u8]) -> Result<(), Failure>> Accounts<'_, S, R> {
    /// Whether account `name` has a key or waits for its first unlock.
    pub fn exists(&self, name: &str) -> Result<bool, Failure> {
        Ok(self.has_record(name, Record::Key)? || self.has_record(name, Record::Pending)?)
    }

    /// Whether account `name` waits for its first unlock. A `pending` record
    /// left beside a key, by a [`Self::claim`] cut short, no longer counts.
    pub fn is_pending(&self, name: &str) -> Result<bool, Failure> {
        Ok(!self.has_record(name, Record::Key)? && self.has_record(name, Record::Pending)?)
    }

    /// What the records of account `name` say of it. Storage or memory that
    /// failed is not the account's doing, so it is a failure here.
    pub fn standing(&self, name: &str) -> Result<Standing, Failure> {
        let records = [
            (Record::Key, Standing::Ready),
            (Record::Pending, Standing::Pending),
        ];
        for (record, standing) in records {
            let read = self.store.read(&path(name, record.file()));
            match read.and_then(|bytes| wrapped(&bytes).map(drop)) {
                Ok(()) => return Ok(standing),
                Err(NOT_FOUND) => {}
                Err(TAMPERED | OLDER) => return Ok(Standing::Broken),
                Err(failure) => return Err(failure),
            }
        }
        Ok(Standing::Broken)
    }

    fn has_record(&self, name: &str, record: Record) -> Result<bool, Failure> {
        match self.store.read(&path(name, record.file())) {
            Ok(_) => Ok(true),
            Err(NOT_FOUND) => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    /// Creates the account `owner`, locked; answers its recovery code and its
    /// key.
    pub fn create(&mut self, owner: Owner<'_>) -> Result<(Secret<String>, Secret<Key>), Failure> {
        self.make_home(owner.name)?;
        self.new_key(owner)
    }

    /// Creates account `name` waiting for its first unlock: its record
    /// `pending` wraps a throwaway key under a one-use code, so the code
    /// proves the user at that unlock and never opens the key
    /// [`Self::claim`] makes. Answers the code.
    pub fn create_pending(
        &mut self,
        name: &str,
        machine: &[u8],
    ) -> Result<Secret<String>, Failure> {
        self.make_home(name)?;
        let code = self.new_code()?;
        self.store
            .write(&path(name, "machine"), &machine_tag(machine))?;
        let throwaway = self.random_secret::<KEY>()?;
        let attempt = Attempt {
            name,
            record: Record::Pending,
            password: code.expose().as_bytes(),
            machine,
        };
        self.wrap(attempt, throwaway.expose())?;
        Ok(code)
    }

    /// The first unlock of the pending account `owner`, once `prove` accepts
    /// its one-use code: a new key, wrapped under the owner's password and a
    /// new recovery code that only they see. Answers that recovery code and
    /// the key.
    pub fn claim(
        &mut self,
        owner: Owner<'_>,
        prove: impl FnOnce() -> Result<(), Failure>,
    ) -> Result<(Secret<String>, Secret<Key>), Failure> {
        if !self.is_pending(owner.name)? {
            return Err(if self.exists(owner.name)? {
                EXISTS
            } else {
                NOT_FOUND
            });
        }
        prove()?;
        let claimed = self.new_key(owner)?;
        self.store
            .remove(&path(owner.name, Record::Pending.file()))?;
        Ok(claimed)
    }

    /// Makes the home of a new account `name`, with no key yet and without
    /// the `recovery` record a removal cut short may have left there.
    fn make_home(&self, name: &str) -> Result<(), Failure> {
        if self.exists(name)? {
            return Err(EXISTS);
        }
        self.store.remove(&path(name, Record::Recovery.file()))?;
        self.store.directory(&format!("{ROOT}/{name}"))?;
        self.store
            .write(&path(name, "failures"), &0u32.to_le_bytes())
    }

    /// Gives the account `owner` a new random key, bound to a new recovery
    /// code too; answers the code and the key.
    fn new_key(&mut self, owner: Owner<'_>) -> Result<(Secret<String>, Secret<Key>), Failure> {
        let key = self.random_secret::<KEY>()?;
        let code = self.new_code()?;
        self.bind(owner, code.expose(), key.expose())?;
        Ok((code, key))
    }

    /// Wraps `key` for `owner` and under the recovery `code` alone, and
    /// records the machine, so the code still recovers the account once the
    /// TPM releases a new machine secret. The `key` record is written last, as
    /// it ends a first unlock (see [`Self::is_pending`]): a claim cut short
    /// before it is claimed again, never left without a recovery.
    pub fn bind(&mut self, owner: Owner<'_>, code: &str, key: &Key) -> Result<(), Failure> {
        self.store
            .write(&path(owner.name, "machine"), &machine_tag(owner.machine))?;
        self.set_recovery(owner.name, code, &[], key)?;
        self.set_password(owner, key)
    }

    /// Gives the account `owner`, whose recovery `code` opened `key`, its new password and
    /// this machine. The `recovery` record stays as it is when words open it, since it is
    /// of no machine: wrapped again under what was typed, it would no longer open with
    /// the same words typed in another way.
    pub fn recover(&mut self, owner: Owner<'_>, code: &str, key: &Key) -> Result<(), Failure> {
        let recovery = self
            .store
            .read(&path(owner.name, Record::Recovery.file()))?;
        if recovery.first() != Some(&WORDS_VERSION) {
            return self.bind(owner, code, key);
        }
        self.store
            .write(&path(owner.name, "machine"), &machine_tag(owner.machine))?;
        self.set_password(owner, key)
    }

    /// Wraps `key` under the password and machine secret of `owner`.
    pub fn set_password(&mut self, owner: Owner<'_>, key: &Key) -> Result<(), Failure> {
        let attempt = Attempt {
            name: owner.name,
            record: Record::Key,
            password: owner.password.as_bytes(),
            machine: owner.machine,
        };
        self.wrap(attempt, key)
    }

    /// Gives account `name`, whose key is `key`, a new recovery code in place
    /// of the one it had, and answers it.
    pub fn renew_recovery(
        &mut self,
        name: &str,
        machine: &[u8],
        key: &Key,
    ) -> Result<Secret<String>, Failure> {
        let code = self.new_code()?;
        let tie = recovery_tie(bound_to(self.store, name, machine)?, machine);
        self.set_recovery(name, code.expose(), tie, key)?;
        Ok(code)
    }

    fn set_recovery(
        &mut self,
        name: &str,
        code: &str,
        tie: &[u8],
        key: &Key,
    ) -> Result<(), Failure> {
        let attempt = Attempt {
            name,
            record: Record::Recovery,
            password: code.as_bytes(),
            machine: tie,
        };
        self.wrap(attempt, key)
    }

    /// Removes account `name` and its files. The records that open it go
    /// before its key, so that a removal cut short is asked for again, or
    /// leaves nothing that opens a new account of the same name.
    pub fn remove(&self, name: &str) -> Result<(), Failure> {
        let home = path(name, home::DIRECTORY);
        self.store.empty(&home)?;
        self.store.remove(&home)?;
        for record in [Record::Recovery, Record::Pending, Record::Key] {
            self.store.remove(&path(name, record.file()))?;
        }
        for file in ["failures", "machine"] {
            self.store.remove(&path(name, file))?;
        }
        self.store.remove(&format!("{ROOT}/{name}"))
    }

    fn wrap(&mut self, attempt: Attempt<'_>, key: &Key) -> Result<(), Failure> {
        let mut random = [0; WRAP_RANDOM];
        (self.random)(&mut random)?;
        rewrap(self.store, attempt, key, &random, self.cost)
    }

    fn new_code(&mut self) -> Result<Secret<String>, Failure> {
        let random = self.random_secret::<RECOVERY>()?;
        let code = recovery_code(random.expose());
        core::str::from_utf8(code.expose())
            .map(|text| Secret::new(String::from(text)))
            .map_err(|_| "output")
    }

    fn random_secret<const N: usize>(&mut self) -> Result<Secret<[u8; N]>, Failure> {
        let mut secret = Secret::unfilled();
        (self.random)(secret.expose_mut())?;
        Ok(secret)
    }
}

#[cfg(test)]
mod tests;
