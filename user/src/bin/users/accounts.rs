//! The accounts themselves: their records, homes and keys, and the sessions
//! open for them.
//!
//! Attack: pending AUD-2, account logic moved to a library with host tests

#![forbid(unsafe_code)]

use alloc::string::String;

use adkos_crypto::Secret;
use adkos_user::{channel, clock, protocol, release};
use adkos_vault::account::{self as records, Attempt, NO_MEMORY, Record, machine_tag, path};
use adkos_vault::{COST, KEY, Key, RECOVERY, WRAP_RANDOM};

use super::{Failure, ROOT, Service, short_of_memory, shown};

/// A session channel and the account it serves, with the protocol level
/// agreed on it.
pub(super) struct UserSession {
    pub(super) channel: u64,
    pub(super) name: String,
    pub(super) wire: protocol::Session,
}

impl Service {
    pub(super) fn check(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
        record: Record,
    ) -> Result<Secret<Key>, Failure> {
        let attempt = Attempt {
            name,
            record,
            password: password.as_bytes(),
            machine,
        };
        records::check(&self.files, &mut self.attempts, clock, attempt, COST).map_err(|failure| {
            if failure == NO_MEMORY {
                short_of_memory()
            } else {
                failure
            }
        })
    }

    /// Wraps `key` under `password` with `machine` and under the recovery
    /// `code` alone, and records the machine, so the code still recovers the
    /// account once the TPM releases a new machine secret. The `key` record
    /// is written last, as it ends a first unlock (see `is_pending`): a claim
    /// cut short before it is claimed again, never left without a recovery.
    pub(super) fn bind(
        &mut self,
        name: &str,
        password: &str,
        code: &str,
        machine: &[u8],
        key: &Key,
    ) -> Result<(), Failure> {
        self.files
            .write(&path(name, "machine"), &machine_tag(machine))?;
        self.rewrap(name, code, &[], key, Record::Recovery)?;
        self.rewrap(name, password, machine, key, Record::Key)
    }

    pub(super) fn rewrap(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
        key: &Key,
        record: Record,
    ) -> Result<(), Failure> {
        let random = self.random::<WRAP_RANDOM>()?;
        let attempt = Attempt {
            name,
            record,
            password: password.as_bytes(),
            machine,
        };
        records::rewrap(&self.files, attempt, key, &random, COST)
    }

    pub(super) fn forget(&mut self, name: &str) {
        self.end_sessions(name);
        self.keys.forget(name);
    }

    /// Creates account `name`, locked; answers its recovery code and its key.
    pub(super) fn create(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
    ) -> Result<(Secret<String>, Secret<Key>), Failure> {
        self.make_home(name)?;
        self.new_key(name, password, machine)
    }

    /// Creates account `name` waiting for its first unlock: its record
    /// `pending` wraps a throwaway key under a one-use code, so the code
    /// proves the user at that unlock and never opens the key `claim` makes.
    /// Answers the code.
    pub(super) fn create_pending(
        &mut self,
        name: &str,
        machine: &[u8],
    ) -> Result<Secret<String>, Failure> {
        self.make_home(name)?;
        let code = self.new_code()?;
        self.files
            .write(&path(name, "machine"), &machine_tag(machine))?;
        let throwaway = self.random_secret::<KEY>()?;
        self.rewrap(
            name,
            code.expose(),
            machine,
            throwaway.expose(),
            Record::Pending,
        )?;
        Ok(code)
    }

    /// The first unlock of a pending account: `code` proves its user, who
    /// gets a new key, wrapped under `password` and a new recovery code that
    /// only they see. Answers that recovery code and the key.
    pub(super) fn claim(
        &mut self,
        name: &str,
        code: &str,
        password: &str,
        machine: &[u8],
    ) -> Result<(Secret<String>, Secret<Key>), Failure> {
        if !self.is_pending(name)? {
            return Err(if self.exists(name)? {
                "exists"
            } else {
                "not found"
            });
        }
        self.check(name, code, machine, Record::Pending)?;
        self.keys.room_for(name)?;
        let claimed = self.new_key(name, password, machine)?;
        self.files.remove(&path(name, Record::Pending.file()))?;
        Ok(claimed)
    }

    /// Makes the home of a new account `name`, with no key yet.
    fn make_home(&mut self, name: &str) -> Result<(), Failure> {
        if self.exists(name)? {
            return Err("exists");
        }
        self.files.directory(&alloc::format!("{ROOT}/{name}"))?;
        self.files
            .directory(&alloc::format!("{ROOT}/{name}/files"))?;
        self.files
            .write(&path(name, "failures"), &0u32.to_le_bytes())
    }

    /// Gives account `name` a new random key, bound to `password` and
    /// `machine` and to a new recovery code; answers the code and the key.
    fn new_key(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
    ) -> Result<(Secret<String>, Secret<Key>), Failure> {
        let key = self.random_secret::<KEY>()?;
        let code = self.new_code()?;
        self.bind(name, password, code.expose(), machine, key.expose())?;
        Ok((code, key))
    }

    pub(super) fn new_code(&mut self) -> Result<Secret<String>, Failure> {
        let random = self.random_secret::<RECOVERY>()?;
        let code = adkos_vault::recovery_code(random.expose());
        shown(code.expose())
    }

    /// Whether account `name` has a key or waits for its first unlock.
    pub(super) fn exists(&self, name: &str) -> Result<bool, Failure> {
        Ok(self.has_record(name, Record::Key)? || self.has_record(name, Record::Pending)?)
    }

    /// Whether account `name` waits for its first unlock. A `pending` record
    /// left beside a key, by a `claim` cut short, no longer counts.
    pub(super) fn is_pending(&self, name: &str) -> Result<bool, Failure> {
        Ok(!self.has_record(name, Record::Key)? && self.has_record(name, Record::Pending)?)
    }

    fn has_record(&self, name: &str, record: Record) -> Result<bool, Failure> {
        match self.files.read(&path(name, record.file())) {
            Ok(_) => Ok(true),
            Err("not found") => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    /// Unlocks account `name` with `key` and answers the far end of a new
    /// session channel for it. A session the account already had ends.
    pub(super) fn open_session(&mut self, name: &str, key: &Secret<Key>) -> Result<u64, Failure> {
        self.end_sessions(name);
        self.keys.unlock(name, key)?;
        let Ok((near, far)) = channel() else {
            self.keys.lock(name);
            return Err("no memory");
        };
        self.sessions.push(UserSession {
            channel: near,
            name: String::from(name),
            wire: protocol::Session::default(),
        });
        Ok(far)
    }

    /// Ends the session on `channel`, and locks its account unless another
    /// session still serves it.
    pub(super) fn end_session(&mut self, channel: u64) {
        let Some(at) = self
            .sessions
            .iter()
            .position(|session| session.channel == channel)
        else {
            return;
        };
        let session = self.sessions.remove(at);
        release(session.channel);
        if !self.sessions.iter().any(|other| other.name == session.name) {
            self.keys.lock(&session.name);
        }
    }

    /// Closes every session of account `name`, which locks it.
    fn end_sessions(&mut self, name: &str) {
        self.sessions.retain(|session| {
            let ended = session.name == name;
            if ended {
                release(session.channel);
            }
            !ended
        });
        self.keys.lock(name);
    }
}
