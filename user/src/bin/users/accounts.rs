//! The accounts themselves: their records, homes and keys, and the sessions
//! open for them.
//!
//! Attack: pending AUD-2, account logic moved to a library with host tests

#![forbid(unsafe_code)]

use alloc::string::String;

use adkos_crypto::Secret;
use adkos_user::{channel, clock, protocol, release};
use adkos_vault::account::manage::{Accounts, Owner};
use adkos_vault::account::{self as records, Attempt, NO_MEMORY, Record};
use adkos_vault::attempts::Attempts;
use adkos_vault::{COST, Key};

use super::files::Files;
use super::tpm::Tpm;
use super::{Failure, Service, fill_random, short_of_memory};

/// A session channel and the account it serves, with the protocol level
/// agreed on it.
pub(super) struct UserSession {
    pub(super) channel: u64,
    pub(super) name: String,
    pub(super) wire: protocol::Session,
}

fn on_disk<'a>(
    files: &'a Files,
    tpm: &'a mut Option<Tpm>,
) -> Accounts<'a, Files, impl FnMut(&mut [u8]) -> Result<(), Failure>> {
    Accounts {
        store: files,
        random: |bytes: &mut [u8]| fill_random(tpm, bytes),
        cost: COST,
    }
}

/// The key `attempt` opens, told apart on the console when there was no
/// memory to try it.
fn check(
    files: &Files,
    attempts: &mut Attempts,
    attempt: Attempt<'_>,
) -> Result<Secret<Key>, Failure> {
    records::check(files, attempts, clock, attempt, COST).map_err(|failure| {
        if failure == NO_MEMORY {
            short_of_memory()
        } else {
            failure
        }
    })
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
        check(&self.files, &mut self.attempts, attempt)
    }

    pub(super) fn forget(&mut self, name: &str) {
        self.end_sessions(name);
        self.keys.forget(name);
    }

    /// The accounts on the disk, with new keys and codes from the kernel's
    /// entropy and the TPM's.
    pub(super) fn accounts(
        &mut self,
    ) -> Accounts<'_, Files, impl FnMut(&mut [u8]) -> Result<(), Failure>> {
        on_disk(&self.files, &mut self.tpm)
    }

    /// The first unlock of the pending account `owner`, which `code` proves.
    /// Answers its recovery code and key.
    pub(super) fn claim(
        &mut self,
        owner: Owner<'_>,
        code: &str,
    ) -> Result<(Secret<String>, Secret<Key>), Failure> {
        let Self {
            files,
            tpm,
            attempts,
            keys,
            ..
        } = self;
        let attempt = Attempt {
            name: owner.name,
            record: Record::Pending,
            password: code.as_bytes(),
            machine: owner.machine,
        };
        on_disk(files, tpm).claim(owner, || {
            check(files, attempts, attempt)?;
            keys.room_for(owner.name)
        })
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
