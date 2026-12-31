//! The password checks of the users service, apart from its system calls so
//! that they run on the host. An account `name` keeps its records under
//! `/users/<name>/`: `key` (the account key under its password and the
//! machine secret), `recovery` (under its recovery code), `pending` (under a
//! one-use code until its first unlock), `machine` (a tag of the machine
//! secret it was bound to) and `failures` (wrong attempts in a row).
//!
//! The three records that wrap the key start with a format version byte,
//! [`RECORD_VERSION`], then hold the wrapped key ([`crate::RECORD`] bytes).
//! A `recovery` record of [`WORDS_VERSION`] is wrapped under the 32 bytes that 24
//! words say, and not under the text of a code.
//! A record of any other version or size is refused, and one made before
//! records had a version answers [`OLDER`]: such an account is made again,
//! as no volume made then holds real data (see docs/naming.md).
//!
//! A wrong attempt is counted on disk before the password is tried, so a
//! guesser who cuts the service off mid-check has still spent the attempt.
//! The `failures` file is made with the account, so that a full volume
//! cannot stop failures being counted.
//!
//! Attack: `mutants libs/vault/src/*.rs`

pub mod manage;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_bytes::le;
use adkos_crypto::{Cost, Secret};

use crate::attempts::{self, Attempts};
use crate::phrase::{self, Kind, Misread, PHRASE};
use crate::{Key, WRAP_RANDOM};

/// Why a check failed: the users service's reason, which it maps to a code.
pub type Failure = &'static str;

/// Where an account keeps its records.
pub const ROOT: &str = "/users";

/// A wrong password, or a code that opens nothing.
pub const WRONG: Failure = "wrong password";
/// Too many wrong attempts in a row: the next must wait.
pub const WAIT: Failure = "too many attempts, wait";
/// There was no memory to check the password, so it was neither right nor
/// wrong and did not count as an attempt.
pub const NO_MEMORY: Failure = "no memory";
/// What was typed is not the words of a recovery key: a mistake that tells nothing of the
/// right one and is no attempt.
pub const MISTYPED: Failure = "mistyped recovery key";
/// The words typed are a device phrase, which is no attempt either.
pub const DEVICE_PHRASE: Failure = "device phrase";
/// A file that holds a value of the wrong size or version.
pub const TAMPERED: Failure = "tampered";
/// A record made before records had a version.
pub const OLDER: Failure = "older account format";
/// The account is bound to a machine secret this boot does not release.
pub const TPM_CHANGED: Failure = "tpm changed";
/// A name [`valid`] refuses.
pub const BAD_NAME: Failure = "bad name";
/// What the store answers for a path that does not exist.
pub const NOT_FOUND: Failure = "not found";

/// The format of the records that wrap an account's key.
pub const RECORD_VERSION: u8 = 1;
/// The format of a `recovery` record whose secret is written as words. It is a prototype:
/// it is read here, and nothing makes one yet (`docs/authority.md`, A user's recovery
/// key).
pub const WORDS_VERSION: u8 = 2;
/// The size of such a record on disk: its version, then the wrapped key.
pub const RECORD_SIZE: usize = 1 + crate::RECORD;

const MACHINE_TAG: &[u8] = b"adkos machine tag";
const MAX_NAME: usize = 32;

/// The files the records live in.
pub trait Store {
    /// The whole file at `path`, or [`NOT_FOUND`].
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure>;
    /// Replaces the file at `path` with `data`.
    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure>;
}

/// Whether `name` can name an account: 1 to 32 ASCII letters, digits, `-`
/// or `_`, so it never holds a `/`.
#[must_use]
pub fn valid(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The path of the record `record` of account `name`.
#[must_use]
pub fn path(name: &str, record: &str) -> String {
    format!("{ROOT}/{name}/{record}")
}

/// A record that wraps an account's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// Under the password and the machine secret.
    Key,
    /// Under the recovery code.
    Recovery,
    /// Under a one-use code, until the first unlock.
    Pending,
}

impl Record {
    /// The file the record is kept in, under the account's directory.
    #[must_use]
    pub const fn file(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::Recovery => "recovery",
            Self::Pending => "pending",
        }
    }
}

/// What a record of account `name` is wrapped with besides its secret: the
/// name, the record's kind and the format version, so that a copy of one
/// record put in place of another, under another account or with another
/// version byte, opens nothing.
#[must_use]
pub fn wrap_context(name: &str, record: Record) -> String {
    context(name, record, RECORD_VERSION)
}

fn context(name: &str, record: Record, version: u8) -> String {
    format!("{name}/{}/{version}", record.file())
}

/// The wrapped key a record on disk holds: [`OLDER`] for a record made
/// before records had a version, [`TAMPERED`] for any other version or size.
pub fn wrapped(record: &[u8]) -> Result<&[u8], Failure> {
    match record.split_first() {
        Some((&RECORD_VERSION, wrapped)) if wrapped.len() == crate::RECORD => Ok(wrapped),
        _ if record.len() == crate::RECORD => Err(OLDER),
        _ => Err(TAMPERED),
    }
}

/// What opens a record on disk.
struct Opening<'a> {
    context: String,
    /// The bytes that were typed, or that the words typed say.
    secret: Secret<Vec<u8>>,
    /// The machine secret, or nothing.
    machine: &'a [u8],
    wrapped: &'a [u8],
}

fn opened_with<'a>(
    name: &str,
    record: Record,
    typed: &[u8],
    machine: &'a [u8],
    sealed: &'a [u8],
) -> Result<Opening<'a>, Failure> {
    match (record, sealed.split_first()) {
        (Record::Recovery, Some((&WORDS_VERSION, sealed))) if sealed.len() == crate::RECORD => {
            let words = str::from_utf8(typed).map_err(|_| MISTYPED)?;
            let secret = phrase::read(words, Kind::User).map_err(|misread| match misread {
                Misread::Other(_) => DEVICE_PHRASE,
                _ => MISTYPED,
            })?;
            Ok(Opening {
                context: context(name, record, WORDS_VERSION),
                secret: Secret::new(secret.expose().to_vec()),
                machine: &[],
                wrapped: sealed,
            })
        }
        _ => Ok(Opening {
            context: wrap_context(name, record),
            secret: Secret::new(typed.to_vec()),
            machine,
            wrapped: wrapped(sealed)?,
        }),
    }
}

/// A tag that names a machine secret without revealing it.
#[must_use]
pub fn machine_tag(machine: &[u8]) -> [u8; 32] {
    let mut tag = [0; 32];
    tag.copy_from_slice(&adkos_crypto::derive(machine, MACHINE_TAG, b"")[..32]);
    tag
}

/// The machine secret a `recovery` record is wrapped with: none for an
/// account that records its machine, so the code outlives a TPM change, and
/// `machine` for an older account that does not.
#[must_use]
pub fn recovery_tie(bound: Option<bool>, machine: &[u8]) -> &[u8] {
    if bound.is_some() { &[] } else { machine }
}

/// Whether account `name` is bound to `machine`, or `None` for an account
/// made before accounts recorded their machine.
pub fn bound_to(store: &impl Store, name: &str, machine: &[u8]) -> Result<Option<bool>, Failure> {
    match store.read(&path(name, "machine")) {
        Ok(tag) => Ok(Some(tag == machine_tag(machine))),
        Err(NOT_FOUND) => Ok(None),
        Err(failure) => Err(failure),
    }
}

/// A password attempt on one record of an account.
#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub name: &'a str,
    pub record: Record,
    pub password: &'a [u8],
    pub machine: &'a [u8],
}

/// Shows the account and record only: the password and machine secret stay out
/// of any log.
impl core::fmt::Debug for Attempt<'_> {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Attempt")
            .field("name", &self.name)
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

/// The key `attempt` opens. Refuses before anything else a name that is
/// not [`valid`], and while the account's wrong attempts must wait; refuses
/// uncounted a record of another version or size ([`wrapped`]), on which no
/// password is tried; counts
/// the attempt on disk before trying the password, and refuses if it
/// cannot; clears the count once the password is right, and puts it back
/// when there was no memory to try it. `clock` gives the
/// time, read again after the password is tried, so a wait starts once the
/// slow hash has ended.
pub fn check(
    store: &impl Store,
    waits: &mut Attempts,
    clock: impl Fn() -> u64,
    attempt: Attempt<'_>,
    cost: Cost,
) -> Result<Secret<Key>, Failure> {
    let Attempt {
        name,
        record,
        password,
        machine,
    } = attempt;
    if !valid(name) {
        return Err(BAD_NAME);
    }
    let counter = path(name, "failures");
    let failures = failures(store, &counter)?;
    if waits.waiting(name, failures, clock()) {
        return Err(WAIT);
    }
    let machine = match (bound_to(store, name, machine)?, record) {
        (Some(false), Record::Key | Record::Pending) => return Err(TPM_CHANGED),
        (bound, Record::Recovery) => recovery_tie(bound, machine),
        _ => machine,
    };
    let sealed = store.read(&path(name, record.file()))?;
    let opening = opened_with(name, record, password, machine, &sealed)?;
    store
        .write(&counter, &failures.saturating_add(1).to_le_bytes())
        .map_err(|_| WAIT)?;
    let opened = crate::unlock(
        &opening.context,
        opening.secret.expose(),
        opening.machine,
        opening.wrapped,
        cost,
    );
    let key = match opened {
        Ok(key) => key,
        Err(crate::Refused::NoMemory) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a count left at one more only makes the next attempt as strict as after one more failure"
            )]
            let _ = store.write(&counter, &failures.to_le_bytes());
            return Err(NO_MEMORY);
        }
        Err(crate::Refused::Wrong) => {
            waits.failed(name, clock());
            return Err(WRONG);
        }
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a count left at one more only makes the next attempt as strict as after one more failure"
    )]
    let _ = store.write(&counter, &0u32.to_le_bytes());
    waits.forget(name);
    Ok(key)
}

/// The wrong attempts in a row the file at `counter` records: none while it
/// does not exist.
fn failures(store: &impl Store, counter: &str) -> Result<u32, Failure> {
    match store.read(counter) {
        Ok(bytes) => Ok(le::u32(bytes.try_into().map_err(|_| TAMPERED)?)),
        Err(NOT_FOUND) => Ok(0),
        Err(failure) => Err(failure),
    }
}

/// Wraps `key` as the record and under the secrets `attempt` names, with
/// `random` for its salt and nonce.
pub fn rewrap(
    store: &impl Store,
    attempt: Attempt<'_>,
    key: &Key,
    random: &[u8; WRAP_RANDOM],
    cost: Cost,
) -> Result<(), Failure> {
    let Attempt {
        name,
        record,
        password,
        machine,
    } = attempt;
    if !valid(name) {
        return Err(BAD_NAME);
    }
    let context = wrap_context(name, record);
    let sealed = crate::wrap(&context, password, machine, random, key, cost).ok_or("no memory")?;
    let mut data = [0; RECORD_SIZE];
    data[0] = RECORD_VERSION;
    data[1..].copy_from_slice(&sealed);
    store.write(&path(name, record.file()), &data)
}

/// Wraps `key` under the recovery key `secret` of account `name`, in place of the one it
/// had, with `random` for its salt and nonce. The user keeps `secret` as the words of
/// [`Kind::User`]. It opens the account on any machine.
pub fn set_recovery_words(
    store: &impl Store,
    name: &str,
    secret: &[u8; PHRASE],
    key: &Key,
    random: &[u8; WRAP_RANDOM],
    cost: Cost,
) -> Result<(), Failure> {
    if !valid(name) {
        return Err(BAD_NAME);
    }
    let context = context(name, Record::Recovery, WORDS_VERSION);
    let sealed = crate::wrap(&context, secret, &[], random, key, cost).ok_or(NO_MEMORY)?;
    let record = [&[WORDS_VERSION][..], &sealed].concat();
    store.write(&path(name, Record::Recovery.file()), &record)
}

/// The wait the disk prompt and the owner's proofs share: wrong attempts in
/// a row and the time of the last, kept in memory only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskAttempts {
    failures: u32,
    last: u64,
}

impl DiskAttempts {
    /// What `attempt` opens, unless it must still wait. An attempt that is
    /// [`WRONG`] is counted, a right one clears the count, and one that
    /// failed for any other reason, such as too little memory, changes
    /// nothing. `clock` gives the time, read again after the attempt, so a
    /// wait starts once the slow hash has ended.
    pub fn attempt<T>(
        &mut self,
        clock: impl Fn() -> u64,
        attempt: impl FnOnce() -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        if clock() < self.last.saturating_add(attempts::delay(self.failures)) {
            return Err(WAIT);
        }
        let opened = attempt();
        match opened {
            Ok(_) => *self = Self::default(),
            Err(WRONG) => {
                self.failures = self.failures.saturating_add(1);
                self.last = clock();
            }
            Err(_) => {}
        }
        opened
    }
}

#[cfg(test)]
mod tests;
