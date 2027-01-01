//! The requests on accounts the `users` service answers once the machine
//! secret is released: making, unlocking, changing and removing them, their
//! items, and the sessions open for them.
//!
//! Attack: `mutants user/src/account_desk.rs`, `fuzz serve_account`

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;

use adkos_crypto::{Cost, Secret};
use adkos_protocols::account::{MAX_LISTED, MESSAGE_HANDLES, Request, State};
use adkos_vault::Key;
use adkos_vault::account::manage::{Accounts, Homes, Owner, Standing, owner_may_remove};
use adkos_vault::account::{self as records, Attempt, NO_MEMORY, Record, Store, valid};
use adkos_vault::attempts::Attempts;
use adkos_vault::disk_secret::strong_pin;
use adkos_vault::file_key::Class;
use adkos_vault::header::Suite;
pub use adkos_vault::home::Random;
use adkos_vault::home::{self, Home};
use adkos_vault::keyring::Keyring;

use crate::account;
use crate::account_answers::Answer;
use crate::protocol::Session;

type Failure = &'static str;

const BAD_REQUEST: Failure = "bad request";
/// Nothing is written in the volume on this boot.
pub(crate) const ONLY_READ: Failure = "only read";

/// The accounts' files: their records, and their items.
pub trait Files: Homes {
    /// What keeps the items.
    type Items: home::Store;
    fn items(&self) -> &Self::Items;
    /// The names of the directories in [`ROOT`](records::ROOT), in any order.
    fn homes(&self) -> Result<Vec<String>, Failure>;
}

/// The clock, the channels and the log of the service.
pub trait System {
    /// Milliseconds since the start.
    fn clock(&self) -> u64;
    /// The two ends of a new channel.
    fn channel(&self) -> Option<(u64, u64)>;
    /// Lets a message to `channel` bring at most `most` handles.
    fn limit(&self, channel: u64, most: usize);
    fn release(&self, handle: u64);
    fn say(&self, line: fmt::Arguments<'_>);
}

/// A session channel and the account it serves, with the protocol level
/// agreed on it.
#[derive(Debug)]
pub struct UserSession {
    pub channel: u64,
    pub name: String,
    pub wire: Session,
}

/// The counts of wrong passwords of a volume that is only read, each under the
/// path of the file that would hold it. They go on from what the volume has.
type Counts = RefCell<BTreeMap<String, Vec<u8>>>;

/// The accounts' files on a volume that is only read: a write stays in memory,
/// for [`records::check`], which writes nothing but its counts.
struct Counted<'a, F> {
    files: &'a F,
    counts: &'a Counts,
}

impl<F: Store> Store for Counted<'_, F> {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        let count = self.counts.borrow().get(path).cloned();
        count.map_or_else(|| self.files.read(path), Ok)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        let mut counts = self.counts.borrow_mut();
        counts.insert(String::from(path), Vec::from(data));
        Ok(())
    }
}

/// The accounts, the keys of the unlocked ones and their sessions.
#[expect(
    missing_debug_implementations,
    reason = "it holds the accounts' keys, which are never printed"
)]
pub struct Desk<F, S> {
    pub files: F,
    pub(crate) system: S,
    /// What a password costs to try.
    cost: Cost,
    keys: Keyring,
    attempts: Attempts,
    sessions: Vec<UserSession>,
    /// Whether a way into an account was taken away, or may have been.
    revoked: bool,
    /// The counts of wrong passwords, once the volume is only read.
    only_read: Option<Counts>,
}

/// Says that a secret went unchecked for want of memory, which is neither
/// a right nor a wrong one and counts as no attempt, and answers why.
pub fn short_of_memory(system: &impl System) -> Failure {
    system.say(format_args!(
        "users had no memory to check the secret; it counts as no attempt, try again"
    ));
    NO_MEMORY
}

impl<F: Files, S: System> Desk<F, S> {
    pub fn new(files: F, system: S, cost: Cost) -> Self {
        let attempts = Attempts::new(system.clock());
        Self {
            files,
            system,
            cost,
            keys: Keyring::default(),
            revoked: false,
            attempts,
            sessions: Vec::new(),
            only_read: None,
        }
    }

    /// Only reads the volume from here on: accounts still unlock with their
    /// password or their recovery key, to read their items, and any other request is refused.
    pub fn only_read(&mut self) {
        self.only_read = Some(Counts::default());
    }

    /// Refuses what would write in a volume that is only read.
    ///
    /// # Errors
    ///
    /// That it is.
    pub fn check_writable(&self) -> Result<(), Failure> {
        self.only_read.as_ref().map_or(Ok(()), |_| Err(ONLY_READ))
    }

    /// The accounts on the disk, with new keys and codes from `random`.
    pub fn accounts<'d>(
        &'d self,
        random: Random<'d>,
    ) -> Accounts<'d, F, impl FnMut(&mut [u8]) -> Result<(), Failure>> {
        Accounts {
            store: &self.files,
            random: move |bytes: &mut [u8]| random(bytes),
            cost: self.cost,
        }
    }

    pub fn sessions(&self) -> &[UserSession] {
        &self.sessions
    }

    /// Keeps the protocol level agreed on the session's `channel`.
    pub fn agree(&mut self, channel: u64, wire: Session) {
        if let Some(session) = self.sessions.iter_mut().find(|s| s.channel == channel) {
            session.wire = wire;
        }
    }

    /// Answers a request on the shell's channel to create, unlock or manage
    /// an account; items are only served on a session. `prove_owner` checks
    /// that a secret is one of the machine's owner.
    pub fn handle(
        &mut self,
        request: &Request<'_>,
        machine: &[u8],
        random: Random<'_>,
        mut prove_owner: impl FnMut(&str) -> Result<(), Failure>,
    ) -> Result<Answer, Failure> {
        let name = account::name_of(request);
        if !valid(name) {
            return Err(records::BAD_NAME);
        }
        let reads = match request {
            Request::Unlock(_) => true,
            Request::Recover(recover) => recover.new.0.is_empty(),
            _ => false,
        };
        if !reads {
            self.check_writable()?;
        }
        let owner = |password| Owner {
            name,
            password,
            machine,
        };
        match request {
            Request::Create(create) => {
                let proved = prove_owner(create.proof.0);
                self.record("create", name, proved)?;
                self.accounts(random)
                    .create_pending(name, machine)
                    .map(Answer::Pending)
            }
            Request::Unlock(unlock) if self.accounts(random).is_pending(name)? => {
                self.check(owner(unlock.password.0), Record::Pending)?;
                self.check_writable()?;
                Err("first unlock")
            }
            Request::Unlock(unlock) => {
                let key = self.check(owner(unlock.password.0), Record::Key)?;
                self.open_session(name, &key).map(Answer::Session)
            }
            Request::Claim(claim) => {
                check_new(claim.password.0)?;
                let ends = self.system.channel().ok_or(NO_MEMORY)?;
                match self.claim(owner(claim.password.0), claim.code.0, random) {
                    Ok((code, key)) => self
                        .start_session(name, &key, ends)
                        .map(|session| Answer::Claimed(code, session)),
                    Err(failure) => {
                        self.close(ends);
                        Err(failure)
                    }
                }
            }
            Request::Password(change) => {
                check_new(change.new.0)?;
                let key = self.check(owner(change.old.0), Record::Key)?;
                self.revoked = true;
                self.accounts(random)
                    .set_password(owner(change.new.0), key.expose())?;
                Ok(Answer::Done)
            }
            Request::RenewRecovery(renew) => {
                let key = self.check(owner(renew.password.0), Record::Key)?;
                self.revoked = true;
                self.accounts(random)
                    .renew_recovery(name, machine, key.expose())
                    .map(Answer::Renewed)
            }
            Request::Recover(recover) if self.only_read.is_some() => {
                let key = self.check(owner(recover.code.0), Record::Recovery)?;
                self.open_session(name, &key).map(Answer::Session)
            }
            Request::Recover(recover) => {
                check_new(recover.new.0)?;
                let key = self.check(owner(recover.code.0), Record::Recovery)?;
                self.keys.room_for(name)?;
                self.revoked = true;
                self.accounts(random).recover(
                    owner(recover.new.0),
                    recover.code.0,
                    key.expose(),
                )?;
                self.open_session(name, &key).map(Answer::Session)
            }
            Request::Remove(remove) => {
                if !self.accounts(random).exists(name)? && !self.has_home(name)? {
                    return Err(records::NOT_FOUND);
                }
                let proved = self.prove_self_or_owner(owner(remove.proof.0), prove_owner);
                self.record("remove", name, proved)?;
                self.revoked = true;
                self.end_sessions(name);
                self.keys.forget(name);
                self.accounts(random).remove(name)?;
                Ok(Answer::Done)
            }
            _ => Err(BAD_REQUEST),
        }
    }

    /// The accounts on the disk whose names come after `after`, in the order of
    /// their names and at most [`MAX_LISTED`], and whether more follow.
    pub fn list(&self, after: &str) -> Result<Answer, Failure> {
        let mut names = self.files.homes()?;
        names.retain(|name| valid(name) && name.as_str() > after);
        names.sort_unstable();
        let more = names.len() > MAX_LISTED;
        names.truncate(MAX_LISTED);
        let accounts = names.into_iter().map(|name| {
            let state = self.state(&name);
            (name, state)
        });
        Ok(Answer::Accounts(accounts.collect(), more))
    }

    /// Whether account `name` has a directory, as one whose making or removal
    /// was cut short still does.
    fn has_home(&self, name: &str) -> Result<bool, Failure> {
        Ok(self.files.homes()?.iter().any(|home| home == name))
    }

    fn state(&self, name: &str) -> State {
        if self.sessions.iter().any(|session| session.name == name) {
            return State::Unlocked;
        }
        match self.accounts(&mut |_| Err(NO_MEMORY)).standing(name) {
            Ok(Standing::Pending) => State::FirstUnlock,
            Ok(Standing::Ready) => State::Locked,
            Ok(Standing::Broken) => State::Broken,
            Err(_) => State::Unread,
        }
    }

    /// Whether, since it was last asked, a way into an account was taken away,
    /// or may have been before something failed.
    pub const fn take_revoked(&mut self) -> bool {
        core::mem::replace(&mut self.revoked, false)
    }

    /// Answers a request on the session of account `name`: only its items, on
    /// the volume of that `suite` and id.
    pub fn handle_session(
        &self,
        name: &str,
        request: &Request<'_>,
        (suite, volume): (Suite, [u8; 32]),
        random: Random<'_>,
    ) -> Result<Answer, Failure> {
        if !matches!(request, Request::Get(_)) {
            self.check_writable()?;
        }
        let home = Home {
            store: self.files.items(),
            suite,
            volume,
            name,
            keys: &self.keys,
        };
        let sealed = match request {
            Request::Get(get) => {
                let (_, text) = home.load(get.item.0)?;
                return Ok(Answer::Data(text));
            }
            Request::Erase(erase) => {
                home.erase(erase.item.0)?;
                return Ok(Answer::Done);
            }
            Request::Set(set) => {
                let text = (set.text.0.as_bytes(), Class::Unlocked);
                home.save(set.item.0, text, random)
            }
            Request::Keep(keep) => {
                let text = (keep.text.0.as_bytes(), Class::AfterFirstUnlock);
                home.save(keep.item.0, text, random)
            }
            Request::Write(write) => {
                let offset = usize::try_from(write.offset).map_err(|_| home::PAST_THE_END)?;
                let text = (offset, write.text.0.as_bytes());
                home.write_at(write.item.0, text, random)
            }
            _ => return Err(BAD_REQUEST),
        };
        sealed.map(Answer::Sealed)
    }

    /// The key the `record` of an account opens with the password in `owner`.
    fn check(&mut self, owner: Owner<'_>, record: Record) -> Result<Secret<Key>, Failure> {
        let attempt = Attempt {
            name: owner.name,
            record,
            password: owner.password.as_bytes(),
            machine: owner.machine,
        };
        let (system, attempts, cost) = (&self.system, &mut self.attempts, self.cost);
        match &self.only_read {
            Some(counts) => {
                let files = &self.files;
                check(&Counted { files, counts }, system, attempts, attempt, cost)
            }
            None => check(&self.files, system, attempts, attempt, cost),
        }
    }

    /// The first unlock of the pending account `owner`, which `code` proves.
    /// Answers its recovery code and key.
    fn claim(
        &mut self,
        owner: Owner<'_>,
        code: &str,
        random: Random<'_>,
    ) -> Result<(Secret<String>, Secret<Key>), Failure> {
        let attempt = Attempt {
            name: owner.name,
            record: Record::Pending,
            password: code.as_bytes(),
            machine: owner.machine,
        };
        let mut accounts = Accounts {
            store: &self.files,
            random,
            cost: self.cost,
        };
        accounts.claim(owner, || {
            check(
                &self.files,
                &self.system,
                &mut self.attempts,
                attempt,
                self.cost,
            )?;
            self.revoked = true;
            self.keys.room_for(owner.name)
        })
    }

    /// Checks that the password in `owner` is the account's own or proves the
    /// machine's owner. The owner proof is tried even while the account's own
    /// attempts are delayed, so a user cannot keep the owner from removing
    /// them, and alone for an account waiting for its first unlock or whose
    /// records are damaged.
    fn prove_self_or_owner(
        &mut self,
        owner: Owner<'_>,
        mut prove_owner: impl FnMut(&str) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        match self.check(owner, Record::Key) {
            Ok(_) => Ok(()),
            Err(failure) if owner_may_remove(failure) => prove_owner(owner.password),
            Err(failure) => Err(failure),
        }
    }

    /// Writes to the console log whether the proof for creating or removing an
    /// account was accepted, before the change is made, and passes the result
    /// on.
    fn record(&self, action: &str, name: &str, proved: Result<(), Failure>) -> Result<(), Failure> {
        match proved {
            Ok(()) => self
                .system
                .say(format_args!("users {action} {name} proof accepted")),
            Err(failure) => self.system.say(format_args!(
                "users {action} {name} refused reason={failure}"
            )),
        }
        proved
    }

    /// Unlocks account `name` with `key` and answers the far end of a new
    /// session channel for it. A session the account already had ends.
    fn open_session(&mut self, name: &str, key: &Secret<Key>) -> Result<u64, Failure> {
        self.end_sessions(name);
        let ends = self.system.channel().ok_or(NO_MEMORY)?;
        self.start_session(name, key, ends)
    }

    /// Unlocks account `name`, which has no session, with `key` and serves it
    /// on the first of the `ends` of a channel; answers the other.
    fn start_session(
        &mut self,
        name: &str,
        key: &Secret<Key>,
        ends: (u64, u64),
    ) -> Result<u64, Failure> {
        if let Err(failure) = self.keys.unlock(name, key) {
            self.close(ends);
            return Err(failure);
        }
        let (channel, far) = ends;
        self.system.limit(channel, MESSAGE_HANDLES);
        self.sessions.push(UserSession {
            channel,
            name: String::from(name),
            wire: Session::default(),
        });
        Ok(far)
    }

    fn close(&self, (near, far): (u64, u64)) {
        self.system.release(near);
        self.system.release(far);
    }

    /// Ends the session on `channel`, and locks its account unless another
    /// session still serves it.
    pub fn end_session(&mut self, channel: u64) {
        let Some(at) = self
            .sessions
            .iter()
            .position(|session| session.channel == channel)
        else {
            return;
        };
        let session = self.sessions.remove(at);
        self.system.release(session.channel);
        if !self.sessions.iter().any(|other| other.name == session.name) {
            self.keys.lock(&session.name);
        }
    }

    /// Closes every session of account `name`, which locks it.
    fn end_sessions(&mut self, name: &str) {
        self.sessions.retain(|session| {
            let ended = session.name == name;
            if ended {
                self.system.release(session.channel);
            }
            !ended
        });
        self.keys.lock(name);
    }
}

/// Refuses a new password that is easy to guess.
fn check_new(password: &str) -> Result<(), Failure> {
    if strong_pin(password.as_bytes()) {
        Ok(())
    } else {
        Err("weak password")
    }
}

/// The key `attempt` opens, told apart in the log when there was no memory to
/// try it.
fn check(
    files: &impl Store,
    system: &impl System,
    attempts: &mut Attempts,
    attempt: Attempt<'_>,
    cost: Cost,
) -> Result<Secret<Key>, Failure> {
    records::check(files, attempts, || system.clock(), attempt, cost).map_err(|failure| {
        if failure == NO_MEMORY {
            short_of_memory(system)
        } else {
            failure
        }
    })
}

#[cfg(test)]
mod tests;
