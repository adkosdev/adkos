//! The keys of the accounts the users service holds open: for each class of
//! files, the key that opens them, and never the key of the account itself. An
//! account that is unlocked has both; one unlocked once since boot keeps that
//! of its after-first-unlock class even once it locks, so its kept items stay
//! readable. Each list holds at most [`MAX_UNLOCKED`] accounts, and a key
//! leaves memory wiped. Each key is boxed, so the lists can move their entries
//! without leaving copies.
//!
//! Attack: `mutants libs/vault/src/*.rs`,
//! `libs/vault/tests/keys_leave_wiped.rs::keys_that_leave_the_ring_leave_no_copy`

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::Secret;

use crate::Key;
use crate::account::Failure;
use crate::file_key::{Class, ClassKey};

/// Accounts that may be unlocked, or keep their kept key, at once.
pub const MAX_UNLOCKED: usize = 8;

/// The account is not unlocked, or its kept key is gone.
pub const LOCKED: Failure = "locked";
/// [`MAX_UNLOCKED`] other accounts are already unlocked or kept.
pub const FULL: Failure = "too many unlocked";

/// The keys of the unlocked accounts, and the kept keys of the accounts
/// unlocked since boot. Every unlocked account is also kept.
#[derive(Default)]
pub struct Keyring {
    unlocked: Vec<Held>,
    kept: Vec<Held>,
}

/// A key and the account it belongs to, wiped when it leaves the ring.
struct Held {
    name: String,
    key: Box<ClassKey>,
}

impl Held {
    fn new(name: &str, account: &Secret<Key>, class: Class) -> Self {
        Self {
            name: String::from(name),
            key: Box::new(ClassKey::new(account.expose(), class)),
        }
    }
}

impl Keyring {
    /// The key that opens the files of `name` in `class`.
    pub fn class_key(&self, name: &str, class: Class) -> Result<&ClassKey, Failure> {
        let ring = match class {
            Class::Unlocked => &self.unlocked,
            Class::AfterFirstUnlock => &self.kept,
        };
        find(ring, name).ok_or(LOCKED)
    }

    /// Fails when `name` could not be unlocked now, so that a step which
    /// unlocks it can fail before it changes anything. Since every unlocked
    /// account is kept, the kept ones bound both lists.
    pub fn room_for(&self, name: &str) -> Result<(), Failure> {
        if find(&self.kept, name).is_none() && self.kept.len() >= MAX_UNLOCKED {
            return Err(FULL);
        }
        Ok(())
    }

    /// Unlocks `name` with its account `key`, replacing what it held.
    pub fn unlock(&mut self, name: &str, key: &Secret<Key>) -> Result<(), Failure> {
        self.room_for(name)?;
        self.forget(name);
        self.kept
            .push(Held::new(name, key, Class::AfterFirstUnlock));
        self.unlocked.push(Held::new(name, key, Class::Unlocked));
        Ok(())
    }

    /// Locks `name`: the key of its unlocked class is wiped, its kept key stays.
    pub fn lock(&mut self, name: &str) {
        self.unlocked.retain(|held| held.name != name);
    }

    /// Wipes every key of `name`, as when the account goes.
    pub fn forget(&mut self, name: &str) {
        self.lock(name);
        self.kept.retain(|held| held.name != name);
    }
}

impl core::fmt::Debug for Keyring {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Keyring")
            .field("unlocked", &names(&self.unlocked))
            .field("kept", &names(&self.kept))
            .finish()
    }
}

fn names(ring: &[Held]) -> Vec<&str> {
    ring.iter().map(|held| held.name.as_str()).collect()
}

fn find<'a>(ring: &'a [Held], name: &str) -> Option<&'a ClassKey> {
    ring.iter()
        .find(|held| held.name == name)
        .map(|held| &*held.key)
}

#[cfg(test)]
mod tests;
