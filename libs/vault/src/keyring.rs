//! The keys of the accounts the users service holds open. An account that
//! is unlocked has its account key here; an account unlocked once since
//! boot keeps the key of its after-first-unlock class even once it locks,
//! so its kept items stay readable. Each list holds at most
//! [`MAX_UNLOCKED`] accounts, and a key leaves memory wiped. Each key is
//! boxed, so the lists can move their entries without leaving copies.
//!
//! Attack: `mutants libs/vault/src/keyring.rs`,
//! `libs/vault/tests/keys_leave_wiped.rs::keys_that_leave_the_ring_leave_no_copy`

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::Secret;

use crate::account::Failure;
use crate::{AFTER_FIRST_UNLOCK, Key, UNLOCKED, class_key};

/// Accounts that may be unlocked, or keep their kept key, at once.
pub const MAX_UNLOCKED: usize = 8;

/// The account is not unlocked, or its kept key is gone.
pub const LOCKED: Failure = "locked";
/// [`MAX_UNLOCKED`] other accounts are already unlocked or kept.
pub const FULL: Failure = "too many unlocked";
/// A class byte that names no class.
pub const NO_CLASS: Failure = "tampered";

/// The account keys of the unlocked accounts, and the kept keys of the
/// accounts unlocked since boot. Every unlocked account is also kept.
#[derive(Default)]
pub struct Keyring {
    unlocked: Vec<Held>,
    kept: Vec<Held>,
}

/// A key and the account it belongs to, wiped when it leaves the ring.
struct Held {
    name: String,
    key: Box<Key>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.key.fill(0);
        core::hint::black_box(&*self.key);
    }
}

impl Keyring {
    /// The account key of `name`, if it is unlocked.
    pub fn key(&self, name: &str) -> Result<&Key, Failure> {
        find(&self.unlocked, name).ok_or(LOCKED)
    }

    /// The key that seals the items of `name` in `class`.
    pub fn class_key(&self, name: &str, class: u8) -> Result<Secret<Key>, Failure> {
        match class {
            UNLOCKED => Ok(class_key(self.key(name)?, UNLOCKED)),
            AFTER_FIRST_UNLOCK => find(&self.kept, name)
                .map(|key| Secret::new(*key))
                .ok_or(LOCKED),
            _ => Err(NO_CLASS),
        }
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
        self.kept.push(Held {
            name: String::from(name),
            key: Box::new(*class_key(key.expose(), AFTER_FIRST_UNLOCK).expose()),
        });
        self.unlocked.push(Held {
            name: String::from(name),
            key: Box::new(*key.expose()),
        });
        Ok(())
    }

    /// Locks `name`: its account key is wiped, its kept key stays.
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

fn find<'a>(ring: &'a [Held], name: &str) -> Option<&'a Key> {
    ring.iter()
        .find(|held| held.name == name)
        .map(|held| &*held.key)
}

#[cfg(test)]
mod tests;
