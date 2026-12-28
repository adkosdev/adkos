//! The names each program has asked for and what is known of them. A program
//! has room of its own, so what one asks never drops the lookup another waits
//! for, nor tells it what others asked.
//!
//! Attack: `mutants libs/net/src/dns/names.rs`

use alloc::vec::Vec;

use super::{Answer, answer};
use crate::{Address, Owner};

/// The names kept for one program; past them, its oldest goes.
pub const NAMES: usize = 8;
/// How long a query waits for its answer before it is sent again.
pub const ASK_AGAIN: u64 = 1000;
/// How many times a query is sent before its name counts as missing.
pub const TRIES: u8 = 3;
const REMEMBER_MISSING: u64 = 5000;
const REMEMBER_FOUND: (u64, u64) = (5000, 3_600_000);

/// What is known of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Known(Address),
    Missing,
    /// Asked, with no answer yet.
    Waiting,
}

#[derive(Debug)]
enum Lookup {
    Pending { id: u16, at: u64, tries: u8 },
    Found(Address, u64),
    Missing(u64),
}

#[derive(Debug)]
struct Name {
    owner: Owner,
    text: Vec<u8>,
    lookup: Lookup,
}

/// The names of every program, each one's from its oldest to its newest.
#[derive(Debug, Default)]
pub struct Names(Vec<Name>);

impl Names {
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// What `owner` knows of `name` at `now`, or `None` when it has to ask.
    #[must_use]
    pub fn known(&self, owner: Owner, name: &[u8], now: u64) -> Option<Resolution> {
        let known = self
            .0
            .iter()
            .find(|each| each.owner == owner && each.text == name)?;
        match known.lookup {
            Lookup::Found(address, until) if now < until => Some(Resolution::Known(address)),
            Lookup::Missing(until) if now < until => Some(Resolution::Missing),
            Lookup::Pending { .. } => Some(Resolution::Waiting),
            _ => None,
        }
    }

    /// Records that `owner` asked for `name` at `now` with the query `id`.
    pub fn asked(&mut self, owner: Owner, name: &[u8], id: u16, now: u64) {
        self.0
            .retain(|each| each.owner != owner || each.text != name);
        let held = self.0.iter().filter(|each| each.owner == owner).count();
        if held >= NAMES
            && let Some(oldest) = self.0.iter().position(|each| each.owner == owner)
        {
            self.0.remove(oldest);
        }
        self.0.push(Name {
            owner,
            text: name.to_vec(),
            lookup: Lookup::Pending {
                id,
                at: now,
                tries: 1,
            },
        });
    }

    /// Gives the server's `packet` to the names that wait for it.
    pub fn answered(&mut self, packet: &[u8], now: u64) {
        for name in &mut self.0 {
            let Lookup::Pending { id, .. } = name.lookup else {
                continue;
            };
            name.lookup = match answer(id, &name.text, packet) {
                Some(Answer::Found(address, ttl)) => {
                    let remembered = u64::from(ttl)
                        .saturating_mul(1000)
                        .clamp(REMEMBER_FOUND.0, REMEMBER_FOUND.1);
                    Lookup::Found(address, now.saturating_add(remembered))
                }
                Some(Answer::Missing) => Lookup::Missing(now.saturating_add(REMEMBER_MISSING)),
                None => continue,
            };
        }
    }

    /// Calls `send` with the id and the name of every query to send again at
    /// `now`, and gives up on the names already asked for [`TRIES`] times.
    pub fn retry(&mut self, now: u64, mut send: impl FnMut(u16, &[u8])) {
        for name in &mut self.0 {
            let Lookup::Pending { id, at, tries } = name.lookup else {
                continue;
            };
            if now.wrapping_sub(at) < ASK_AGAIN {
                continue;
            }
            name.lookup = if tries >= TRIES {
                Lookup::Missing(now.saturating_add(REMEMBER_MISSING))
            } else {
                send(id, &name.text);
                Lookup::Pending {
                    id,
                    at: now,
                    tries: tries.saturating_add(1),
                }
            };
        }
    }

    /// Drops the names of `owner`, which ended.
    pub fn forget(&mut self, owner: Owner) {
        self.0.retain(|each| each.owner != owner);
    }

    /// Drops every name, as after a change of server.
    pub fn clear(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests;
