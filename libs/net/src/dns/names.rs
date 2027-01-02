//! The names asked for on one channel and what is known of them. Each channel
//! has a table of its own, so what one program asks never drops the lookup
//! another waits for, nor tells it what others asked.
//!
//! Attack: `mutants libs/net/src/dns/names.rs`

use alloc::vec::Vec;

use super::{Answer, answer};
use crate::Address;

/// The names kept for one channel; past them, its oldest that is not being asked
/// for goes.
pub const NAMES: usize = 12;
/// How long a query waits for its answer before it is sent again.
pub const ASK_AGAIN: u64 = 1000;
/// How many times a query is sent before its name counts as unanswered.
pub const TRIES: u8 = 3;
const REMEMBER_MISSING: u64 = 5000;
const REMEMBER_FOUND: (u64, u64) = (5000, 3_600_000);

/// What is known of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Its address, and for how many milliseconds it holds.
    Known(Address, u64),
    /// It has no address.
    Missing,
    /// The server did not answer.
    Unanswered,
    /// Asked, with no answer yet.
    Waiting,
}

#[derive(Debug)]
enum Lookup {
    Pending { id: u16, at: u64, tries: u8 },
    Found(Address, u64),
    Missing(u64),
    Unanswered(u64),
}

#[derive(Debug)]
struct Name {
    text: Vec<u8>,
    lookup: Lookup,
}

/// The names of one channel, from its oldest to its newest.
#[derive(Debug, Default)]
pub struct Names(Vec<Name>);

impl Names {
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// What is known of `name` at `now`, or `None` when it has to ask.
    #[must_use]
    pub fn known(&self, name: &[u8], now: u64) -> Option<Resolution> {
        let known = self.0.iter().find(|each| each.text == name)?;
        match known.lookup {
            Lookup::Found(address, until) if now < until => {
                Some(Resolution::Known(address, until.saturating_sub(now)))
            }
            Lookup::Missing(until) if now < until => Some(Resolution::Missing),
            Lookup::Unanswered(until) if now < until => Some(Resolution::Unanswered),
            Lookup::Pending { .. } => Some(Resolution::Waiting),
            _ => None,
        }
    }

    /// Records that `name` was asked for at `now` with the query `id`.
    pub fn asked(&mut self, name: &[u8], id: u16, now: u64) {
        self.0.retain(|each| each.text != name);
        if self.0.len() >= NAMES {
            let is_answered = |each: &Name| !matches!(each.lookup, Lookup::Pending { .. });
            let oldest = self.0.iter().position(is_answered);
            self.0.remove(oldest.unwrap_or(0));
        }
        self.0.push(Name {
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
                Lookup::Unanswered(now.saturating_add(REMEMBER_MISSING))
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

    /// When [`Self::retry`] has something to do next, or `None` if `name` waits
    /// for no answer.
    #[must_use]
    pub fn due(&self, name: &[u8]) -> Option<u64> {
        let pending = self.0.iter().filter_map(|each| match each.lookup {
            Lookup::Pending { at, .. } => Some((each.text == name, at)),
            _ => None,
        });
        let is_asked = pending.clone().any(|(is_it, _)| is_it);
        let first = pending.map(|(_, at)| at.saturating_add(ASK_AGAIN)).min();
        first.filter(|_| is_asked)
    }

    /// Drops every name, as after a change of server.
    pub fn clear(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests;
