//! Waiting on many handles at once: each is registered once, and collecting
//! gives the events of those that are ready.
//!
//! Attack: none, passes on what the kernel answers; the scenario `selftest`
//! runs it

use adkos_abi::call;
pub use adkos_abi::wait_set::{CLOSED, Event, READABLE, Registration, WRITABLE};
use adkos_abi::wait_set::{EDGE, LEVEL, MAX_EVENTS};

use super::{Error, address_of, checked, release};

/// Room for the events of one [`WaitSet::collect`].
#[derive(Debug)]
pub struct Events([[u64; Event::WORDS]; MAX_EVENTS]);

impl Events {
    #[must_use]
    pub const fn new() -> Self {
        Self([[0; Event::WORDS]; MAX_EVENTS])
    }
}

impl Default for Events {
    fn default() -> Self {
        Self::new()
    }
}

/// A wait set of this program, which ends when dropped.
#[derive(Debug)]
pub struct WaitSet(u64);

impl WaitSet {
    pub fn new() -> Result<Self, Error> {
        checked(call::WAIT_SET, [0; 4]).map(Self)
    }

    /// Reports `key` once for each time one of `signals` comes to `handle`,
    /// and first if one is there already. Returns the number that
    /// [`Self::unregister`] takes. The registration ends with the handle.
    pub fn register(&self, handle: u64, key: u64, signals: u64) -> Result<u64, Error> {
        self.watch(Registration {
            handle,
            key,
            signals,
            mode: EDGE,
            point: 0,
        })
    }

    /// Like [`Self::register`], but reports `key` at every collection for as
    /// long as one of `signals` lasts. An interrupt does not, so it is
    /// refused.
    pub fn register_level(&self, handle: u64, key: u64, signals: u64) -> Result<u64, Error> {
        self.watch(Registration {
            handle,
            key,
            signals,
            mode: LEVEL,
            point: 0,
        })
    }

    /// Reports `key` once when the timeline of `handle` reaches `point`, or
    /// `CLOSED` if it failed before. The registration ends with its event.
    pub fn register_point(&self, handle: u64, key: u64, point: u64) -> Result<u64, Error> {
        self.watch(Registration {
            handle,
            key,
            signals: READABLE,
            mode: EDGE,
            point,
        })
    }

    fn watch(&self, asked: Registration) -> Result<u64, Error> {
        let words = asked.words().map(u64::to_le);
        checked(call::REGISTER, [self.0, address_of(&words), 0, 0])
    }

    /// Ends a registration. Its key is not reported after this.
    pub fn unregister(&self, registration: u64) -> Result<u64, Error> {
        checked(call::UNREGISTER, [self.0, registration, 0, 0])
    }

    /// The events that came, at most [`MAX_EVENTS`]; more stay for the next
    /// call. Waits for the first until `deadline`, and is then `TimedOut`.
    pub fn collect<'a>(
        &self,
        events: &'a mut Events,
        deadline: u64,
    ) -> Result<impl Iterator<Item = Event> + use<'a>, Error> {
        let room = events.0.len() as u64;
        let address = events.0.as_mut_ptr().addr() as u64;
        let count = checked(call::COLLECT, [self.0, address, room, deadline])?;
        let count = usize::try_from(count).map_err(|_| Error::BadAddress)?;
        let written = events.0.get(..count).ok_or(Error::BadAddress)?;
        Ok(written
            .iter()
            .map(|words| Event::decode(words.map(u64::from_le))))
    }
}

impl Drop for WaitSet {
    fn drop(&mut self) {
        release(self.0);
    }
}
