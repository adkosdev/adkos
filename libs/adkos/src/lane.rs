//! Lanes (`idl/lane.adl`): two rings in shared memory, one each way, that
//! carry whole messages of the channel's protocol, with `kick` on the
//! channel as the doorbell.
//!
//! Attack: `mutants libs/adkos/src/lane.rs`, `fuzz ring_ops`,
//! `fuzz protocol_bytes`

pub use adkos_protocols::lane::{KICK, OPEN, PROTOCOL};
use adkos_protocols::lane::{KickRequest, OpenRequest, Request, SINCE, speaks};
use adkos_wire::{HEADER_SIZE, Handle, Header, MAX_MESSAGE};

use super::protocol::{self, Channel, next_within};
use super::waiting::Line;
use super::{Error, PAGE, Ring, Shared, release, send};
use core::cell::Cell;

const RING: usize = 2048;
const HALF: usize = 32 + RING;
const BYTES: u64 = 5 * PAGE;
const _: () = assert!(2 * HALF as u64 * 4 <= BYTES);
const _: () = assert!(RING.is_power_of_two());
/// The only level spoken, since a lane has no `hello`.
const LEVEL: u32 = speaks::<SINCE>().max;
/// The largest message a ring takes.
pub const MESSAGE: usize = 4 * (RING - 1);

/// A lane message that came on the channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bell {
    /// The memory of a new lane.
    Open(u64),
    /// The peer pushed into its ring.
    Kick,
}

impl Bell {
    /// The lane message in `bytes`, which came with `handle`; the caller
    /// still owns a handle that is not returned in [`Bell::Open`].
    #[must_use]
    pub fn read(bytes: &[u8], handle: Option<u64>) -> Option<Self> {
        let (header, body) = Header::decode(bytes).ok()?;
        let handles = handle.as_slice();
        match Request::decode(&header, body, handles, LEVEL).ok()? {
            Request::Open(OpenRequest { memory, .. }) => Some(Self::Open(memory.raw())),
            Request::Kick(_) => Some(Self::Kick),
            _ => None,
        }
    }
}

/// Where the bells of a lane ring.
trait Bells {
    fn ring(&mut self, bell: &[u8]) -> Result<(), Error>;
}

impl Bells for Channel {
    fn ring(&mut self, bell: &[u8]) -> Result<(), Error> {
        send(self.0, bell, None).map(drop)
    }
}

#[derive(Debug)]
pub struct Lane {
    shared: Shared,
    server: bool,
    /// Why a call ended without its answer, which ended the lane.
    ended: Cell<Option<Error>>,
}

impl Lane {
    pub fn open(channel: u64) -> Result<Self, Error> {
        let (memory, shared) = Shared::create(BYTES)?;
        let lane = Self {
            shared,
            server: false,
            ended: Cell::new(None),
        };
        lane.rings().ok_or(Error::NoMemory)?;
        Self::offer(channel, memory)?;
        Ok(lane)
    }

    /// Sends the shared memory behind `memory` to the peer on `channel` as
    /// a lane's, handing the handle over. [`Lane::open`] makes and maps that
    /// memory itself; a peer refuses memory too small for the two rings, or
    /// lent to read only or for a time.
    pub fn offer(channel: u64, memory: u64) -> Result<(), Error> {
        let open = Request::Open(OpenRequest::default().with_memory(Handle::new(memory)));
        protocol::send_with(channel, |bytes, handles| {
            open.encode(0, LEVEL, bytes, handles)
        })
        .map(drop)
    }

    /// Maps the lane memory a peer sent and closes its handle.
    pub fn accept(memory: u64) -> Result<Self, Error> {
        let shared = Shared::map_lent(memory);
        release(memory);
        let lane = Self {
            shared: shared?,
            server: true,
            ended: Cell::new(None),
        };
        lane.rings().ok_or(Error::NoMemory)?;
        Ok(lane)
    }

    fn rings(&self) -> Option<(Ring<'_>, Ring<'_>)> {
        let words = self.shared.words();
        let (first, second) = (
            Ring::new(words.get(..HALF)?)?,
            Ring::new(words.get(HALF..2 * HALF)?)?,
        );
        Some(if self.server {
            (second, first)
        } else {
            (first, second)
        })
    }

    /// Pushes one message into the outgoing ring and rings the bell. A
    /// message whose bell does not ring is taken back, so the peer never
    /// meets it.
    pub fn push(&self, channel: u64, message: &[u8]) -> Result<(), Error> {
        self.push_on(&mut Channel(channel), message)
    }

    fn push_on(&self, bells: &mut impl Bells, message: &[u8]) -> Result<(), Error> {
        let (outgoing, _) = self.rings().ok_or(Error::NoMemory)?;
        if message.len() > MESSAGE {
            return Err(Error::WouldBlock);
        }
        let mut bell = [0; HEADER_SIZE];
        let (len, _) = Request::Kick(KickRequest::default())
            .encode(0, LEVEL, &mut bell, &mut [])
            .map_err(|_| Error::BadCall)?;
        let kick = bell.get(..len).ok_or(Error::BadCall)?;
        let pushed = outgoing.push_and_tell(message, || bells.ring(kick))?;
        pushed.then_some(()).ok_or(Error::WouldBlock)
    }

    /// The next message in the incoming ring.
    pub fn take<'a>(&self, buffer: &'a mut [u8; MESSAGE]) -> Option<&'a [u8]> {
        let (_, incoming) = self.rings()?;
        let len = incoming.pop(buffer)?;
        #[expect(
            clippy::indexing_slicing,
            reason = "pop returns a length within the buffer"
        )]
        let message = &buffer[..len];
        Some(message)
    }

    /// Pushes `message` and waits up to `limit` milliseconds for the bell
    /// that brings the answer; anything else on the channel is dropped. A
    /// lane whose message went out and whose answer did not come takes no
    /// more calls, as its peer may still answer; one whose message could not
    /// go out does.
    pub fn call<'a>(
        &self,
        channel: u64,
        limit: u64,
        message: &[u8],
        reply: &'a mut [u8; MESSAGE],
    ) -> Result<&'a [u8], Error> {
        self.call_on(&mut Channel(channel), limit, message, reply)
    }

    fn call_on<'a>(
        &self,
        line: &mut (impl Line + Bells),
        limit: u64,
        message: &[u8],
        reply: &'a mut [u8; MESSAGE],
    ) -> Result<&'a [u8], Error> {
        if let Some(ended) = self.ended.get() {
            return Err(ended);
        }
        self.push_on(line, message)?;
        self.or_end(self.answer(line, limit, reply))
    }

    fn answer<'a>(
        &self,
        line: &mut impl Line,
        limit: u64,
        reply: &'a mut [u8; MESSAGE],
    ) -> Result<&'a [u8], Error> {
        let mut bell = [0; MAX_MESSAGE];
        let not_a_kick = |bell: &[u8]| Bell::read(bell, None) != Some(Bell::Kick);
        if let (_, Some(handle)) = next_within(line, limit, &mut bell, not_a_kick)? {
            line.release(handle);
        }
        self.take(reply).ok_or(Error::BadAddress)
    }

    /// `result`, whose error ends the lane.
    fn or_end<T>(&self, result: Result<T, Error>) -> Result<T, Error> {
        result.inspect_err(|&error| self.ended.set(Some(error)))
    }

    /// The header and body of `answer`, which [`Lane::call`] returned for
    /// `transaction`; the answer of another call ends the lane.
    pub(super) fn answered<'a>(
        &self,
        transaction: u32,
        answer: &'a [u8],
    ) -> Result<(Header, &'a [u8]), Error> {
        let decoded = Header::decode(answer).map_err(|_| Error::BadAddress);
        self.or_end(match decoded {
            Ok((header, _)) if header.transaction != transaction => Err(Error::WrongObject),
            decoded => decoded,
        })
    }

    /// Writes `bytes` at the start of `lent`, memory lent to the peer for
    /// the calls of this lane, or returns false when it cannot take them or
    /// the peer may still be using it for a call that got no answer.
    #[must_use]
    pub fn fill(&self, lent: &Shared, bytes: &[u8]) -> bool {
        self.ended.get().is_none() && lent.write_bytes(0, bytes) == bytes.len()
    }
}

#[cfg(test)]
mod tests;
