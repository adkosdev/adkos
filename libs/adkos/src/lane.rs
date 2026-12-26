//! Lanes (`idl/lane.adl`): two rings in shared memory, one each way, that
//! carry whole messages of the channel's protocol, with `kick` on the
//! channel as the doorbell.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::lane::{KICK, OPEN, PROTOCOL};
use adkos_protocols::lane::{KickRequest, OpenRequest, Request, SINCE};
use adkos_wire::{Handle, Header, MAX_MESSAGE};

use super::protocol::{self, Channel, next_within};
use super::waiting::unless_abandoned;
use super::{Error, Ring, Shared, release};
use core::cell::Cell;

const RING: usize = 2048;
const HALF: usize = 32 + RING;
const PAGES: u64 = 5;
const _: () = assert!(2 * HALF as u64 * 4 <= PAGES * 4096);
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
        match Request::decode(&header, body, handles, SINCE).ok()? {
            Request::Open(OpenRequest { memory, .. }) => Some(Self::Open(memory.raw())),
            Request::Kick(_) => Some(Self::Kick),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct Lane {
    shared: Shared,
    server: bool,
    /// Whether an answer may still come after its caller stopped waiting.
    abandoned: Cell<bool>,
}

impl Lane {
    pub fn open(channel: u64) -> Result<Self, Error> {
        let (memory, shared) = Shared::create(PAGES)?;
        let lane = Self {
            shared,
            server: false,
            abandoned: Cell::new(false),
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
            open.encode(0, SINCE, bytes, handles)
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
            abandoned: Cell::new(false),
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
        if first.capacity() < MESSAGE {
            return None;
        }
        Some(if self.server {
            (second, first)
        } else {
            (first, second)
        })
    }

    /// Pushes one message into the outgoing ring and rings the bell.
    pub fn push(&self, channel: u64, message: &[u8]) -> Result<(), Error> {
        let (outgoing, _) = self.rings().ok_or(Error::NoMemory)?;
        if message.len() > MESSAGE || !outgoing.push(message) {
            return Err(Error::WouldBlock);
        }
        let kick = Request::Kick(KickRequest::default());
        protocol::send_with(channel, |bytes, handles| {
            kick.encode(0, SINCE, bytes, handles)
        })
        .map(drop)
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
    /// lane whose peer did not answer in time takes no more calls: the peer
    /// may still answer, or be using memory lent for the call.
    pub fn call<'a>(
        &self,
        channel: u64,
        limit: u64,
        message: &[u8],
        reply: &'a mut [u8; MESSAGE],
    ) -> Result<&'a [u8], Error> {
        unless_abandoned(&self.abandoned, || {
            self.push(channel, message)?;
            let mut bell = [0; MAX_MESSAGE];
            let not_a_kick = |bell: &[u8]| Bell::read(bell, None) != Some(Bell::Kick);
            let rung = next_within(&mut Channel(channel), limit, &mut bell, not_a_kick)?;
            if let (_, Some(handle)) = rung {
                release(handle);
            }
            Ok(())
        })?;
        self.take(reply).ok_or(Error::BadAddress)
    }
}
