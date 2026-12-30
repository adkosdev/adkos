//! The answers a program sends in memory it wipes, to whoever asks it.
//!
//! Attack: `mutants user/src/client.rs`

use adkos_crypto::Secret;
use adkos_wire::{self as wire, Header, Wire};

use crate::{Error, MAX_MESSAGE};

/// A message in the buffer it was received into: its header, its body and the
/// handle it carried.
pub type Message<'b> = (Header, &'b [u8], Option<u64>);

/// A request and the level its answer is encoded at.
pub(crate) type Asked<'a> = (&'a Header, u32);

/// The other end of the channel a request came on.
pub trait Client {
    /// Sends `message`. A `handle` that goes with it stays here when this
    /// fails.
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error>;
    /// Closes `handle`.
    fn release(&self, handle: u64);
}

/// Answers `request` with `result` at `level`, and wipes the message, which
/// may hold a secret. The handle in it stays here when this fails.
pub(crate) fn answer<'a, T: Wire<'a>>(
    client: &impl Client,
    request: &Header,
    result: Result<&T, u32>,
    level: u32,
) -> Result<(), Error> {
    let mut message: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
    let mut handles = [0; 1];
    let bytes = message.expose_mut();
    let (len, count) =
        wire::answer(request, result, level, bytes, &mut handles).map_err(|_| Error::BadCall)?;
    let message = message.expose().get(..len).ok_or(Error::BadCall)?;
    client.answer(message, (count == 1).then_some(handles[0]))
}
