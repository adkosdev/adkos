//! Keys over the `input` protocol, at its first level. The channel runs one
//! way, from the drivers to the shell.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::input::*;
use adkos_wire::{Header, MAX_MESSAGE};

use super::{Error, FOREVER, protocol};

/// Sends `key`, waiting while the channel is full for as long as its reader
/// takes, so keys typed ahead are kept.
pub fn send(channel: u64, key: u8) -> Result<(), Error> {
    send_within(channel, FOREVER, key)
}

/// Sends `key`, and drops it when the channel stays full for
/// [`KEYS`](protocol::patience::KEYS): for a driver that also serves a disk,
/// which the reader of the keys may be waiting for.
pub fn send_or_drop(channel: u64, key: u8) -> Result<(), Error> {
    match send_within(channel, protocol::patience::KEYS, key) {
        Err(Error::TimedOut) => Ok(()),
        sent => sent,
    }
}

fn send_within(channel: u64, limit: u64, key: u8) -> Result<(), Error> {
    protocol::send_waiting(channel, limit, |bytes, handles| {
        Event::Key(KeyEvent::default().with_key(key)).encode(SINCE, bytes, handles)
    })
}

/// Waits for the next key. Any other message is [`Error::WrongObject`].
pub fn receive(channel: u64) -> Result<u8, Error> {
    super::wait_any(&[channel], FOREVER)?;
    take(channel)
}

/// The key that waits on `channel`, without waiting for one. Any other
/// message is [`Error::WrongObject`].
pub fn take(channel: u64) -> Result<u8, Error> {
    let mut buffer = [0; MAX_MESSAGE];
    let (len, handle) = super::receive(channel, &mut buffer)?;
    if let Some(handle) = handle {
        super::release(handle);
        return Err(Error::WrongObject);
    }
    let message = buffer.get(..len).ok_or(Error::BadAddress)?;
    let (header, body) = Header::decode(message).map_err(|_| Error::BadAddress)?;
    match Event::decode(&header, body, &[], SINCE) {
        Ok(Event::Key(KeyEvent { key, .. })) => Ok(key),
        Ok(_) | Err(_) => Err(Error::WrongObject),
    }
}

/// The most messages [`drop_pending`] drops in one call, so a flood of
/// keys cannot keep it from returning.
pub const MAX_DROPPED: usize = 4096;

/// How long no key comes, in milliseconds, once a text that is pasted has
/// ended: a serial line brings its keys one by one, each long before this.
const QUIET: u64 = 100;

/// Drops the keys already waiting and those that go on coming without a
/// pause of [`QUIET`], so that a confirmation reads only what is typed after
/// it is asked. More than [`MAX_DROPPED`] of them is
/// [`Error::TimedOut`]: the keys keep coming, so no answer can be trusted.
pub fn drop_pending(channel: u64) -> Result<(), Error> {
    let mut buffer = [0; MAX_MESSAGE];
    for _ in 0..MAX_DROPPED {
        match super::receive(channel, &mut buffer) {
            Ok((_, Some(handle))) => {
                super::release(handle);
            }
            Ok(_) => {}
            Err(Error::WouldBlock) => match super::wait_any(&[channel], super::deadline(QUIET)) {
                Ok(_) => {}
                Err(Error::TimedOut) => return Ok(()),
                Err(error) => return Err(error),
            },
            Err(error) => return Err(error),
        }
    }
    Err(Error::TimedOut)
}
