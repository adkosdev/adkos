//! Keys over the `input` protocol, at its first level. The channel runs one
//! way, from the drivers to the shell.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::input::*;
use adkos_wire::MAX_MESSAGE;

use super::{Error, protocol};

/// The key Ctrl+C sends, which stops the program that holds the console.
pub const STOP: u8 = 3;

/// Sends `key`, waiting while the channel is full.
pub fn send(channel: u64, key: u8) -> Result<(), Error> {
    protocol::send_waiting(channel, |bytes, handles| {
        Event::Key(KeyEvent::default().with_key(key)).encode(SINCE, bytes, handles)
    })
}

/// Waits for the next key. Any other message is [`Error::WrongObject`].
pub fn receive(channel: u64) -> Result<u8, Error> {
    let mut buffer = [0; MAX_MESSAGE];
    let (header, body, handle) = protocol::wait_message(channel, &mut buffer)?;
    if let Some(handle) = handle {
        let _ = super::close(handle);
        return Err(Error::WrongObject);
    }
    match Event::decode(&header, body, &[], SINCE) {
        Ok(Event::Key(KeyEvent { key, .. })) => Ok(key),
        Ok(_) | Err(_) => Err(Error::WrongObject),
    }
}

/// The most messages [`drop_pending`] drops in one call, so a flood of
/// keys cannot keep it from returning.
pub const MAX_DROPPED: usize = 4096;

/// Drops the keys already waiting, so that a confirmation reads only what
/// is typed after it is asked. More than [`MAX_DROPPED`] of them is
/// [`Error::TimedOut`]: the keys keep coming, so no answer can be trusted.
pub fn drop_pending(channel: u64) -> Result<(), Error> {
    let mut buffer = [0; MAX_MESSAGE];
    for _ in 0..MAX_DROPPED {
        match super::receive(channel, &mut buffer) {
            Ok((_, Some(handle))) => {
                let _ = super::close(handle);
            }
            Ok(_) => {}
            Err(Error::WouldBlock) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    Err(Error::TimedOut)
}
