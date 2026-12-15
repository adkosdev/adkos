//! Keys over the `input` protocol, at its first level. The channel runs one
//! way, from the drivers to the shell.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::input::*;
use adkos_wire::MAX_MESSAGE;

use super::{Error, protocol};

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
