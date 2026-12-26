//! Text for the display over the `screen` protocol, at its first level. The
//! channel runs one way, so nothing answers.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::screen::*;
use adkos_wire::Bytes;

use super::{Error, protocol};

/// Sends `data` to draw, waiting while the channel is full, for
/// as long as [`protocol::patience::SCREEN`].
pub fn text(channel: u64, data: &[u8]) -> Result<(), Error> {
    protocol::send_waiting(channel, protocol::patience::SCREEN, |bytes, handles| {
        Request::Text(TextRequest::default().with_data(Bytes(data)))
            .encode(0, SINCE, bytes, handles)
    })
}
