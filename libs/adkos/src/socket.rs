//! Calls to the network service over the `socket` protocol, at its first
//! level, on the channel or on a lane.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::socket::*;
use adkos_wire::{MAX_MESSAGE, Wire};

use super::lane::{Lane, MESSAGE};
use super::{Error, protocol};

/// Why a call did not succeed.
pub type Fault = protocol::Fault<Failure>;

/// Sends `request` on `channel` and decodes its answer as `T`.
pub fn call<'b, T: Wire<'b>>(
    channel: u64,
    request: &Request<'_>,
    buffer: &'b mut [u8; MAX_MESSAGE],
    slot: &'b mut u64,
) -> Result<T, Fault> {
    protocol::ask(
        channel,
        |bytes, handles| request.encode(protocol::CALL, SINCE, bytes, handles),
        (buffer, slot),
        SINCE,
        Failure::from_value,
    )
}

/// Sends `request` on the lane of `channel` and decodes its answer as `T`.
pub fn call_lane<'b, T: Wire<'b>>(
    lane: (&Lane, u64),
    request: &Request<'_>,
    reply: &'b mut [u8; MESSAGE],
) -> Result<T, Fault> {
    protocol::ask_lane(
        lane,
        |bytes, handles| request.encode(protocol::CALL, SINCE, bytes, handles),
        reply,
        SINCE,
        Failure::from_value,
    )
}

/// The error a program sees for a fault.
#[must_use]
pub const fn error(fault: Fault) -> Error {
    match fault {
        Fault::Channel(error) => error,
        Fault::Failed(Failure::TimedOut | Failure::Unreachable) => Error::TimedOut,
        Fault::Failed(Failure::Closed) => Error::PeerClosed,
        Fault::Failed(Failure::Refused) => Error::AccessDenied,
        Fault::Failed(_) | Fault::Status(_) => Error::NotFound,
    }
}
