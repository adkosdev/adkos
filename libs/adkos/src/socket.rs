//! Calls to the network service over the `socket` protocol, at its first
//! level, on the channel or on a lane.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::socket::*;
use adkos_wire::{MAX_MESSAGE, Wire};

use super::Error;
use super::lane::{Lane, MESSAGE};
use super::protocol::{self, patience};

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
        patience::NET,
        |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
        (buffer, slot),
        SINCE,
        Failure::from_value,
    )
}

/// The next answer on `channel`, decoded as `T`, without waiting for it. Only
/// one call may be waiting for its answer ([`protocol::take_answer`]).
pub fn take_answer<'b, T: Wire<'b>>(
    channel: u64,
    buffer: &'b mut [u8; MAX_MESSAGE],
    slot: &'b mut u64,
) -> Result<T, Fault> {
    protocol::take_answer(channel, (buffer, slot), SINCE, Failure::from_value)
}

/// Sends `request` on the lane of `channel` and decodes its answer as `T`.
pub fn call_lane<'b, T: Wire<'b>>(
    lane: (&Lane, u64),
    request: &Request<'_>,
    reply: &'b mut [u8; MESSAGE],
) -> Result<T, Fault> {
    protocol::ask_lane(
        lane,
        patience::NET,
        |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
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

/// What `fault` means to the person who typed the line, and what to type
/// next.
#[must_use]
pub const fn explain(fault: Fault) -> &'static str {
    match fault {
        Fault::Failed(Failure::Refused) => "the network service refused it",
        Fault::Failed(Failure::Closed) => {
            "the peer closed the connection, or refused it at that port"
        }
        Fault::Failed(Failure::Unreachable) => {
            "the connection did not open in time: no route, no answer, or no connection left; check the address and port"
        }
        Fault::Failed(Failure::NotFound) => {
            "the name has no address, or no DNS server is known; type set net dns server=<address>:<port>"
        }
        Fault::Failed(Failure::TimedOut) => "nothing came back in time; try again",
        Fault::Failed(_) | Fault::Status(_) => {
            "the network service answered in a way this shell does not know"
        }
        Fault::Channel(Error::TimedOut) => "the network service did not answer in time",
        Fault::Channel(_) => {
            "the network service could not be reached, or its answer was not understood"
        }
    }
}
