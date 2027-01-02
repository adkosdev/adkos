//! Calls to the network service over the `socket` protocol, at its first
//! level.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::socket::*;
use adkos_wire::{MAX_MESSAGE, Wire};

use super::Error;
use super::protocol::{self, patience};

/// Why a call did not succeed.
pub type Fault = protocol::Fault<Failure>;

/// Sends `request` on `channel` and decodes its answer as `T`.
pub fn call<'b, T: Wire<'b>>(
    channel: u64,
    request: &Request,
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

/// The error a program sees for a fault.
#[must_use]
pub const fn error(fault: Fault) -> Error {
    match fault {
        Fault::Channel(error) => error,
        Fault::Failed(_) | Fault::Status(_) => Error::AccessDenied,
    }
}
