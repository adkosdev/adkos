//! What a program reaches of the network, over the `internet` protocol: the
//! addresses of names, and channels to lend. Its sockets are in
//! [`tcp`](super::tcp) and [`udp`](super::udp).
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::internet::*;
use adkos_wire::{Text, Wire};

use super::MAX_MESSAGE;
use super::protocol::{self, patience};

/// Why `internet` did not do what it was asked.
pub type Fault = protocol::Fault<Failure>;

/// Sends `request` on `channel`, which speaks `internet`.
pub(crate) fn ask<'b, T: Wire<'b>>(
    channel: u64,
    request: &Request<'_>,
    answer: (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
) -> Result<T, Fault> {
    protocol::ask(
        channel,
        patience::NET,
        |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
        answer,
        SINCE,
        Failure::from_value,
    )
}

/// The best address of `name`, in IPv4, asked through `channel`, and for how many
/// seconds it holds. It waits for the answer.
pub fn resolve(channel: u64, name: &str) -> Result<([u8; 4], u32), Fault> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = Request::Resolve(ResolveRequest::default().with_name(Text(name)));
    let found: ResolveResponse<'_> = ask(channel, &request, (&mut buffer, &mut slot))?;
    let mut addresses = found.addresses.as_slice().iter();
    let address = addresses.find_map(|address| address.ip.0.try_into().ok());
    let address = address.ok_or(Fault::Failed(Failure::NotFound))?;
    Ok((address, found.seconds))
}

/// Another channel to the same as `channel`, with at most such a `share` of what
/// it may have.
pub fn lend(channel: u64, share: Share) -> Result<u64, Fault> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = Request::Lend(LendRequest::default().with_share(share));
    let lent: LendResponse = ask(channel, &request, (&mut buffer, &mut slot))?;
    Ok(lent.internet.raw())
}
