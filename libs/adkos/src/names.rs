//! The addresses of names, over the `internet` protocol.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

use adkos_protocols::internet::{self, Failure, Request, ResolveRequest, ResolveResponse};
use adkos_wire::Text;

use super::MAX_MESSAGE;
use super::protocol::{self, patience};
use super::udp::NotOpened;

/// The best address of `name`, in IPv4, asked through `channel`, which speaks
/// `internet`, and for how many seconds it holds. It waits for the answer.
pub fn resolve(channel: u64, name: &str) -> Result<([u8; 4], u32), NotOpened> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = Request::Resolve(ResolveRequest::default().with_name(Text(name)));
    let found: ResolveResponse<'_> = protocol::ask(
        channel,
        patience::NET,
        |call, bytes, handles| request.encode(call, internet::SINCE, bytes, handles),
        (&mut buffer, &mut slot),
        internet::SINCE,
        Failure::from_value,
    )?;
    let mut addresses = found.addresses.as_slice().iter();
    let address = addresses.find_map(|address| address.ip.0.try_into().ok());
    let address = address.ok_or(NotOpened::Failed(Failure::NotFound))?;
    Ok((address, found.seconds))
}
