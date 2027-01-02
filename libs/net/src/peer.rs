//! The other side of the wire, for tests and fuzzers: the router of a small
//! network, which gives the stack its address, and frames from any machine.
//!
//! Attack: none, never part of a program

use alloc::vec::Vec;

use super::{
    ACK, Address, BOOTP, COOKIE, FRAME, IPV4, Limit, Mac, OFFER, Owner, Stack, ethernet, udp,
};

pub const OWN: Mac = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
pub const ROUTER: Mac = [0x52, 0x55, 10, 0, 2, 2];
/// The address that the stack gets.
pub const GIVEN: Address = [10, 0, 2, 15];
/// The address of the router.
pub const SERVER: Address = [10, 0, 2, 2];
pub const ID: u32 = 0x1234_5678;

pub use crate::tcp::peer::{TcpPeer, tcp_of};

/// A frame with a datagram, as the router passes it on.
///
/// # Panics
///
/// When `data` is longer than a datagram may be.
#[must_use]
pub fn udp_frame(route: (Address, Address), ports: (u16, u16), data: &[u8]) -> Vec<u8> {
    let mut out = [0; FRAME];
    ethernet(&mut out, OWN, ROUTER, IPV4);
    let len = udp(&mut out, route, ports, data);
    out.get(..len).unwrap_or_default().to_vec()
}

/// What the router answers to DHCP: an offer or an acknowledgement.
#[must_use]
pub(crate) fn reply(kind: u8, id: u32) -> Vec<u8> {
    let mut body = Vec::from([2, 1, 6, 0]);
    body.extend(id.to_be_bytes());
    body.extend([0; 8]);
    body.extend(GIVEN);
    body.extend([0; 8]);
    body.extend(OWN);
    body.resize(BOOTP, 0);
    body.extend(COOKIE);
    body.extend([53, 1, kind, 54, 4]);
    body.extend(SERVER);
    body.extend([1, 4, 255, 255, 255, 0, 3, 4]);
    body.extend(SERVER);
    body.extend([6, 8, 10, 0, 2, 3, 8, 8, 8, 8]);
    body.push(255);
    udp_frame((SERVER, [255; 4]), (67, 68), &body)
}

/// A stack with an address, whose owners below 8 may hold so much.
#[must_use]
pub fn leased(limit: Limit) -> Stack {
    let mut stack = Stack::new(OWN, ID);
    for owner in 0..8 as Owner {
        stack.grant(owner, limit);
    }
    let mut out = [0; FRAME];
    stack.start(&mut out);
    stack.receive(&reply(OFFER, ID), &mut out);
    stack.receive(&reply(ACK, ID), &mut out);
    stack
}
