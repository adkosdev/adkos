//! The limits of what a program sends to the network service and gets back.

use super::limits::{Decode, Field, check, decode_as};
use crate::{internet, tcp, tcp_listener, udp};

fn bytes(before: usize, after: usize) -> Field {
    Field {
        before,
        item: 1,
        after,
    }
}

#[test]
fn the_name_of_a_machine_is_bounded() {
    let asked: Decode = |body| decode_as::<internet::ResolveRequest<'_>>(body);
    check(asked, internet::MAX_NAME, 253, bytes(0, 0));
}

#[test]
fn the_addresses_of_a_name_are_bounded() {
    let found: Decode = |body| decode_as::<internet::ResolveResponse<'_>>(body);
    let empty = Field {
        before: 0,
        item: 8,
        after: 4,
    };
    check(found, internet::MAX_ADDRESSES, 16, empty);
}

#[test]
fn the_bytes_of_an_address_are_bounded() {
    let any: [(Decode, usize); 4] = [
        (
            |body| decode_as::<internet::Address<'_>>(body),
            internet::MAX_IP,
        ),
        (|body| decode_as::<tcp::Address<'_>>(body), tcp::MAX_IP),
        (
            |body| decode_as::<tcp_listener::Address<'_>>(body),
            tcp_listener::MAX_IP,
        ),
        (|body| decode_as::<udp::Address<'_>>(body), udp::MAX_IP),
    ];
    for (decode, limit) in any {
        check(decode, limit, 16, bytes(0, 4));
    }
}

#[test]
fn the_bytes_of_a_connection_in_a_message_are_bounded() {
    let read: Decode = |body| decode_as::<tcp::ReadResponse<'_>>(body);
    let written: Decode = |body| decode_as::<tcp::WriteRequest<'_>>(body);
    check(read, tcp::MAX_DATA, 4064, bytes(0, 1));
    check(written, tcp::MAX_DATA, 4064, bytes(0, 0));
}

#[test]
fn the_bytes_of_a_datagram_in_a_message_are_bounded() {
    let sent: Decode = |body| decode_as::<udp::SendRequest<'_>>(body);
    let taken: Decode = |body| decode_as::<udp::ReceiveResponse<'_>>(body);
    let burst = 13;
    check(sent, udp::MAX_DATA, 3968, bytes(burst + 8, 0));
    check(taken, udp::MAX_DATA, 3968, bytes(burst + 4, 0));
}
