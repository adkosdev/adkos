//! The limits of what network cards and radios send.

use super::limits::{Field, check, decode_as};
use crate::{network, network_queue, wireless};

#[test]
fn the_address_of_a_flow_is_bounded() {
    check(
        |body| decode_as::<network::Flow<'_>>(body),
        network::MAX_IP,
        16,
        Field {
            before: 1,
            item: 1,
            after: 6,
        },
    );
}

#[test]
fn the_groups_of_a_network_card_are_bounded() {
    check(
        |body| decode_as::<network::GroupsRequest<'_>>(body),
        network::MAX_GROUPS,
        192,
        Field {
            before: 0,
            item: 1,
            after: 1,
        },
    );
}

#[test]
fn the_key_that_spreads_flows_is_bounded() {
    check(
        |body| decode_as::<network::SpreadRequest<'_>>(body),
        network::MAX_KEY,
        52,
        Field {
            before: 0,
            item: 1,
            after: 4,
        },
    );
}

#[test]
fn the_table_that_spreads_flows_is_bounded() {
    check(
        |body| decode_as::<network::SpreadRequest<'_>>(body),
        network::MAX_TABLE,
        128,
        Field {
            before: 4,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_pieces_of_a_packet_are_bounded() {
    check(
        |body| decode_as::<network_queue::SendRequest>(body),
        network_queue::MAX_PIECES,
        4,
        Field {
            before: 0,
            item: 16,
            after: 4,
        },
    );
}

#[test]
fn the_packets_received_at_once_are_bounded() {
    check(
        |body| decode_as::<network_queue::ReceiveResponse>(body),
        network_queue::MAX_PACKETS,
        64,
        Field {
            before: 0,
            item: 16,
            after: 4,
        },
    );
}

#[test]
fn the_channels_of_a_radio_are_bounded() {
    check(
        |body| decode_as::<wireless::Description<'_>>(body),
        wireless::MAX_CHANNELS,
        128,
        Field {
            before: 0,
            item: 8,
            after: 8,
        },
    );
}

#[test]
fn the_ciphers_of_a_radio_are_bounded() {
    check(
        |body| decode_as::<wireless::Description<'_>>(body),
        wireless::MAX_CIPHERS,
        16,
        Field {
            before: 4,
            item: 1,
            after: 4,
        },
    );
}

#[test]
fn the_abilities_of_a_radio_are_bounded() {
    check(
        |body| decode_as::<wireless::Description<'_>>(body),
        wireless::MAX_ABILITIES,
        512,
        Field {
            before: 8,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_channels_of_a_scan_are_bounded() {
    check(
        |body| decode_as::<wireless::ScanRequest<'_>>(body),
        wireless::MAX_SCANNED,
        32,
        Field {
            before: 0,
            item: 2,
            after: 7,
        },
    );
}

#[test]
fn the_name_of_a_wireless_network_is_bounded() {
    check(
        |body| decode_as::<wireless::ScanRequest<'_>>(body),
        wireless::MAX_NAME,
        32,
        Field {
            before: 7,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_answer_of_an_access_point_is_bounded() {
    check(
        |body| decode_as::<wireless::AssociatedRequest<'_>>(body),
        wireless::MAX_ANSWER,
        1024,
        Field {
            before: 2,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_key_of_a_radio_is_bounded() {
    check(
        |body| decode_as::<wireless::KeyRequest<'_>>(body),
        wireless::MAX_KEY,
        32,
        Field {
            before: 3,
            item: 1,
            after: 4,
        },
    );
}

#[test]
fn a_frame_of_a_radio_is_bounded() {
    check(
        |body| decode_as::<wireless::SendRequest<'_>>(body),
        wireless::MAX_FRAME,
        2304,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}
