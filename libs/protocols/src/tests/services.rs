//! The limits of the services' protocols on the wire.

use super::limits::{Field, check, decode_as};
use crate::{account, block, device, echo, install, process, sample, screen, socket};

/// Text or bytes with `before` and `after` bytes around them in the body.
const fn bytes(before: usize, after: usize) -> Field {
    Field {
        before,
        item: 1,
        after,
    }
}

/// The body of a list alone, each of whose items takes `item` bytes.
const fn list(item: usize) -> Field {
    Field {
        before: 0,
        item,
        after: 0,
    }
}

#[test]
fn the_label_of_an_echo_is_bounded() {
    check(
        |body| adkos_wire::decode::<echo::LendRequest<'_>>(body, &[1], 0).map(|_| ()),
        echo::MAX_LABEL,
        16,
        bytes(0, 4),
    );
}

#[test]
fn the_text_sent_to_the_screen_is_bounded() {
    check(
        |body| decode_as::<screen::TextRequest<'_>>(body),
        screen::MAX_TEXT,
        1024,
        bytes(0, 0),
    );
}

#[test]
fn the_data_of_a_block_is_bounded() {
    check(
        |body| decode_as::<block::ReadResponse<'_>>(body),
        block::MAX_DATA,
        3584,
        bytes(0, 0),
    );
}

#[test]
fn the_arguments_of_a_program_are_bounded() {
    check(
        |body| decode_as::<process::ArgumentsEvent<'_>>(body),
        process::MAX_ARGUMENTS,
        4076,
        bytes(0, 0),
    );
}

#[test]
fn the_name_of_an_account_is_bounded() {
    check(
        |body| decode_as::<account::UnlockRequest<'_>>(body),
        account::MAX_NAME,
        32,
        bytes(0, 4),
    );
}

#[test]
fn a_secret_is_bounded() {
    check(
        |body| decode_as::<account::UnlockRequest<'_>>(body),
        account::MAX_SECRET,
        128,
        bytes(4, 0),
    );
}

#[test]
fn a_recovery_code_is_bounded() {
    check(
        |body| decode_as::<account::CreateResponse<'_>>(body),
        account::MAX_CODE,
        256,
        bytes(0, 0),
    );
}

#[test]
fn a_stored_item_is_bounded() {
    check(
        |body| decode_as::<account::GetResponse<'_>>(body),
        account::MAX_ITEM,
        256,
        bytes(0, 0),
    );
}

#[test]
fn the_data_of_a_stream_is_bounded() {
    check(
        |body| decode_as::<socket::ReadResponse<'_>>(body),
        socket::MAX_DATA,
        4000,
        bytes(0, 0),
    );
}

#[test]
fn a_datagram_is_bounded() {
    check(
        |body| decode_as::<socket::SendToRequest<'_>>(body),
        socket::MAX_DATAGRAM,
        1472,
        bytes(8, 0),
    );
}

#[test]
fn the_name_of_a_host_is_bounded() {
    check(
        |body| decode_as::<socket::ResolveRequest<'_>>(body),
        socket::MAX_NAME,
        253,
        bytes(0, 4),
    );
}

#[test]
fn the_path_of_a_sample_is_bounded() {
    check(
        |body| decode_as::<sample::ListRequest<'_>>(body),
        sample::MAX_NAME,
        8,
        bytes(0, 1),
    );
}

#[test]
fn the_disks_an_installer_offers_are_bounded() {
    check(
        |body| decode_as::<install::DisksResponse<'_>>(body),
        install::MAX_DISKS,
        8,
        list(21),
    );
}

#[test]
fn the_name_of_a_disk_to_install_on_is_bounded() {
    check(
        |body| decode_as::<install::InstallRequest<'_>>(body),
        install::MAX_NAME,
        16,
        bytes(0, 6),
    );
}

#[test]
fn the_kind_of_a_partition_is_bounded() {
    check(
        |body| decode_as::<install::Partition<'_>>(body),
        install::MAX_KIND,
        8,
        bytes(0, 16),
    );
}

#[test]
fn the_text_of_a_device_is_bounded() {
    check(
        |body| decode_as::<device::Identity<'_>>(body),
        device::MAX_TEXT,
        64,
        bytes(5, 4),
    );
}

#[test]
fn the_protocols_of_a_device_are_bounded() {
    check(
        |body| decode_as::<device::ProtocolsResponse>(body),
        device::MAX_PROTOCOLS,
        16,
        list(12),
    );
}
