//! The limits of the bus protocols.

use super::limits::{Field, check, decode_as};
use crate::{gpio, i2c, spi, usb_c, usb_device, usb_endpoint};

#[test]
fn the_operations_of_an_i2c_transfer_are_bounded() {
    check(
        |body| decode_as::<i2c::TransferRequest<'_>>(body),
        i2c::MAX_OPERATIONS,
        16,
        Field {
            before: 0,
            item: 3,
            after: 4,
        },
    );
}

#[test]
fn the_data_of_an_i2c_transfer_is_bounded() {
    check(
        |body| decode_as::<i2c::TransferRequest<'_>>(body),
        i2c::MAX_DATA,
        3584,
        Field {
            before: 4,
            item: 1,
            after: 0,
        },
    );
    check(
        |body| decode_as::<i2c::TransferResponse<'_>>(body),
        i2c::MAX_DATA,
        3584,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_operations_of_an_spi_transfer_are_bounded() {
    check(
        |body| decode_as::<spi::TransferRequest<'_>>(body),
        spi::MAX_OPERATIONS,
        16,
        Field {
            before: 0,
            item: 5,
            after: 4,
        },
    );
}

#[test]
fn the_data_of_an_spi_transfer_is_bounded() {
    check(
        |body| decode_as::<spi::TransferRequest<'_>>(body),
        spi::MAX_DATA,
        3584,
        Field {
            before: 4,
            item: 1,
            after: 0,
        },
    );
    check(
        |body| decode_as::<spi::TransferResponse<'_>>(body),
        spi::MAX_DATA,
        3584,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_pins_of_a_grant_are_bounded() {
    check(
        |body| decode_as::<gpio::PinsResponse<'_>>(body),
        gpio::MAX_PINS,
        32,
        Field {
            before: 0,
            item: 5,
            after: 0,
        },
    );
}

#[test]
fn the_name_of_a_pin_is_bounded() {
    check(
        |body| decode_as::<gpio::Pin<'_>>(body),
        gpio::MAX_NAME,
        32,
        Field {
            before: 0,
            item: 1,
            after: 1,
        },
    );
}

#[test]
fn the_data_of_a_usb_control_request_is_bounded() {
    check(
        |body| decode_as::<usb_device::DescriptorResponse<'_>>(body),
        usb_device::MAX_DATA,
        3584,
        Field {
            before: 2,
            item: 1,
            after: 0,
        },
    );
    check(
        |body| decode_as::<usb_device::ControlOutRequest<'_>>(body),
        usb_device::MAX_DATA,
        3584,
        Field {
            before: 6,
            item: 1,
            after: 0,
        },
    );
    check(
        |body| decode_as::<usb_device::ControlInResponse<'_>>(body),
        usb_device::MAX_DATA,
        3584,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_interfaces_granted_of_a_usb_device_are_bounded() {
    check(
        |body| decode_as::<usb_device::DescribeResponse>(body),
        usb_device::MAX_INTERFACES,
        32,
        Field {
            before: 12,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_data_of_a_usb_transfer_in_a_message_is_bounded() {
    check(
        |body| decode_as::<usb_endpoint::SendRequest<'_>>(body),
        usb_endpoint::MAX_DATA,
        3072,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
    check(
        |body| decode_as::<usb_endpoint::ReceiveResponse<'_>>(body),
        usb_endpoint::MAX_DATA,
        3072,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_intervals_of_an_isochronous_transfer_are_bounded() {
    check(
        |body| decode_as::<usb_endpoint::IsochronousRequest>(body),
        usb_endpoint::MAX_INTERVALS,
        32,
        Field {
            before: 20,
            item: 4,
            after: 0,
        },
    );
    check(
        |body| decode_as::<usb_endpoint::IsochronousResponse>(body),
        usb_endpoint::MAX_INTERVALS,
        32,
        Field {
            before: 8,
            item: 5,
            after: 0,
        },
    );
}

#[test]
fn the_modes_of_a_usb_c_partner_are_bounded() {
    check(
        |body| decode_as::<usb_c::ModesResponse>(body),
        usb_c::MAX_MODES,
        16,
        Field {
            before: 0,
            item: 8,
            after: 0,
        },
    );
}
