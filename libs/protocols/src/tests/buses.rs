//! The limits of the bus protocols, each driven to its value on the wire,
//! past it and to absurd counts.

extern crate std;

use std::vec;
use std::vec::Vec;

use adkos_wire::{Error, MAX_BODY, Wire, decode};

use crate::{gpio, i2c, spi, usb_device, usb_endpoint};

type Decode = fn(&[u8]) -> Result<(), Error>;

fn decode_as<'a, T: Wire<'a>>(body: &'a [u8]) -> Result<(), Error> {
    decode::<T>(body, &[], 0).map(|_| ())
}

/// Where a list lies in the body of a message, in bytes: what comes before
/// its count, each item, and what comes after the last.
#[derive(Clone, Copy)]
struct Field {
    before: usize,
    item: usize,
    after: usize,
}

impl Field {
    /// The body of a message with `count` items, all zeros but the count, and
    /// with no more items than a message could hold.
    fn body(self, count: usize) -> Vec<u8> {
        let mut body = vec![0; self.before];
        body.extend_from_slice(&u32::try_from(count).unwrap().to_le_bytes());
        let items = count.saturating_mul(self.item).min(MAX_BODY);
        body.extend(vec![0; items]);
        body.extend(vec![0; self.after]);
        body
    }
}

/// Checks that a list takes `limit` items, which is the number `on_wire` that
/// other languages also hold to, in a body that fits in a message, and
/// refuses any more.
fn check(decode: Decode, limit: usize, on_wire: usize, field: Field) {
    assert_eq!(limit, on_wire);
    let full = field.body(limit);
    assert!(full.len() <= MAX_BODY);
    assert_eq!(decode(&field.body(0)), Ok(()));
    assert_eq!(decode(&full), Ok(()));
    for count in [
        limit.saturating_add(1),
        limit.saturating_mul(10),
        1_000_000,
        u32::MAX as usize,
    ] {
        assert_eq!(decode(&field.body(count)), Err(Error::Long));
    }
}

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
