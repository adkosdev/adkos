//! The limits of what a driver serves about its device.

use super::limits::{Field, check, decode_as};
use crate::{device_firmware, device_health, device_power};

#[test]
fn the_states_of_a_device_are_bounded() {
    check(
        |body| decode_as::<device_power::StatesResponse>(body),
        device_power::MAX_STATES,
        8,
        Field {
            before: 0,
            item: 7,
            after: 0,
        },
    );
}

#[test]
fn the_names_a_device_gives_of_itself_are_bounded() {
    check(
        |body| decode_as::<device_health::Health<'_>>(body),
        device_health::MAX_TEXT,
        64,
        Field {
            before: 4,
            item: 1,
            after: 10,
        },
    );
    check(
        |body| decode_as::<device_health::Health<'_>>(body),
        device_health::MAX_TEXT,
        64,
        Field {
            before: 8,
            item: 1,
            after: 6,
        },
    );
}

#[test]
fn the_names_and_versions_of_firmware_are_bounded() {
    check(
        |body| decode_as::<device_firmware::Part<'_>>(body),
        device_firmware::MAX_TEXT,
        64,
        Field {
            before: 0,
            item: 1,
            after: 7,
        },
    );
    check(
        |body| decode_as::<device_firmware::Part<'_>>(body),
        device_firmware::MAX_TEXT,
        64,
        Field {
            before: 4,
            item: 1,
            after: 3,
        },
    );
}

#[test]
fn the_parts_of_a_devices_firmware_are_bounded() {
    check(
        |body| decode_as::<device_firmware::PartsResponse<'_>>(body),
        device_firmware::MAX_PARTS,
        8,
        Field {
            before: 0,
            item: 11,
            after: 0,
        },
    );
}
