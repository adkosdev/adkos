//! The limits of what a driver serves about its device and itself, of what it
//! asks the base for and of how the kernel says that it failed.

use super::limits::{Decode, Field, check, decode_as};
use crate::{device_firmware, device_health, device_power, firmware, health, process};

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

#[test]
fn the_name_of_an_image_to_load_is_bounded() {
    check(
        |body| decode_as::<firmware::LoadRequest<'_>>(body),
        firmware::MAX_NAME,
        64,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn what_a_program_says_of_its_health_is_bounded() {
    for decode in [
        (|body| decode_as::<health::CheckResponse<'_>>(body)) as Decode,
        |body| decode_as::<health::ChangedEvent<'_>>(body),
    ] {
        check(
            decode,
            health::MAX_DETAIL,
            120,
            Field {
                before: 1,
                item: 1,
                after: 0,
            },
        );
    }
}

#[test]
fn the_name_of_a_fault_is_bounded() {
    check(
        |body| decode_as::<process::Fault<'_>>(body),
        process::MAX_FAULT,
        32,
        Field {
            before: 4,
            item: 1,
            after: 10,
        },
    );
}
