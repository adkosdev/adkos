//! The limits of what the device classes send.

use super::limits::{Field, check, decode_as};
use crate::{sensor, serial};

#[test]
fn the_sensors_of_a_device_are_bounded() {
    check(
        |body| decode_as::<sensor::SensorsResponse<'_>>(body),
        sensor::MAX_SENSORS,
        32,
        Field {
            before: 0,
            item: 25,
            after: 0,
        },
    );
}

#[test]
fn the_name_of_a_sensor_is_bounded() {
    check(
        |body| decode_as::<sensor::Info<'_>>(body),
        sensor::MAX_NAME,
        32,
        Field {
            before: 1,
            item: 1,
            after: 20,
        },
    );
}

#[test]
fn the_values_of_a_sample_are_bounded() {
    check(
        |body| decode_as::<sensor::Sample>(body),
        sensor::MAX_VALUES,
        4,
        Field {
            before: 8,
            item: 8,
            after: 0,
        },
    );
}

#[test]
fn the_samples_taken_at_once_are_bounded() {
    check(
        |body| decode_as::<sensor::TakeResponse>(body),
        sensor::MAX_SAMPLES,
        64,
        Field {
            before: 0,
            item: 12,
            after: 5,
        },
    );
}

#[test]
fn the_data_of_a_serial_message_is_bounded() {
    check(
        |body| decode_as::<serial::WriteRequest<'_>>(body),
        serial::MAX_DATA,
        2048,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}
