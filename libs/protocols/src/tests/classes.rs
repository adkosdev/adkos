//! The limits of what disks, sensors, serial ports, input devices and sound send.

use super::limits::{Field, check, decode_as};
use crate::{audio, block_queue, input_device, sensor, serial};

#[test]
fn the_sensors_of_a_device_are_bounded() {
    check(
        |body| decode_as::<sensor::SensorsResponse<'_>>(body),
        sensor::MAX_SENSORS,
        32,
        Field {
            before: 0,
            item: 26,
            after: 1,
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
            before: 2,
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

#[test]
fn the_name_of_an_input_device_is_bounded() {
    check(
        |body| decode_as::<input_device::Description<'_>>(body),
        input_device::MAX_NAME,
        64,
        Field {
            before: 2,
            item: 1,
            after: 10,
        },
    );
}

#[test]
fn the_axes_of_an_input_device_are_bounded() {
    check(
        |body| decode_as::<input_device::Description<'_>>(body),
        input_device::MAX_AXES,
        32,
        Field {
            before: 6,
            item: 15,
            after: 6,
        },
    );
}

#[test]
fn the_lights_of_an_input_device_are_bounded() {
    check(
        |body| decode_as::<input_device::Description<'_>>(body),
        input_device::MAX_LIGHTS,
        32,
        Field {
            before: 10,
            item: 1,
            after: 2,
        },
    );
}

#[test]
fn the_changes_taken_at_once_are_bounded() {
    check(
        |body| decode_as::<input_device::TakeResponse>(body),
        input_device::MAX_CHANGES,
        128,
        Field {
            before: 0,
            item: 18,
            after: 2,
        },
    );
}

#[test]
fn the_keys_held_down_are_bounded() {
    check(
        |body| decode_as::<input_device::HeldResponse>(body),
        input_device::MAX_HELD,
        256,
        Field {
            before: 0,
            item: 4,
            after: 0,
        },
    );
}

#[test]
fn the_ports_of_a_sound_device_are_bounded() {
    check(
        |body| decode_as::<audio::PortsResponse<'_>>(body),
        audio::MAX_PORTS,
        32,
        Field {
            before: 0,
            item: 17,
            after: 0,
        },
    );
}

#[test]
fn the_name_of_a_sound_port_is_bounded() {
    check(
        |body| decode_as::<audio::Port<'_>>(body),
        audio::MAX_NAME,
        64,
        Field {
            before: 4,
            item: 1,
            after: 9,
        },
    );
}

#[test]
fn the_formats_of_a_sound_port_are_bounded() {
    check(
        |body| decode_as::<audio::FormatsResponse>(body),
        audio::MAX_FORMATS,
        256,
        Field {
            before: 0,
            item: 10,
            after: 0,
        },
    );
}

#[test]
fn the_channels_of_a_sound_format_are_bounded() {
    check(
        |body| decode_as::<audio::PlacesResponse>(body),
        audio::MAX_CHANNELS,
        64,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_model_of_a_disk_is_bounded() {
    check(
        |body| decode_as::<block_queue::IdentityResponse<'_>>(body),
        block_queue::MAX_MODEL,
        40,
        Field {
            before: 0,
            item: 1,
            after: 4,
        },
    );
}

#[test]
fn the_serial_number_of_a_disk_is_bounded() {
    check(
        |body| decode_as::<block_queue::IdentityResponse<'_>>(body),
        block_queue::MAX_SERIAL,
        20,
        Field {
            before: 4,
            item: 1,
            after: 0,
        },
    );
}
