//! The limits of what a program is given when it starts.

use super::limits::{Decode, Field, check, decode_as};
use crate::{byte_stream, launch, launch_program, program};

fn bytes(before: usize, after: usize) -> Field {
    Field {
        before,
        item: 1,
        after,
    }
}

#[test]
fn the_text_of_an_argument_is_bounded() {
    let told: Decode = |body| decode_as::<program::Argument<'_>>(body);
    let given: Decode = |body| decode_as::<launch_program::Argument<'_>>(body);
    check(told, program::MAX_ARGUMENT, 480, bytes(0, 1));
    check(given, launch_program::MAX_ARGUMENT, 480, bytes(0, 1));
}

#[test]
fn the_arguments_in_a_message_are_bounded() {
    let empty = |after| Field {
        before: 0,
        item: 5,
        after,
    };
    let told: Decode = |body| decode_as::<program::ArgumentsResponse<'_>>(body);
    let given: Decode = |body| decode_as::<launch_program::ArgumentsRequest<'_>>(body);
    check(told, program::MAX_ARGUMENTS, 8, empty(1));
    check(given, launch_program::MAX_ARGUMENTS, 8, empty(0));
}

#[test]
fn the_value_of_a_variable_is_bounded() {
    let told: Decode = |body| decode_as::<program::Variable<'_>>(body);
    let given: Decode = |body| decode_as::<launch_program::Variable<'_>>(body);
    check(told, program::MAX_VALUE, 360, bytes(4, 1));
    check(given, launch_program::MAX_VALUE, 360, bytes(4, 1));
}

#[test]
fn the_variables_in_a_message_are_bounded() {
    let empty = |after| Field {
        before: 0,
        item: 9,
        after,
    };
    let told: Decode = |body| decode_as::<program::VariablesResponse<'_>>(body);
    let given: Decode = |body| decode_as::<launch_program::VariablesRequest<'_>>(body);
    check(told, program::MAX_VARIABLES, 8, empty(1));
    check(given, launch_program::MAX_VARIABLES, 8, empty(0));
}

#[test]
fn the_names_are_bounded() {
    let told: Decode = |body| decode_as::<program::LentRequest<'_>>(body);
    let given: Decode = |body| decode_as::<launch_program::Variable<'_>>(body);
    let started: Decode = |body| {
        let capsule = [&1_u32.to_le_bytes(), body].concat();
        decode_as::<launch::PrepareRequest<'_>>(&capsule)
    };
    check(told, program::MAX_NAME, 128, bytes(0, 0));
    check(given, launch_program::MAX_NAME, 128, bytes(0, 5));
    check(started, launch::MAX_NAME, 128, bytes(0, 0));
}

#[test]
fn the_tags_of_the_settings_are_bounded() {
    let settings: Decode = |body| decode_as::<program::Settings<'_>>(body);
    check(settings, program::MAX_TAG, 96, bytes(4, 6));
}

#[test]
fn the_languages_are_bounded() {
    let settings: Decode = |body| decode_as::<program::Settings<'_>>(body);
    let empty = Field {
        before: 0,
        item: 4,
        after: 10,
    };
    check(settings, program::MAX_LANGUAGES, 8, empty);
}

#[test]
fn the_time_zone_is_bounded() {
    let settings: Decode = |body| decode_as::<program::Settings<'_>>(body);
    check(settings, program::MAX_ZONE, 64, bytes(8, 2));
}

#[test]
fn the_bytes_of_a_stream_in_a_message_are_bounded() {
    let read: Decode = |body| decode_as::<byte_stream::ReadResponse<'_>>(body);
    let written: Decode = |body| decode_as::<byte_stream::WriteRequest<'_>>(body);
    check(read, byte_stream::MAX_DATA, 4064, bytes(0, 1));
    check(written, byte_stream::MAX_DATA, 4064, bytes(0, 0));
}
