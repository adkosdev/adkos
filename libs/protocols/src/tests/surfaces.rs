//! The limits of what a program sends to the compositor and gets back.

extern crate std;

use std::vec::Vec;

use adkos_wire::Error;

use super::limits::{Decode, Field, check, decode_as};
use crate::{surface, surfaces, window_input};

#[test]
fn the_title_of_a_window_is_bounded() {
    let opened: Decode = |body| decode_as::<surfaces::OpenRequest<'_>>(body);
    let changed: Decode = |body| decode_as::<surface::TitleRequest<'_>>(body);
    let bytes = Field {
        before: 0,
        item: 1,
        after: 0,
    };
    check(opened, surfaces::MAX_TITLE, 256, bytes);
    check(changed, surface::MAX_TITLE, 256, bytes);
}

#[test]
fn the_formats_told_at_once_are_bounded() {
    let told: Decode = |body| decode_as::<surfaces::FormatsResponse>(body);
    let formats = Field {
        before: 0,
        item: 12,
        after: 1,
    };
    check(told, surfaces::MAX_FORMATS, 128, formats);
}

#[test]
fn the_layers_of_a_picture_are_bounded() {
    let described: Decode = |body| decode_as::<surface::Picture>(body);
    let layers = Field {
        before: 20,
        item: 16,
        after: 0,
    };
    check(described, surface::MAX_LAYERS, 4, layers);
}

#[test]
fn the_damage_of_a_frame_is_bounded() {
    let shown: Decode = |body| decode_as::<surface::Frame>(body);
    let rectangles = Field {
        before: 57,
        item: 16,
        after: 3,
    };
    check(shown, surface::MAX_DAMAGE, 16, rectangles);
}

#[test]
fn the_text_of_an_edit_is_bounded() {
    let edited: Decode = |body| decode_as::<window_input::Text<'_>>(body);
    let bytes = Field {
        before: 0,
        item: 1,
        after: 1,
    };
    check(edited, window_input::MAX_TEXT, 200, bytes);
}

#[test]
fn the_text_around_the_cursor_is_bounded() {
    let told: Decode = |body| decode_as::<window_input::Field<'_>>(body);
    let bytes = Field {
        before: 3,
        item: 1,
        after: 20,
    };
    check(told, window_input::MAX_AROUND, 1000, bytes);
}

#[test]
fn the_acts_told_at_once_are_bounded() {
    let acts = |count: u32, items: usize| {
        let mut left = Vec::from([0; 10]);
        left.extend(4_u32.to_le_bytes());
        left.push(1);
        let mut body = Vec::from(count.to_le_bytes());
        body.extend(left.repeat(items));
        body.extend([0; 2]);
        decode_as::<window_input::TakeResponse<'_>>(&body)
    };
    assert_eq!(window_input::MAX_ACTS, 16);
    assert_eq!(acts(0, 0), Ok(()));
    assert_eq!(acts(16, 16), Ok(()));
    for count in [17, 160, 1_000_000, u32::MAX] {
        assert_eq!(acts(count, 160), Err(Error::Long));
    }
}
