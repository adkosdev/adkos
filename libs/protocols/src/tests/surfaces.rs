//! The limits of what a program sends to the compositor and gets back.

use super::limits::{Decode, Field, check, decode_as};
use crate::{surface, surfaces};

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
        before: 62,
        item: 16,
        after: 3,
    };
    check(shown, surface::MAX_DAMAGE, 16, rectangles);
}
