//! The limits of what screens, planes and their pictures send.

use adkos_wire::Error;

use super::limits::{Field, check, decode_as};
use crate::{display, display_frames};

#[test]
fn the_outputs_of_a_card_are_bounded() {
    check(
        |body| decode_as::<display::ListResponse>(body),
        display::MAX_OUTPUTS,
        64,
        Field {
            before: 0,
            item: 4,
            after: 4,
        },
    );
}

#[test]
fn the_planes_of_a_card_are_bounded() {
    check(
        |body| decode_as::<display::ListResponse>(body),
        display::MAX_PLANES,
        128,
        Field {
            before: 4,
            item: 4,
            after: 0,
        },
    );
}

#[test]
fn a_block_of_a_screens_description_is_bounded() {
    check(
        |body| decode_as::<display::EdidResponse<'_>>(body),
        display::EDID_BLOCK,
        128,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_outputs_a_plane_can_be_on_are_bounded() {
    check(
        |body| decode_as::<display_frames::PlaneResponse>(body),
        display_frames::MAX_OUTPUTS,
        64,
        Field {
            before: 14,
            item: 4,
            after: 0,
        },
    );
}

#[test]
fn the_timings_told_at_once_are_bounded() {
    check(
        |body| decode_as::<display_frames::ModesResponse>(body),
        display_frames::MAX_MODES,
        32,
        Field {
            before: 0,
            item: 22,
            after: 2,
        },
    );
}

#[test]
fn the_formats_told_at_once_are_bounded() {
    check(
        |body| decode_as::<display_frames::FormatsResponse>(body),
        display_frames::MAX_FORMATS,
        128,
        Field {
            before: 0,
            item: 12,
            after: 0,
        },
    );
}

#[test]
fn the_steps_of_a_pipeline_are_bounded() {
    check(
        |body| decode_as::<display_frames::StepsResponse>(body),
        display_frames::MAX_STEPS,
        16,
        Field {
            before: 0,
            item: 10,
            after: 0,
        },
    );
}

#[test]
fn the_layers_of_a_picture_are_bounded() {
    check(
        |body| decode_as::<display_frames::Picture>(body),
        display_frames::MAX_LAYERS,
        4,
        Field {
            before: 20,
            item: 16,
            after: 0,
        },
    );
}

#[test]
fn what_a_screen_is_told_of_the_light_is_bounded() {
    check(
        |body| decode_as::<display_frames::Signal<'_>>(body),
        display_frames::MAX_LIGHT,
        32,
        Field {
            before: 9,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_changes_added_at_once_are_bounded() {
    let away = [[0; 4], 8_u32.to_le_bytes()].concat();
    let changes = |count: u32, items: usize| {
        let mut body = count.to_le_bytes().to_vec();
        for _ in 0..items {
            body.extend(&away);
            body.push(1);
        }
        decode_as::<display_frames::SetRequest<'_>>(&body)
    };
    assert_eq!(display_frames::MAX_CHANGES, 16);
    assert_eq!(changes(0, 0), Ok(()));
    assert_eq!(changes(16, 16), Ok(()));
    for count in [17, 160, 1_000_000, u32::MAX] {
        assert_eq!(changes(count, 160), Err(Error::Long));
    }
}
