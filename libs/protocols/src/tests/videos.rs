//! The limits of what videos and their pictures send.

use adkos_wire::Error;

use super::limits::{Field, check, decode_as};
use crate::{video, video_session, video_stream};

#[test]
fn the_abilities_told_at_once_are_bounded() {
    check(
        |body| decode_as::<video::ListResponse>(body),
        video::MAX_ABILITIES,
        64,
        Field {
            before: 0,
            item: 43,
            after: 2,
        },
    );
}

#[test]
fn the_formats_told_at_once_are_bounded() {
    check(
        |body| decode_as::<video::FormatsResponse>(body),
        video::MAX_FORMATS,
        128,
        Field {
            before: 0,
            item: 13,
            after: 2,
        },
    );
}

#[test]
fn the_layers_of_a_picture_are_bounded() {
    check(
        |body| decode_as::<video_session::Picture>(body),
        video_session::MAX_LAYERS,
        4,
        Field {
            before: 20,
            item: 16,
            after: 0,
        },
    );
}

#[test]
fn the_pieces_of_a_coded_picture_are_bounded() {
    check(
        |body| decode_as::<video_session::DecodeRequest>(body),
        video_session::MAX_PIECES,
        16,
        Field {
            before: 8,
            item: 20,
            after: 37,
        },
    );
}

#[test]
fn the_references_of_a_picture_are_bounded() {
    check(
        |body| decode_as::<video_session::DecodeRequest>(body),
        video_session::MAX_REFERENCES,
        16,
        Field {
            before: 32,
            item: 5,
            after: 13,
        },
    );
}

#[test]
fn the_points_of_a_picture_are_bounded() {
    check(
        |body| decode_as::<video_session::DecodeRequest>(body),
        video_session::MAX_POINTS,
        8,
        Field {
            before: 41,
            item: 12,
            after: 4,
        },
    );
}

#[test]
fn the_layers_of_a_picture_of_a_stream_are_bounded() {
    check(
        |body| decode_as::<video_stream::Picture>(body),
        video_stream::MAX_LAYERS,
        4,
        Field {
            before: 20,
            item: 16,
            after: 0,
        },
    );
}

#[test]
fn the_points_a_stream_waits_for_are_bounded() {
    let points = |count: u32, items: usize| {
        let mut body = [0; 8].to_vec();
        body.extend(2_u32.to_le_bytes());
        body.extend([0; 4]);
        body.extend(count.to_le_bytes());
        body.extend([0; 12].repeat(items));
        decode_as::<video_stream::OfferRequest>(&body)
    };
    assert_eq!(video_stream::MAX_POINTS, 8);
    assert_eq!(points(0, 0), Ok(()));
    assert_eq!(points(8, 8), Ok(()));
    for count in [9, 80, 1_000_000, u32::MAX] {
        assert_eq!(points(count, 80), Err(Error::Long));
    }
}

#[test]
fn the_settings_changed_at_once_are_bounded() {
    let settings = |count: u32, items: usize| {
        let mut body = count.to_le_bytes().to_vec();
        for _ in 0..items {
            body.extend(1_u32.to_le_bytes());
            body.extend([0; 4]);
        }
        decode_as::<video_stream::SetRequest>(&body)
    };
    assert_eq!(video_stream::MAX_SETTINGS, 16);
    assert_eq!(settings(0, 0), Ok(()));
    assert_eq!(settings(16, 16), Ok(()));
    for count in [17, 160, 1_000_000, u32::MAX] {
        assert_eq!(settings(count, 160), Err(Error::Long));
    }
}

#[test]
fn the_formats_a_decoder_gives_are_bounded() {
    check(
        |body| decode_as::<video_stream::ShapeEvent<'_>>(body),
        video_stream::MAX_FORMATS,
        32,
        Field {
            before: 36,
            item: 12,
            after: 4,
        },
    );
}

#[test]
fn what_a_stream_says_of_the_light_is_bounded() {
    check(
        |body| decode_as::<video_stream::ShapeEvent<'_>>(body),
        video_stream::MAX_LIGHT,
        32,
        Field {
            before: 40,
            item: 1,
            after: 0,
        },
    );
}
