//! The limits of what is copied, pasted and dragged between programs.

extern crate std;

use std::vec::Vec;

use adkos_wire::{Error, decode};

use super::limits::{Field, check, decode_as};
use crate::{offer, transfer};

/// `count` as a list of `items` alike says it, those, and `after`.
fn list(count: u32, item: &[u8], items: usize, after: &[u8]) -> Vec<u8> {
    let mut body = Vec::from(count.to_le_bytes());
    body.extend(item.repeat(items));
    body.extend(after);
    body
}

/// `decode` takes lists of up to `most` and none past it.
fn check_list(most: u32, decode: impl Fn(u32, usize) -> Result<(), Error>) {
    assert_eq!(decode(0, 0), Ok(()));
    assert_eq!(decode(most, most as usize), Ok(()));
    for count in [most.saturating_add(1), 1_000, 1_000_000, u32::MAX] {
        assert_eq!(decode(count, 400), Err(Error::Long));
    }
}

#[test]
fn the_kinds_of_what_is_copied_are_bounded() {
    check(
        |body| decode::<transfer::FormRequest<'_>>(body, &[1], 0).map(drop),
        transfer::MAX_KIND,
        96,
        Field {
            before: 0,
            item: 1,
            after: 4,
        },
    );
    assert_eq!(transfer::MAX_KINDS, 32);
    check_list(32, |count, items| {
        decode_as::<transfer::AcceptRequest<'_>>(&list(count, &[0; 4], items, &[0]))
    });
}

#[test]
fn the_name_of_a_file_that_is_copied_is_bounded() {
    check(
        |body| {
            let mut with_file = Vec::from(body);
            with_file.extend(1_u32.to_le_bytes());
            with_file.extend(0_u32.to_le_bytes());
            decode::<transfer::FileRequest<'_>>(&with_file, &[1], 0).map(drop)
        },
        transfer::MAX_NAME,
        255,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_kinds_of_an_offer_are_bounded() {
    check(
        |body| decode_as::<offer::ReadRequest<'_>>(body),
        offer::MAX_KIND,
        96,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
    assert_eq!(offer::MAX_KINDS, 16);
    check_list(16, |count, items| {
        decode_as::<offer::KindsResponse<'_>>(&list(count, &[0; 4], items, &[0]))
    });
}

#[test]
fn the_files_of_an_offer_are_bounded() {
    check(
        |body| decode_as::<offer::Name<'_>>(body),
        offer::MAX_NAME,
        255,
        Field {
            before: 0,
            item: 1,
            after: 1,
        },
    );
    assert_eq!(offer::MAX_FILES, 8);
    check_list(8, |count, items| {
        decode_as::<offer::FilesResponse<'_>>(&list(count, &[0; 5], items, &[0]))
    });
}
