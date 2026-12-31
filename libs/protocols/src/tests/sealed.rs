//! What the messages of the sealed protocol hold at most.

use super::limits::{Field, check, decode_as};
use crate::sealed::{self, FindRequest, ListResponse, OpenRequest};

#[test]
fn the_path_of_a_sealed_directory_is_bounded() {
    check(
        |body| decode_as::<OpenRequest<'_>>(body),
        sealed::MAX_PATH,
        512,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn a_sealed_name_is_bounded() {
    check(
        |body| decode_as::<FindRequest<'_>>(body),
        sealed::MAX_NAME,
        288,
        Field {
            before: 16,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_entries_of_a_sealed_page_are_bounded() {
    check(
        |body| decode_as::<ListResponse<'_>>(body),
        sealed::MAX_ENTRIES,
        8,
        Field {
            before: 0,
            item: 13,
            after: 1,
        },
    );
}
