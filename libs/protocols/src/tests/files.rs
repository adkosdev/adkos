//! The limits of what a program sends to the file service and gets back.

use super::limits::{Decode, Field, check, decode_as};
use crate::{directory, open_file};

fn bytes(before: usize, after: usize) -> Field {
    Field {
        before,
        item: 1,
        after,
    }
}

#[test]
fn the_path_below_a_directory_is_bounded() {
    let opened: Decode = |body| decode_as::<directory::OpenRequest<'_>>(body);
    let moved: Decode = |body| decode_as::<directory::MoveToRequest<'_>>(body);
    check(opened, directory::MAX_PATH, 512, bytes(0, 4));
    check(moved, directory::MAX_PATH, 512, bytes(0, 5));
    check(moved, directory::MAX_PATH, 512, bytes(4, 1));
}

#[test]
fn the_name_of_an_entry_is_bounded() {
    let after: Decode = |body| decode_as::<directory::ListRequest<'_>>(body);
    let listed: Decode = |body| decode_as::<directory::Entry<'_>>(body);
    let changed: Decode = |body| decode_as::<directory::Name<'_>>(body);
    check(after, directory::MAX_NAME, 255, bytes(0, 0));
    check(listed, directory::MAX_NAME, 255, bytes(0, 17));
    check(changed, directory::MAX_NAME, 255, bytes(0, 0));
}

#[test]
fn the_entries_listed_at_once_are_bounded() {
    let listed: Decode = |body| decode_as::<directory::ListResponse<'_>>(body);
    let unnamed = Field {
        before: 0,
        item: 21,
        after: 1,
    };
    let changed: Decode = |body| decode_as::<directory::ChangesResponse<'_>>(body);
    let unnamed_changed = Field {
        before: 0,
        item: 4,
        after: 2,
    };
    check(listed, directory::MAX_ENTRIES, 12, unnamed);
    check(changed, directory::MAX_ENTRIES, 12, unnamed_changed);
}

#[test]
fn the_bytes_of_a_file_in_a_message_are_bounded() {
    let read: Decode = |body| decode_as::<open_file::ReadResponse<'_>>(body);
    let written: Decode = |body| decode_as::<open_file::WriteRequest<'_>>(body);
    check(read, open_file::MAX_DATA, 4032, bytes(0, 0));
    check(written, open_file::MAX_DATA, 4032, bytes(2, 0));
}
