//! The limits of what a program tells of a window, and of what it is asked.

extern crate std;

use std::vec::Vec;

use adkos_wire::Error;

use super::limits::{Field, check, decode_as};
use crate::accessibility::{self, Change, TakeResponse, TellRequest};

/// A message with `items` alike in a list that says it has `count`, and `after`.
fn list(count: u32, item: &[u8], items: usize, after: &[u8]) -> Vec<u8> {
    let mut body = Vec::from(count.to_le_bytes());
    body.extend(item.repeat(items));
    body.extend(after);
    body
}

/// `decode` takes lists of up to `most` and none past it.
fn check_list(most: u32, item: &[u8], decode: impl Fn(u32, &[u8], usize) -> Result<(), Error>) {
    assert_eq!(decode(0, item, 0), Ok(()));
    assert_eq!(decode(most, item, most as usize), Ok(()));
    for count in [most.saturating_add(1), 1_000, 1_000_000, u32::MAX] {
        assert_eq!(decode(count, item, 300), Err(Error::Long));
    }
}

#[test]
fn the_text_of_a_node_is_bounded() {
    check(
        |body| decode_as::<accessibility::Text<'_>>(body),
        accessibility::MAX_TEXT,
        200,
        Field {
            before: 0,
            item: 1,
            after: 1,
        },
    );
}

#[test]
fn the_changes_told_at_once_are_bounded() {
    assert_eq!(accessibility::MAX_CHANGES, 16);
    let mut focus = Vec::from(13_u32.to_le_bytes());
    focus.extend([0; 8]);
    check_list(16, &focus, |count, item, items| {
        let mut body = Vec::from([0; 8]);
        body.extend(list(count, item, items, &[0]));
        decode_as::<TellRequest<'_>>(&body)
    });
}

#[test]
fn the_children_in_a_change_are_bounded() {
    assert_eq!(accessibility::MAX_CHILDREN, 24);
    check_list(24, &[0; 8], |count, item, items| {
        let mut body = Vec::from(2_u32.to_le_bytes());
        body.extend(list(count, item, items, &[]));
        decode_as::<Change<'_>>(&body)
    });
}

#[test]
fn the_characters_in_a_change_are_bounded() {
    assert_eq!(accessibility::MAX_CHARACTERS, 16);
    check_list(16, &[0; 10], |count, item, items| {
        let mut body = Vec::from(9_u32.to_le_bytes());
        body.extend(list(count, item, items, &[]));
        decode_as::<Change<'_>>(&body)
    });
}

#[test]
fn the_acts_asked_at_once_are_bounded() {
    assert_eq!(accessibility::MAX_ASKS, 8);
    let mut click = Vec::from([0; 8]);
    click.extend(1_u32.to_le_bytes());
    click.push(0);
    check_list(8, &click, |count, item, items| {
        decode_as::<TakeResponse<'_>>(&list(count, item, items, &[0; 10]))
    });
}
