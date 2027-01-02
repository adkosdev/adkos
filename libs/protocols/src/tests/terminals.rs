//! The limits of what a terminal sends and takes.

extern crate std;

use std::vec::Vec;

use adkos_wire::Error;

use super::limits::{Field, check, decode_as};
use crate::terminal::{self, TakeResponse};

#[test]
fn the_bytes_written_at_once_are_bounded() {
    check(
        |body| decode_as::<terminal::WriteRequest<'_>>(body),
        terminal::MAX_WRITE,
        4064,
        Field {
            before: 0,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_text_of_an_input_is_bounded() {
    check(
        |body| decode_as::<terminal::Text<'_>>(body),
        terminal::MAX_TEXT,
        480,
        Field {
            before: 0,
            item: 1,
            after: 1,
        },
    );
}

#[test]
fn the_inputs_taken_at_once_are_bounded() {
    let inputs = |count: u32, items: usize| {
        let mut focus = Vec::from([0; 8]);
        focus.extend(7_u32.to_le_bytes());
        focus.push(1);
        let mut body = Vec::from(count.to_le_bytes());
        body.extend(focus.repeat(items));
        body.extend([0; 2]);
        decode_as::<TakeResponse<'_>>(&body)
    };
    assert_eq!(terminal::MAX_INPUTS, 8);
    assert_eq!(inputs(0, 0), Ok(()));
    assert_eq!(inputs(8, 8), Ok(()));
    for count in [9, 80, 1_000_000, u32::MAX] {
        assert_eq!(inputs(count, 80), Err(Error::Long));
    }
}
