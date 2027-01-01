//! The limits of what a program writes to a log and of what is read from one.

extern crate std;

use std::vec::Vec;

use adkos_wire::{Error, Wire};

use super::limits::{Decode, Field, check, decode_as};
use crate::{log, log_reader};

/// A list or a text between that many bytes of zeros.
const fn field(before: usize, item: usize, after: usize) -> Field {
    Field {
        before,
        item,
        after,
    }
}

fn check_all(cases: &[(Decode, usize, usize, Field)]) {
    for &(decode, limit, on_wire, at) in cases {
        check(decode, limit, on_wire, at);
    }
}

/// Decodes `body` between two others.
fn within<'a, T: Wire<'a>>(
    before: &[u8],
    body: &[u8],
    after: &[u8],
    whole: &'a mut Vec<u8>,
) -> Result<(), Error> {
    whole.extend([before, body, after].concat());
    decode_as::<T>(whole)
}

/// The fields of a record, after `before` bytes of it and before one more.
fn check_fields(limit: usize, before: usize, decode: Decode) {
    assert_eq!(limit, 8);
    let item = [0, 0, 0, 0, 5, 0, 0, 0, 1];
    let body = |count: u32, items: usize| {
        let mut body = std::vec![0; before];
        body.extend(count.to_le_bytes());
        body.extend(item.repeat(items));
        body.push(0);
        decode(&body)
    };
    assert_eq!(body(0, 0), Ok(()));
    assert_eq!(body(8, 8), Ok(()));
    for count in [9, 80, 1_000_000, u32::MAX] {
        assert_eq!(body(count, 200), Err(Error::Long));
    }
}

#[test]
fn what_a_program_writes_is_bounded() {
    let record: Decode = |body| decode_as::<log::Record<'_>>(body);
    let name: Decode =
        |body| within::<log::Field<'_>>(&[], body, &[5, 0, 0, 0, 1], &mut Vec::new());
    let value: Decode = |body| within::<log::Value<'_>>(&[1, 0, 0, 0], body, &[], &mut Vec::new());
    let trace: Decode = |body| decode_as::<log::Trace<'_>>(body);
    let gave_up: Decode = |body| decode_as::<log::GaveUpRequest<'_>>(body);
    check_all(&[
        (record, log::MAX_TOPIC, 64, field(9, 1, 9)),
        (record, log::MAX_TEXT, 1024, field(13, 1, 5)),
        (name, log::MAX_NAME, 48, field(0, 1, 0)),
        (value, log::MAX_VALUE, 160, field(0, 1, 0)),
        (trace, log::MAX_TRACE, 16, field(0, 1, 8)),
        (gave_up, log::MAX_FILE, 128, field(0, 1, 8)),
    ]);
    check_fields(log::MAX_FIELDS, 17, record);
}

#[test]
fn what_is_read_of_a_program_is_bounded() {
    let record: Decode = |body| decode_as::<log_reader::Record<'_>>(body);
    let name: Decode =
        |body| within::<log_reader::Field<'_>>(&[], body, &[5, 0, 0, 0, 1], &mut Vec::new());
    let value: Decode =
        |body| within::<log_reader::Value<'_>>(&[1, 0, 0, 0], body, &[], &mut Vec::new());
    let trace: Decode = |body| decode_as::<log_reader::Trace<'_>>(body);
    check_all(&[
        (record, log_reader::MAX_TOPIC, 64, field(9, 1, 9)),
        (record, log_reader::MAX_TEXT, 1024, field(13, 1, 5)),
        (name, log_reader::MAX_NAME, 48, field(0, 1, 0)),
        (value, log_reader::MAX_VALUE, 160, field(0, 1, 0)),
        (trace, log_reader::MAX_TRACE, 16, field(0, 1, 8)),
    ]);
    check_fields(log_reader::MAX_FIELDS, 17, record);
}

#[test]
fn what_is_read_of_a_failure_is_bounded() {
    let crash: Decode = |body| decode_as::<log_reader::Crash<'_>>(body);
    let gave_up: Decode = |body| decode_as::<log_reader::GaveUp<'_>>(body);
    let health: Decode = |body| decode_as::<log_reader::Health<'_>>(body);
    let panic: Decode = |body| decode_as::<log_reader::Panic<'_>>(body);
    check_all(&[
        (crash, log_reader::MAX_FAULT, 32, field(4, 1, 17)),
        (crash, log_reader::MAX_IMAGE, 64, field(16, 1, 5)),
        (crash, log_reader::MAX_FRAMES, 32, field(20, 8, 1)),
        (panic, log_reader::MAX_IMAGE, 64, field(8, 1, 16)),
        (panic, log_reader::MAX_FILE, 128, field(12, 1, 12)),
        (panic, log_reader::MAX_FAULT, 32, field(20, 1, 4)),
        (panic, log_reader::MAX_FRAMES, 32, field(24, 8, 0)),
        (gave_up, log_reader::MAX_FILE, 128, field(0, 1, 4)),
        (health, log_reader::MAX_DETAIL, 120, field(1, 1, 0)),
    ]);
}

#[test]
fn who_wrote_an_entry_and_when_is_bounded() {
    let source: Decode = |body| decode_as::<log_reader::Source<'_>>(body);
    let publisher: Decode = |body| {
        let before = [0, 0, 0, 0, 1];
        within::<log_reader::Source<'_>>(&before, body, &[], &mut Vec::new())
    };
    let file: Decode = |body| decode_as::<log_reader::FromFile<'_>>(body);
    let entry: Decode =
        |body| within::<log_reader::Entry<'_>>(&[], body, &[2, 0, 0, 0], &mut Vec::new());
    let id: Decode = |body| within::<log_reader::Filter<'_>>(&[1], body, &[], &mut Vec::new());
    let boot: Decode =
        |body| within::<log_reader::Filter<'_>>(&[0, 0, 1], body, &[], &mut Vec::new());
    check_all(&[
        (source, log_reader::MAX_ID, 96, field(0, 1, 18)),
        (publisher, log_reader::MAX_KEY, 64, field(0, 1, 17)),
        (file, log_reader::MAX_IMAGE, 64, field(0, 1, 4)),
        (file, log_reader::MAX_LABEL, 128, field(4, 1, 0)),
        (entry, log_reader::MAX_BOOT, 16, field(9, 1, 31)),
        (id, log_reader::MAX_ID, 96, field(0, 1, 2)),
        (boot, log_reader::MAX_BOOT, 16, field(0, 1, 0)),
    ]);
}
