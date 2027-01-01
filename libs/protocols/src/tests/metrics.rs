//! The limits of the numbers that a program tells and of those that are read.

extern crate std;

use std::vec::Vec;

use adkos_wire::{Bytes, Error, List, MAX_BODY, Text, Wire, encode};

use super::limits::{Decode, Field, check, decode_as};
use crate::{metrics, metrics_reader};

const TEXT: &str = match core::str::from_utf8(&[b'a'; 256]) {
    Ok(text) => text,
    Err(_) => "",
};

/// A list or a text between that many bytes of zeros.
const fn field(before: usize, item: usize, after: usize) -> Field {
    Field {
        before,
        item,
        after,
    }
}

/// Decodes `body` after `before`.
fn after<'a, T: Wire<'a>>(before: &[u8], body: &[u8], whole: &'a mut Vec<u8>) -> Result<(), Error> {
    whole.extend([before, body].concat());
    decode_as::<T>(whole)
}

#[test]
fn what_a_program_declares_is_bounded() {
    let metric: Decode = |body| decode_as::<metrics::Metric<'_>>(body);
    let label: Decode = |body| decode_as::<metrics::Label<'_>>(body);
    for (decode, limit, on_wire, at) in [
        (metric, metrics::MAX_METRIC, 128, field(0, 1, 10)),
        (metric, metrics::MAX_ABOUT, 256, field(6, 1, 4)),
        (metric, metrics::MAX_LABELS, 12, field(10, 8, 0)),
        (label, metrics::MAX_NAME, 48, field(0, 1, 4)),
        (label, metrics::MAX_LABEL, 128, field(4, 1, 0)),
    ] {
        check(decode, limit, on_wire, at);
    }
}

#[test]
fn what_a_program_tells_at_once_is_bounded() {
    let spread: Decode = |body| decode_as::<metrics::Spread>(body);
    check(spread, metrics::MAX_BUCKETS, 258, field(16, 10, 0));

    assert_eq!(metrics::MAX_READINGS, 64);
    let reading = [&[0; 4][..], &[1, 0, 0, 0], &[0; 8]].concat();
    let told = |count: u32, items: usize| {
        let body = [&count.to_le_bytes()[..], &reading.repeat(items), &[0]].concat();
        assert!(body.len() <= MAX_BODY);
        decode_as::<metrics::TellRequest>(&body)
    };
    assert_eq!(told(0, 0), Ok(()));
    assert_eq!(told(64, 64), Ok(()));
    for count in [65, 640, 1_000_000, u32::MAX] {
        assert_eq!(told(count, 65), Err(Error::Long));
    }
}

#[test]
fn what_is_read_of_a_number_is_bounded() {
    let metric: Decode = |body| decode_as::<metrics_reader::Metric<'_>>(body);
    let label: Decode = |body| decode_as::<metrics_reader::Label<'_>>(body);
    let spread: Decode = |body| decode_as::<metrics_reader::Spread>(body);
    let source: Decode = |body| decode_as::<metrics_reader::Source<'_>>(body);
    let publisher: Decode = |body| {
        let before = [0, 0, 0, 0, 1];
        after::<metrics_reader::Source<'_>>(&before, body, &mut Vec::new())
    };
    let file: Decode = |body| decode_as::<metrics_reader::FromFile<'_>>(body);
    for (decode, limit, on_wire, at) in [
        (metric, metrics_reader::MAX_METRIC, 128, field(0, 1, 10)),
        (metric, metrics_reader::MAX_ABOUT, 256, field(6, 1, 4)),
        (metric, metrics_reader::MAX_LABELS, 12, field(10, 8, 0)),
        (label, metrics_reader::MAX_NAME, 48, field(0, 1, 4)),
        (label, metrics_reader::MAX_LABEL, 128, field(4, 1, 0)),
        (spread, metrics_reader::MAX_BUCKETS, 258, field(16, 10, 0)),
        (source, metrics_reader::MAX_ID, 96, field(0, 1, 18)),
        (publisher, metrics_reader::MAX_KEY, 64, field(0, 1, 17)),
        (file, metrics_reader::MAX_IMAGE, 64, field(0, 1, 4)),
        (file, metrics_reader::MAX_FILE_NAME, 128, field(4, 1, 0)),
    ] {
        check(decode, limit, on_wire, at);
    }
}

#[test]
fn the_largest_series_fits_in_a_message() {
    let label = metrics_reader::Label::default()
        .with_name(Text(TEXT.split_at(metrics_reader::MAX_NAME).0))
        .with_value(Text(TEXT.split_at(metrics_reader::MAX_LABEL).0));
    let labels = [label; metrics_reader::MAX_LABELS];
    let metric = metrics_reader::Metric::default()
        .with_name(Text(TEXT.split_at(metrics_reader::MAX_METRIC).0))
        .with_about(Text(TEXT.split_at(metrics_reader::MAX_ABOUT).0))
        .with_labels(List::from_slice(&labels).unwrap());
    let file = metrics_reader::FromFile::default()
        .with_image(Bytes(&[0; metrics_reader::MAX_IMAGE]))
        .with_name(Text(TEXT.split_at(metrics_reader::MAX_FILE_NAME).0));
    let source = metrics_reader::Source::default()
        .with_id(Text(TEXT.split_at(metrics_reader::MAX_ID).0))
        .with_publisher(Some(Bytes(&[0; metrics_reader::MAX_KEY])))
        .with_file(Some(file));
    let series = metrics_reader::Series::default()
        .with_source(source)
        .with_metric(metric);
    let mut body = [0; MAX_BODY];
    let (len, _) = encode(&series, 0, &mut body, &mut []).unwrap();
    assert!(len <= MAX_BODY - 512, "{len} bytes leave no room to grow");
}
