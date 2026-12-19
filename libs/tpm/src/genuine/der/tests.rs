//! Names, lengths and extensions written by hand, beside the certificates
//! the chain check's own tests use.

extern crate std;

use std::vec::Vec;

use super::{as_utf8, encoded, names_a_tpm};

/// An attribute of `oid` holding `value` as `tag`, in a set of its own.
fn rdn(oid: &[u8], tag: u8, value: &[u8]) -> Vec<u8> {
    let attribute = [encoded(0x06, oid).unwrap(), encoded(tag, value).unwrap()].concat();
    encoded(0x31, &encoded(0x30, &attribute).unwrap()).unwrap()
}

const COUNTRY: &[u8] = &[0x55, 0x04, 0x06];
const SERIAL: &[u8] = &[0x55, 0x04, 0x05];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const MANUFACTURER: &[u8] = &[0x67, 0x81, 0x05, 0x02, 0x01];
const MODEL: &[u8] = &[0x67, 0x81, 0x05, 0x02, 0x02];

#[test]
fn lengths_are_written_in_their_shortest_form() {
    assert_eq!(encoded(4, &[7; 0x7f]).unwrap()[..2], [4, 0x7f]);
    assert_eq!(encoded(4, &[7; 0x80]).unwrap()[..3], [4, 0x81, 0x80]);
    assert_eq!(encoded(4, &[7; 0xff]).unwrap()[..3], [4, 0x81, 0xff]);
    assert_eq!(encoded(4, &[7; 0x100]).unwrap()[..4], [4, 0x82, 1, 0]);
    assert_eq!(encoded(4, &[7; 0x100]).unwrap().len(), 0x104);
    assert!(encoded(4, &std::vec![7; 0x1_0000]).is_none());
}

#[test]
fn only_names_with_printable_strings_change_and_countries_stay() {
    let printable = [
        rdn(COUNTRY, 0x13, b"CH"),
        rdn(SERIAL, 0x13, b"7"),
        rdn(COMMON_NAME, 0x13, b"CA"),
    ]
    .concat();
    let utf8 = [
        rdn(COUNTRY, 0x13, b"CH"),
        rdn(SERIAL, 0x13, b"7"),
        rdn(COMMON_NAME, 0x0c, b"CA"),
    ]
    .concat();
    assert_eq!(as_utf8(&printable), Some(utf8.clone()));
    assert_eq!(as_utf8(&utf8), None);
    assert_eq!(as_utf8(&rdn(COUNTRY, 0x13, b"CH")), None);
    let long = rdn(COMMON_NAME, 0x13, &[b'a'; 300]);
    assert_eq!(as_utf8(&long), Some(rdn(COMMON_NAME, 0x0c, &[b'a'; 300])));
    assert_eq!(as_utf8(&printable[..printable.len() - 1]), None);
}

/// Extensions holding a `subjectAltName` with `name` as a directory name,
/// after another extension and with its critical flag.
fn extensions(name: &[u8]) -> Vec<u8> {
    let directory = encoded(0xa4, &encoded(0x30, name).unwrap()).unwrap();
    let names = encoded(0x30, &directory).unwrap();
    let alt_name = [
        encoded(0x06, &[0x55, 0x1d, 0x11]).unwrap(),
        encoded(0x01, &[0xff]).unwrap(),
        encoded(0x04, &names).unwrap(),
    ]
    .concat();
    let key_usage = [
        encoded(0x06, &[0x55, 0x1d, 0x0f]).unwrap(),
        encoded(0x04, &[3, 2, 5, 0x20]).unwrap(),
    ]
    .concat();
    [
        encoded(0x30, &key_usage).unwrap(),
        encoded(0x30, &alt_name).unwrap(),
    ]
    .concat()
}

#[test]
fn only_an_alt_name_with_a_tpm_maker_names_a_tpm() {
    assert!(names_a_tpm(&extensions(&rdn(MANUFACTURER, 0x0c, b"id:1"))));
    let both = [rdn(MODEL, 0x0c, b"T"), rdn(MANUFACTURER, 0x0c, b"id:1")].concat();
    assert!(names_a_tpm(&extensions(&both)));
    assert!(!names_a_tpm(&extensions(&rdn(MODEL, 0x0c, b"T"))));
    assert!(!names_a_tpm(&[]));
    let cut = extensions(&rdn(MANUFACTURER, 0x0c, b"id:1"));
    assert!(!names_a_tpm(&cut[..cut.len() - 1]));
}
