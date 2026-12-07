extern crate std;

use std::vec::Vec;

use super::authenticode_sha256;

const OPTIONAL: usize = 0x58;
const CERTIFICATES: usize = 0x18;
const CERTIFICATES_U32: u32 = 0x18;

/// A PE32+ image with two sections listed out of file order, data after
/// them and a certificate table at the end.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "offsets inside a fixed test image"
)]
fn image() -> Vec<u8> {
    let mut image = std::vec![0; 0x200];
    image[..2].copy_from_slice(b"MZ");
    put(&mut image, 0x3c, 0x40);
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    image[0x46..0x48].copy_from_slice(&2u16.to_le_bytes());
    image[0x54..0x56].copy_from_slice(&240u16.to_le_bytes());
    image[OPTIONAL..OPTIONAL + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    put(&mut image, OPTIONAL + 60, 0x200);
    put(&mut image, OPTIONAL + 64, 0xdead_beef);
    put(&mut image, OPTIONAL + 108, 16);
    let table = OPTIONAL + 240;
    put(&mut image, table + 16, 0x20);
    put(&mut image, table + 20, 0x240);
    put(&mut image, table + 56, 0x40);
    put(&mut image, table + 60, 0x200);
    image.extend(0..0x60u8);
    image.extend([0x55; 0x10]);
    image.extend([0xcc; CERTIFICATES]);
    let at = u32::try_from(image.len() - CERTIFICATES).unwrap();
    put(&mut image, OPTIONAL + 144, at);
    put(&mut image, OPTIONAL + 148, CERTIFICATES_U32);
    image
}

#[expect(
    clippy::arithmetic_side_effects,
    reason = "offsets inside a fixed test image"
)]
fn put(image: &mut [u8], at: usize, value: u32) {
    image[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[expect(clippy::arithmetic_side_effects, reason = "pairs of a fixed digest")]
fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_hash_skips_the_checksum_and_the_certificates_and_orders_sections() {
    let image = image();
    let expected = hex("1414db5c9be901635d47024bd0f44d3ded7bce4e447a323e26b7028e0ef40bda");
    assert_eq!(authenticode_sha256(&image).map(Vec::from), Some(expected));
    let mut other = image.clone();
    put(&mut other, OPTIONAL + 64, 1);
    let last = other.len() - 1;
    other[last] ^= 1;
    assert_eq!(authenticode_sha256(&other), authenticode_sha256(&image));
    other[0x210] ^= 1;
    assert_ne!(authenticode_sha256(&other), authenticode_sha256(&image));
}

#[test]
fn images_that_are_not_whole_pe32_plus_are_refused() {
    let image = image();
    let mut pe32 = image.clone();
    pe32[OPTIONAL] = 0x0b;
    pe32[OPTIONAL + 1] = 1;
    assert_eq!(authenticode_sha256(&pe32), None);
    let mut signature = image.clone();
    signature[0x40] = b'X';
    assert_eq!(authenticode_sha256(&signature), None);
    let mut outside = image.clone();
    put(&mut outside, OPTIONAL + 240 + 20, 0x1_0000);
    assert_eq!(authenticode_sha256(&outside), None);
    let mut too_many = image.clone();
    put(&mut too_many, OPTIONAL + 148, 0x1_0000);
    assert_eq!(authenticode_sha256(&too_many), None);
    assert_eq!(authenticode_sha256(&image[..0x100]), None);
    let mut dos = image.clone();
    dos[0] = b'X';
    assert_eq!(authenticode_sha256(&dos), None);
    let mut few_directories = image.clone();
    put(&mut few_directories, OPTIONAL + 108, 4);
    assert_eq!(authenticode_sha256(&few_directories), None);
    let mut short_headers = image.clone();
    put(&mut short_headers, OPTIONAL + 60, 0x80);
    assert_eq!(authenticode_sha256(&short_headers), None);
}

#[test]
fn the_certificate_table_must_end_the_image_after_the_sections() {
    let image = image();
    let mut early = image.clone();
    put(&mut early, OPTIONAL + 144, 0x250);
    assert_eq!(authenticode_sha256(&early), None);
    let mut unsigned = image[..0x270].to_vec();
    put(&mut unsigned, OPTIONAL + 144, 0);
    put(&mut unsigned, OPTIONAL + 148, 0);
    assert_eq!(authenticode_sha256(&unsigned), authenticode_sha256(&image));
    let mut empty_section = image.clone();
    put(&mut empty_section, OPTIONAL + 240 + 16, 0);
    assert_ne!(authenticode_sha256(&empty_section), None);
    assert_ne!(
        authenticode_sha256(&empty_section),
        authenticode_sha256(&image)
    );
}
