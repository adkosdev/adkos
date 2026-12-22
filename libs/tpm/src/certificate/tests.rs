extern crate std;

use std::vec::Vec;

use super::*;

fn response(code: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len().checked_add(10).unwrap()).unwrap();
    [
        &0x8001_u16.to_be_bytes()[..],
        &len.to_be_bytes(),
        &code.to_be_bytes(),
        body,
    ]
    .concat()
}

fn buffer_answer(property: u32, value: u32) -> Vec<u8> {
    let body = [
        &[0][..],
        &6_u32.to_be_bytes(),
        &1_u32.to_be_bytes(),
        &property.to_be_bytes(),
        &value.to_be_bytes(),
    ]
    .concat();
    response(0, &body)
}

/// A name of the SHA-256 kind, as `NV_ReadPublic` gives it after the
/// public area.
const NAME: [u8; 36] = {
    let mut name = [0x5a; 36];
    name[0] = 0;
    name[1] = 34;
    name[2] = 0;
    name[3] = 0x0b;
    name
};

fn public_answer(index: u32, attributes: u32, size: u16, trailing: &[u8]) -> Vec<u8> {
    let public = [
        &index.to_be_bytes()[..],
        &0x000b_u16.to_be_bytes(),
        &attributes.to_be_bytes(),
        &[0, 0],
        &size.to_be_bytes(),
        trailing,
    ]
    .concat();
    let len = u16::try_from(public.len()).unwrap().to_be_bytes();
    response(0, &[&len[..], &public, &NAME].concat())
}

fn piece_answer(bytes: &[u8]) -> Vec<u8> {
    let data = [
        &u16::try_from(bytes.len()).unwrap().to_be_bytes()[..],
        bytes,
    ]
    .concat();
    let size = u32::try_from(data.len()).unwrap().to_be_bytes();
    let mut answer = response(0, &[&size[..], &data, &[0, 0, 1, 0, 0]].concat());
    answer[..2].copy_from_slice(&0x8002_u16.to_be_bytes());
    answer
}

#[test]
fn the_read_buffer_is_at_least_one_byte_and_at_most_the_largest_certificate() {
    assert_eq!(
        buffer_question()[10..],
        [0, 0, 0, 6, 0, 0, 1, 0x2c, 0, 0, 0, 1]
    );
    for value in [0, 1, u32::from(MIN_BUFFER) - 1] {
        assert_eq!(buffer_max(&buffer_answer(0x12c, value)), Err(MALFORMED));
    }
    for value in [u32::from(MIN_BUFFER), 512, 1024, u32::from(MAX_SIZE)] {
        assert_eq!(
            buffer_max(&buffer_answer(0x12c, value)),
            Ok(u16::try_from(value).unwrap())
        );
    }
    for value in [u32::from(MAX_SIZE) + 1, 0xffff, 0x1_0000, u32::MAX] {
        assert_eq!(buffer_max(&buffer_answer(0x12c, value)), Ok(MAX_SIZE));
    }
    assert_eq!(buffer_max(&buffer_answer(0x12d, 1024)), Err(MALFORMED));
    assert_eq!(buffer_max(&response(0x101, &[])), Err(MALFORMED));
}

#[test]
fn the_stored_size_is_read_only_from_a_written_index_of_a_sane_size() {
    let written = 0x6206_0004 | WRITTEN;
    assert_eq!(
        size_question(),
        [0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x69, 1, 0xc0, 0, 0x0a]
    );
    assert_eq!(stored_size(&response(0x18b, &[])), Ok(None));
    assert_eq!(
        stored_size(&public_answer(INDEX, written & !WRITTEN, 900, &[])),
        Ok(None)
    );
    for size in [1, 900, MAX_SIZE] {
        assert_eq!(
            stored_size(&public_answer(INDEX, written, size, &[])),
            Ok(Some(size))
        );
    }
    for size in [0, MAX_SIZE + 1, u16::MAX] {
        assert_eq!(
            stored_size(&public_answer(INDEX, written, size, &[])),
            Err(MALFORMED)
        );
    }
    assert_eq!(
        stored_size(&public_answer(0x01c0_0002, written, 900, &[])),
        Err(MALFORMED)
    );
    assert_eq!(
        stored_size(&public_answer(INDEX, written, 900, &[0])),
        Err(MALFORMED)
    );
    let answer = public_answer(INDEX, written, 900, &[]);
    let without_name = &answer[..answer.len() - NAME.len()];
    let with_junk = [&answer[..], &[0, 0]].concat();
    for bad in [without_name, &with_junk[..]] {
        let body = &bad[10..];
        assert_eq!(stored_size(&response(0, body)), Err(MALFORMED));
    }
    assert_eq!(stored_size(&response(0x101, &[])), Err(0x101));
    assert_eq!(
        stored_size(&response(0, &[0, 3, 1, 0xc0, 0])),
        Err(MALFORMED)
    );
}

fn check_pieces(size: u16, buffer: u16) {
    let mut next = 0;
    for (offset, len) in pieces(size, buffer) {
        assert_eq!(offset, next, "size {size} buffer {buffer}");
        assert!(len > 0 && len <= buffer, "size {size} buffer {buffer}");
        next = offset.checked_add(len).unwrap();
    }
    assert_eq!(next, size, "size {size} buffer {buffer}");
}

#[test]
#[cfg_attr(miri, ignore = "millions of pieces outlast the Miri job")]
fn pieces_cover_the_certificate_for_every_buffer_and_size() {
    for buffer in 1..=MAX_SIZE {
        for size in [
            1,
            buffer.saturating_sub(1),
            buffer,
            buffer.saturating_add(1),
            MAX_SIZE,
        ] {
            check_pieces(size.clamp(1, MAX_SIZE), buffer);
        }
    }
    for size in 1..=MAX_SIZE {
        for buffer in [1, 2, 3, 512, 1024, MAX_SIZE] {
            check_pieces(size, buffer);
        }
    }
    assert_eq!(pieces(900, 0).count(), 0);
    assert_eq!(pieces(0, 1024).count(), 0);
}

#[test]
fn a_piece_is_read_with_the_owners_password_and_must_be_whole() {
    assert_eq!(
        read_piece(1024, 512)[10..],
        [
            0x40, 0, 0, 1, 1, 0xc0, 0, 0x0a, 0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0, 2, 0, 4, 0
        ]
    );
    let bytes = [0x30_u8; 7];
    assert_eq!(piece(&piece_answer(&bytes), 7), Ok(&bytes[..]));
    assert_eq!(piece(&piece_answer(&bytes), 8), Err(MALFORMED));
    assert_eq!(piece(&piece_answer(&bytes[..6]), 7), Err(MALFORMED));
    assert_eq!(piece(&response(0x28b, &[]), 7), Err(0x28b));
}

#[test]
fn padding_after_the_certificate_is_dropped() {
    let short = [0x30, 2, 5, 0, 0xff, 0xff];
    assert_eq!(without_padding(&short), &short[..4]);
    let mut long = std::vec![0x30, 0x82, 1, 0];
    long.resize(4 + 256, 7);
    long.extend_from_slice(&[0; 9]);
    assert_eq!(without_padding(&long).len(), 260);
    let mut medium = std::vec![0x30, 0x81, 200];
    medium.resize(3 + 200 + 1, 0);
    assert_eq!(without_padding(&medium).len(), 203);
}

#[test]
fn what_is_not_a_whole_sequence_is_kept_whole() {
    for stored in [
        &[0x31, 2, 0, 0][..],
        &[0x30, 9, 0],
        &[0x30, 0x82, 0xff],
        &[0x30, 0x83, 0, 0, 1, 0],
        &[],
    ] {
        assert_eq!(without_padding(stored), stored);
    }
    let mut indefinite = std::vec![0x30, 0x80];
    indefinite.resize(2 + 0x80 + 1, 0);
    assert_eq!(without_padding(&indefinite), &indefinite[..]);
}
