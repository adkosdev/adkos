extern crate std;

use std::vec::Vec;

use super::*;

fn collect(archive: &[u8]) -> Result<Vec<File<'_>>, Error> {
    files(archive).collect()
}

#[test]
fn archives_round_trip() {
    let archive = archive(&[("hello", b"hi"), ("empty", b""), ("big", &[7; 1500])]).unwrap();
    assert_eq!(archive.len() % BLOCK, 0);
    let found = collect(&archive).unwrap();
    assert_eq!(found.len(), 3);
    assert_eq!(
        found[0],
        File {
            name: "hello",
            data: b"hi"
        }
    );
    assert_eq!(found[1].data, b"");
    assert_eq!(found[2].data, &[7; 1500]);
}

#[test]
fn empty_input_has_no_files() {
    assert!(collect(&[]).unwrap().is_empty());
    assert!(collect(&archive(&[]).unwrap()).unwrap().is_empty());
}

#[test]
fn damaged_archives_are_rejected() {
    let good = archive(&[("hello", b"hi")]).unwrap();
    let mut corrupt = good.clone();
    corrupt[0] = b'j';
    assert_eq!(collect(&corrupt), Err(Error::BadChecksum));
    let mut foreign = good.clone();
    foreign[MAGIC.start] = b'x';
    assert_eq!(collect(&foreign), Err(Error::NotUstar));
    assert_eq!(collect(&good[..=BLOCK]), Err(Error::Truncated));
    assert_eq!(collect(&good[..100]).unwrap(), []);
}

#[test]
fn oversized_lengths_do_not_overflow() {
    let mut header = archive(&[("hello", b"hi")]).unwrap();
    octal(&mut header[SIZE], 0o77_777_777_777);
    reseal(&mut header);
    assert_eq!(collect(&header), Err(Error::Truncated));
}

#[test]
fn directories_are_skipped() {
    let mut archive = archive(&[("dir/", b""), ("dir/file", b"x")]).unwrap();
    archive[KIND] = b'5';
    reseal(&mut archive);
    assert_eq!(
        collect(&archive).unwrap(),
        [File {
            name: "dir/file",
            data: b"x"
        }]
    );
}

fn reseal(archive: &mut [u8]) {
    let header = archive.first_chunk_mut::<BLOCK>().unwrap();
    let sum = checksum(header);
    let (space, digits) = header[CHECKSUM].split_last_mut().unwrap();
    octal(digits, sum);
    *space = b' ';
}

#[test]
fn sizes_are_octal_only() {
    let mut archive = archive(&[("hello", b"hi")]).unwrap();
    archive[SIZE].copy_from_slice(b"00000000008\0");
    reseal(&mut archive);
    assert_eq!(collect(&archive), Err(Error::BadNumber));
}

#[test]
fn the_checksum_is_the_byte_sum_with_its_field_as_spaces() {
    let mut header = [0; BLOCK];
    assert_eq!(checksum(&header), 8 * u64::from(b' '));
    header[0] = b'a';
    header[CHECKSUM.start] = 0xff;
    assert_eq!(checksum(&header), 8 * u64::from(b' ') + u64::from(b'a'));
}

#[test]
fn the_longest_names_read_back_and_archives_end_with_two_blocks() {
    for len in [99, 100] {
        let longest = "n".repeat(len);
        let built = archive(&[(&longest, b"x")]).unwrap();
        assert_eq!(collect(&built).unwrap()[0].name, longest);
        assert_eq!(built.len(), 4 * BLOCK);
    }
    assert_eq!(archive(&[]).unwrap(), [0; 2 * BLOCK]);
}

#[test]
fn names_the_reader_would_not_give_back_are_refused() {
    let long = "n".repeat(101);
    for name in ["", "he\0llo", &long] {
        assert_eq!(archive(&[(name, b"x")]), Err(Error::BadName), "{name:?}");
    }
    assert_eq!(
        archive(&[("hello", b"x"), ("net", b"n"), ("hello", b"y")]),
        Err(Error::DuplicateName)
    );
}

#[test]
fn sizes_up_to_eleven_octal_digits_fit() {
    let largest = usize::try_from(MAX_SIZE).unwrap();
    assert_eq!(check_size(largest), Ok(()));
    for over in [largest + 1, largest * 10, usize::MAX] {
        assert_eq!(check_size(over), Err(Error::TooLarge));
    }
    assert_eq!(MAX_SIZE, 0o77_777_777_777);
}
