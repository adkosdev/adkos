use super::*;

fn area(first: &[u8], second: &[u8]) -> [u8; 2 * COPY] {
    let mut area = [0; 2 * COPY];
    area[..first.len()].copy_from_slice(first);
    area[COPY..][..second.len()].copy_from_slice(second);
    area
}

#[test]
fn a_copy_decodes_to_what_was_encoded() {
    let copy = encode(7, b"header").unwrap();
    assert_eq!(decode(&copy), Some((7, &b"header"[..])));
    let largest = encode(1, &[9; MAX_HEADER]).unwrap();
    assert_eq!(
        decode(&largest).map(|(_, header)| header.len()),
        Some(MAX_HEADER)
    );
    assert_eq!(encode(1, &[9; MAX_HEADER + 1]), None);
    assert_eq!(new(&[9; MAX_HEADER + 1]), None);
}

#[test]
fn a_damaged_copy_does_not_decode() {
    let header = b"header";
    let copy = encode(7, header).unwrap();
    let checksum = FIXED + header.len();
    for at in [
        0,
        MAGIC.len(),
        FIXED - LENGTH,
        FIXED,
        checksum,
        checksum + CHECKSUM - 1,
    ] {
        let mut damaged = copy;
        damaged[at] ^= 1;
        assert_eq!(decode(&damaged), None, "byte {at}");
    }
    let mut long = copy;
    long[FIXED - LENGTH..FIXED].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(decode(&long), None);
    assert_eq!(decode(&copy[..checksum + CHECKSUM - 1]), None);
    assert_eq!(decode(&[0; COPY]), None);
}

#[test]
fn the_newest_whole_copy_wins() {
    let old = encode(1, b"old").unwrap();
    let new = encode(2, &[5; MAX_HEADER]).unwrap();
    let found =
        |area: &[u8; 2 * COPY]| newest(area).map(|newest| (newest.index, newest.generation));
    assert_eq!(found(&area(&old, &new)), Some((1, 2)));
    assert_eq!(found(&area(&new, &old)), Some((0, 2)));
    assert_eq!(found(&area(&old, &old)), Some((0, 1)));
    let mut torn = new;
    torn[COPY / 2..].fill(0);
    assert_eq!(found(&area(&old, &torn)), Some((0, 1)));
    assert_eq!(found(&area(&[0; COPY], &old)), Some((1, 1)));
    assert_eq!(newest(&[0; 2 * COPY]), None);
}

#[test]
fn a_new_area_holds_the_header_twice() {
    let area = new(b"header").unwrap();
    assert_eq!(decode(&area[..COPY]), Some((0, &b"header"[..])));
    assert_eq!(area[..COPY], area[COPY..]);
}

#[test]
fn a_disk_is_known_by_how_it_starts() {
    let copy = encode(3, b"header").unwrap();
    let current = |area: &[u8; 2 * COPY]| match kind(area) {
        Kind::Current(newest) => Some((newest.index, newest.header.to_vec())),
        _ => None,
    };
    assert_eq!(current(&area(&copy, &copy)), Some((0, b"header".to_vec())));
    assert_eq!(
        current(&area(b"garbage", &copy)),
        Some((1, b"header".to_vec()))
    );
    assert_eq!(kind(&area(b"adkfs\0\0\x05", &[])), Kind::Unknown);
    assert_eq!(kind(&area(&[], &[])), Kind::Unknown);
    assert_eq!(kind(&area(SCRATCH, &copy)), Kind::Scratch);
}

#[test]
fn older_formats_are_refused_as_older() {
    let copy = encode(3, b"header").unwrap();
    for magic in [&b"adkos-crypt3\0"[..], b"adkos-crypt2\0", b"adkos-crypt\0"] {
        let mut older = copy;
        older[..magic.len()].copy_from_slice(magic);
        assert_eq!(kind(&area(&older, &older)), Kind::Older, "{magic:?}");
    }
    assert_eq!(kind(&area(b"adkos-crypt5\0", &[])), Kind::Unknown);
}

#[test]
fn a_header_is_replaced_in_the_older_copy() {
    let first = new(b"first").unwrap();
    let found = newest(&first).unwrap();
    let (at, copy) = replace(&found, b"second").unwrap();
    assert_eq!(at, COPY_SECTORS);
    let mut area = first;
    area[at * SECTOR..][..COPY].copy_from_slice(&copy);
    let found = newest(&area).unwrap();
    assert_eq!(
        (found.index, found.generation, found.header),
        (1, 1, &b"second"[..])
    );
    let (at, copy) = replace(&found, b"third").unwrap();
    assert_eq!(at, 0);
    area[..COPY].copy_from_slice(&copy);
    assert_eq!(newest(&area).unwrap().header, b"third");
    let last = Newest {
        index: 0,
        generation: u32::MAX,
        header: b"",
    };
    assert_eq!(replace(&last, b"next"), None);
}

#[test]
fn the_two_copies_fill_the_area() {
    assert_eq!(2 * COPY, SECTORS * SECTOR);
    assert_eq!(COPY % SECTOR, 0);
}
