use super::*;

fn area(first: &[u8; COPY], second: &[u8; COPY]) -> [u8; 2 * COPY] {
    let mut area = [0; 2 * COPY];
    area[..COPY].copy_from_slice(first);
    area[COPY..].copy_from_slice(second);
    area
}

#[test]
fn a_copy_decodes_to_what_was_encoded() {
    let copy = encode(7, b"header").unwrap();
    assert!(starts(&copy));
    assert_eq!(decode(&copy), Some((7, &b"header"[..])));
    let largest = encode(1, &[9; MAX_HEADER]).unwrap();
    assert_eq!(
        decode(&largest).map(|(_, header)| header.len()),
        Some(MAX_HEADER)
    );
    assert_eq!(encode(1, &[9; MAX_HEADER + 1]), None);
}

#[test]
fn a_damaged_copy_does_not_decode() {
    let copy = encode(7, b"header").unwrap();
    for at in [
        0,
        MAGIC.len(),
        MAGIC.len() + 4,
        MAGIC.len() + 6,
        MAGIC.len() + 12,
        MAGIC.len() + 6 + 6 + 47,
    ] {
        let mut damaged = copy;
        damaged[at] ^= 1;
        assert_eq!(decode(&damaged), None, "byte {at}");
    }
    let mut long = copy;
    long[MAGIC.len() + 4..MAGIC.len() + 6].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(decode(&long), None);
    assert_eq!(decode(&copy[..MAGIC.len() + 6 + 6 + 47]), None);
    assert_eq!(decode(&[0; COPY]), None);
}

#[test]
fn the_newest_whole_copy_wins() {
    let old = encode(1, b"old").unwrap();
    let new = encode(2, b"new").unwrap();
    let newest_header =
        |area: &[u8; 2 * COPY]| newest(area).map(|newest| (newest.index, newest.header.to_vec()));
    assert_eq!(newest_header(&area(&old, &new)), Some((1, b"new".to_vec())));
    assert_eq!(newest_header(&area(&new, &old)), Some((0, b"new".to_vec())));
    assert_eq!(newest_header(&area(&old, &old)), Some((0, b"old".to_vec())));
    let mut torn = new;
    torn[COPY / 2..].fill(0);
    torn[MAGIC.len() + 8] ^= 1;
    assert_eq!(
        newest_header(&area(&old, &torn)),
        Some((0, b"old".to_vec()))
    );
    assert_eq!(
        newest_header(&area(&[0; COPY], &old)),
        Some((1, b"old".to_vec()))
    );
    assert_eq!(newest(&[0; 2 * COPY]), None);
}
