use super::{IDENTIFY, MAX_SECTORS, ata_string, cached, link_up, sectors};

#[expect(clippy::arithmetic_side_effects, reason = "word indices below 256")]
fn identify(words: &[(usize, u16)]) -> [u8; IDENTIFY] {
    let mut data = [0; IDENTIFY];
    for &(index, value) in words {
        data[2 * index..2 * index + 2].copy_from_slice(&value.to_le_bytes());
    }
    data
}

/// Word 83 of a disk that takes 48-bit addresses.
const WIDE: u16 = 0x4000 | 1 << 10;

/// A 48-bit disk of `sectors`, then `more` words set over it.
#[expect(clippy::arithmetic_side_effects, reason = "word indices below 256")]
fn disk(sectors: u64, more: &[(usize, u16)]) -> [u8; IDENTIFY] {
    let mut data = identify(more);
    let mut set = |index: usize, value: u16| {
        if !more.iter().any(|&(given, _)| given == index) {
            data[2 * index..2 * index + 2].copy_from_slice(&value.to_le_bytes());
        }
    };
    set(83, WIDE);
    let bytes = sectors.to_le_bytes();
    for (part, pair) in bytes.as_chunks::<2>().0.iter().take(4).enumerate() {
        set(100 + part, adkos_bytes::le::u16([pair[0], pair[1]]));
    }
    data
}

#[test]
fn a_disk_without_48_bit_addresses_is_refused() {
    assert_eq!(sectors(&identify(&[(60, 0xffff), (61, 0x0fff)])), None);
    assert_eq!(sectors(&disk(8, &[(83, 1 << 10)])), None);
    assert_eq!(sectors(&disk(8, &[(83, 0xffff)])), None);
    assert_eq!(sectors(&disk(8, &[(83, 0x8000 | 1 << 10)])), None);
    assert_eq!(sectors(&disk(8, &[(83, 0x4000)])), None);
    assert_eq!(sectors(&disk(8, &[])), Some(8));
    assert_eq!(sectors(&identify(&[])), None);
}

#[test]
fn every_sector_count_bit_below_48_is_taken_and_none_above() {
    for bit in 0..64 {
        let expected = (bit < 48).then_some(1 << bit);
        assert_eq!(sectors(&disk(1 << bit, &[])), expected, "bit {bit}");
    }
    assert_eq!(sectors(&disk(MAX_SECTORS, &[])), Some(MAX_SECTORS));
    assert_eq!(sectors(&disk(0, &[])), None);
    assert_eq!(sectors(&disk(u64::MAX, &[])), None);
}

#[test]
fn only_512_byte_logical_sectors_are_taken() {
    let sized = |size: u32| {
        let [a, b, c, d] = size.to_le_bytes();
        let (low, high) = (adkos_bytes::le::u16([a, b]), adkos_bytes::le::u16([c, d]));
        disk(8, &[(106, 0x5000), (117, low), (118, high)])
    };
    assert_eq!(sectors(&sized(256)), Some(8));
    for bit in 0..32 {
        let expected = (bit == 8).then_some(8);
        assert_eq!(sectors(&sized(1 << bit)), expected, "bit {bit}");
    }
    assert_eq!(sectors(&sized(256 | 1 << 31)), None);
}

#[test]
fn word_106_gives_the_sector_size_only_when_valid_and_set() {
    let layouts =
        (0..16_u16).flat_map(|high| [0, 0x0555, 0x0aaa, 0x0fff].map(|low| high << 12 | low));
    for layout in layouts {
        let given = layout & 0xc000 == 0x4000 && layout & 1 << 12 != 0;
        let other_size = disk(8, &[(106, layout), (117, 2048)]);
        let expected = (!given).then_some(8);
        assert_eq!(sectors(&other_size), expected, "word 106 {layout:#06x}");
    }
}

#[test]
fn ata_strings_swap_each_pair() {
    assert_eq!(&ata_string(*b"dAak"), b"Adka");
}

#[test]
fn short_data_reads_as_zero_words() {
    assert_eq!(sectors(&[0x10, 0]), None);
}

#[test]
fn a_link_is_up_in_one_state_only() {
    for status in 0..=0xff {
        let expected = status & 0xf == 3;
        assert_eq!(link_up(status), expected, "{status:#x}");
        assert_eq!(link_up(status | 0xffff_ff00), expected, "{status:#x}");
    }
}

#[test]
fn only_a_valid_word_87_makes_the_disk_tell_of_its_cache() {
    for (word_87, word_85, expected) in [
        (0x4000, 1 << 5, Some(true)),
        (0x7fff, 0xffff, Some(true)),
        (0x4000, 0xffdf, Some(false)),
        (0, 1 << 5, None),
        (0x8000, 1 << 5, None),
        (0xffff, 0xffff, None),
    ] {
        let data = identify(&[(87, word_87), (85, word_85)]);
        assert_eq!(cached(&data), expected, "{word_87:#x} {word_85:#x}");
    }
    assert_eq!(cached(&[]), None);
}
