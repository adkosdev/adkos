use super::{IDENTIFY, MAX_SECTORS, ata_string, sectors};

#[expect(clippy::arithmetic_side_effects, reason = "word indices below 256")]
fn identify(words: &[(usize, u16)]) -> [u8; IDENTIFY] {
    let mut data = [0; IDENTIFY];
    for &(index, value) in words {
        data[2 * index..2 * index + 2].copy_from_slice(&value.to_le_bytes());
    }
    data
}

#[test]
fn a_28_bit_disk_gives_words_60_and_61_below_2_to_the_28() {
    assert_eq!(
        sectors(&identify(&[(60, 0xffff), (61, 0x0fff)])),
        Some(0x0fff_ffff)
    );
    assert_eq!(sectors(&identify(&[(60, 0xffff), (61, 0xffff)])), None);
    assert_eq!(
        sectors(&identify(&[(60, 0x5678), (61, 0x0234)])),
        Some(0x0234_5678)
    );
    assert_eq!(sectors(&identify(&[])), None);
}

#[test]
fn a_48_bit_disk_gives_words_100_to_103_below_2_to_the_48() {
    let wide = |words: [u16; 4]| {
        let [a, b, c, d] = words;
        identify(&[(83, 1 << 10), (100, a), (101, b), (102, c), (103, d)])
    };
    assert_eq!(sectors(&wide([1, 2, 3, 0])), Some(0x0003_0002_0001));
    assert_eq!(
        sectors(&wide([0xffff, 0xffff, 0xffff, 0])),
        Some(MAX_SECTORS)
    );
    assert_eq!(sectors(&wide([0, 0, 0, 1])), None);
    assert_eq!(sectors(&wide([0xffff; 4])), None);
    assert_eq!(MAX_SECTORS, (1 << 48) - 1);
}

#[test]
fn only_512_byte_logical_sectors_are_taken() {
    let sized = |low: u16, high: u16| identify(&[(60, 8), (106, 0x5000), (117, low), (118, high)]);
    assert_eq!(sectors(&sized(256, 0)), Some(8));
    assert_eq!(sectors(&sized(2048, 0)), None);
    assert_eq!(sectors(&sized(256, 0x8000)), None);
    let without_size = identify(&[(60, 8), (106, 0x1000), (117, 2048)]);
    assert_eq!(sectors(&without_size), Some(8));
}

#[test]
fn ata_strings_swap_each_pair() {
    assert_eq!(&ata_string(*b"dAak"), b"Adka");
}

#[test]
fn short_data_reads_as_zero_words() {
    assert_eq!(sectors(&[0x10, 0]), None);
}
