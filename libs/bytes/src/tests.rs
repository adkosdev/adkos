use super::Fields;

const BYTES: [u8; 9] = [1, 2, 3, 4, 5, 6, 7, 8, 9];

#[test]
fn numbers_are_read_in_the_order_they_name() {
    let fields = Fields::new(&BYTES);
    assert_eq!(fields.u8(8), Some(9));
    assert_eq!(fields.u16_le(0), Some(0x0201));
    assert_eq!(fields.u16_be(0), Some(0x0102));
    assert_eq!(fields.u32_le(1), Some(0x0504_0302));
    assert_eq!(fields.u32_be(1), Some(0x0203_0405));
    assert_eq!(fields.u64_le(1), Some(0x0908_0706_0504_0302));
    assert_eq!(fields.u64_be(0), Some(0x0102_0304_0506_0708));
}

#[test]
fn a_read_past_the_end_or_from_a_wrapping_offset_is_none() {
    let fields = Fields::new(&BYTES);
    assert_eq!(fields.u8(9), None);
    assert_eq!(fields.u16_le(8), None);
    assert_eq!(fields.u32_be(6), None);
    assert_eq!(fields.u64_le(2), None);
    assert_eq!(fields.u64_le(usize::MAX), None);
    assert_eq!(fields.u16_be(usize::MAX - 1), None);
    assert_eq!(fields.bytes(usize::MAX, 2), None);
    assert_eq!(fields.bytes(4, usize::MAX), None);
    assert_eq!(Fields::new(&[]).u8(0), None);
}

#[test]
fn ranges_and_the_rest_stay_inside_the_bytes() {
    let fields = Fields::new(&BYTES);
    assert_eq!(fields.bytes(7, 2), Some(&BYTES[7..]));
    assert_eq!(fields.bytes(9, 0), Some(&[][..]));
    assert_eq!(fields.bytes(8, 2), None);
    assert_eq!(fields.rest(9).map(|rest| rest.len()), Some(0));
    assert_eq!(fields.rest(10), None);
    assert_eq!(fields.rest(7).and_then(|rest| rest.u16_be(0)), Some(0x0809));
    assert_eq!(fields.array::<3>(6), Some([7, 8, 9]));
}

/// The shape of #149: an offset near the top of a granted window, where
/// `offset + width` wraps or runs past the end, is refused instead of
/// wrapping to a small offset or panicking.
#[test]
fn an_offset_at_the_top_of_a_window_never_wraps_into_it() {
    let window = Fields::new(&BYTES);
    for at in [BYTES.len() - 1, BYTES.len(), usize::MAX - 1, usize::MAX] {
        assert_eq!(window.u16_le(at), None);
        assert_eq!(window.u32_le(at), None);
        assert_eq!(window.bytes(at, 2), None);
    }
}

/// The shape of #176: a field at its largest value, such as a queue size
/// field of `0xffff`, is read whole, so the caller sees it and widens it
/// before counting from it.
#[test]
fn a_field_at_its_largest_value_reads_whole() {
    let most = Fields::new(&[0xff; 8]);
    assert_eq!(most.u16_le(0), Some(u16::MAX));
    assert_eq!(most.u32_be(4), Some(u32::MAX));
    assert_eq!(most.u64_le(0), Some(u64::MAX));
}

#[test]
fn the_length_counts_every_byte_and_only_no_bytes_is_empty() {
    assert_eq!(Fields::new(&BYTES).len(), 9);
    assert!(!Fields::new(&BYTES).is_empty());
    assert_eq!(Fields::new(&[]).len(), 0);
    assert!(Fields::new(&[]).is_empty());
    assert_eq!(Fields::new(&BYTES[..1]).len(), 1);
    assert!(!Fields::new(&BYTES[..1]).is_empty());
}

#[test]
fn arrays_cut_to_width_are_read_in_the_order_they_name() {
    assert_eq!(super::be::u16([1, 2]), 0x0102);
    assert_eq!(super::le::u16([1, 2]), 0x0201);
    assert_eq!(super::be::u32([1, 2, 3, 4]), 0x0102_0304);
    assert_eq!(super::le::u32([1, 2, 3, 4]), 0x0403_0201);
    assert_eq!(
        super::be::u64([1, 2, 3, 4, 5, 6, 7, 8]),
        0x0102_0304_0506_0708
    );
    assert_eq!(
        super::le::u64([1, 2, 3, 4, 5, 6, 7, 8]),
        0x0807_0605_0403_0201
    );
}
