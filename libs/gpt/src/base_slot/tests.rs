use super::*;

/// The header of a slot whose parts have these lengths.
fn header(kernel: u64, initrd: u64, loader: u64) -> [u8; HEADER] {
    let mut header = [0; HEADER];
    header[..MAGIC.len()].copy_from_slice(&MAGIC);
    for (at, len) in [
        (KERNEL_LEN_AT, kernel),
        (INITRD_LEN_AT, initrd),
        (LOADER_LEN_AT, loader),
    ] {
        header[at..][..8].copy_from_slice(&len.to_le_bytes());
    }
    header
}

#[test]
fn each_part_starts_on_the_first_block_after_the_one_before() {
    let parts = Parts::read(&header(513, 512, 6), 1 << 20).unwrap();
    assert_eq!(parts.kernel, 4096..4609);
    assert_eq!(parts.initrd, 5120..5632);
    assert_eq!(parts.loader, 5632..5638);
}

#[test]
fn a_slot_may_lack_an_initrd_but_not_a_loader() {
    let parts = Parts::read(&header(1, 0, 1), 1 << 20).unwrap();
    assert!(parts.initrd.is_empty());
    assert_eq!(Parts::read(&header(1, 1, 0), 1 << 20), None);
}

#[test]
fn an_image_may_fill_the_slot_but_not_pass_it() {
    let header = header(512, 512, 512);
    assert!(Parts::read(&header, 4096 + 3 * 512).is_some());
    assert_eq!(Parts::read(&header, 4096 + 3 * 512 - 1), None);
}

#[test]
fn a_length_that_overflows_is_refused() {
    for huge in [u64::MAX, u64::MAX - 511, u64::MAX - 4096, u64::MAX / 2 + 1] {
        for (kernel, initrd, loader) in [(huge, 1, 1), (1, huge, 1), (1, 1, huge)] {
            assert_eq!(Parts::read(&header(kernel, initrd, loader), 1 << 40), None);
        }
    }
    let half = u64::MAX / 2;
    assert_eq!(Parts::read(&header(half, half, half), u64::MAX), None);
}

#[test]
fn another_magic_or_a_short_header_is_refused() {
    let whole = header(1, 1, 1);
    for cut in 0..HEADER {
        assert_eq!(Parts::read(&whole[..cut], 1 << 20), None, "{cut}");
    }
    for at in 0..MAGIC.len() {
        let mut other = whole;
        other[at] ^= 1;
        assert_eq!(Parts::read(&other, 1 << 20), None, "{at}");
    }
}
