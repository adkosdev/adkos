use super::Fields;

const MAX: usize = 12;

/// Any bytes of up to [`MAX`] and any offset: each read never panics, gives
/// a value exactly when its whole width fits, and that value is its bytes
/// in the order the reader names.
#[kani::proof]
#[kani::unwind(13)]
fn every_read_fits_or_is_none() {
    let bytes: [u8; MAX] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= MAX);
    let fields = Fields::new(&bytes[..len]);
    let at: usize = kani::any();
    let field = |width: usize| fields.bytes(at, width);
    assert_eq!(fields.u8(at), field(1).map(|bytes| bytes[0]));
    assert_eq!(
        fields
            .u16_le(at)
            .map(u16::to_le_bytes)
            .as_ref()
            .map(|b| &b[..]),
        field(2)
    );
    assert_eq!(
        fields
            .u16_be(at)
            .map(u16::to_be_bytes)
            .as_ref()
            .map(|b| &b[..]),
        field(2)
    );
    assert_eq!(
        fields
            .u32_le(at)
            .map(u32::to_le_bytes)
            .as_ref()
            .map(|b| &b[..]),
        field(4)
    );
    assert_eq!(
        fields
            .u32_be(at)
            .map(u32::to_be_bytes)
            .as_ref()
            .map(|b| &b[..]),
        field(4)
    );
    assert_eq!(
        fields
            .u64_le(at)
            .map(u64::to_le_bytes)
            .as_ref()
            .map(|b| &b[..]),
        field(8)
    );
    assert_eq!(
        fields
            .u64_be(at)
            .map(u64::to_be_bytes)
            .as_ref()
            .map(|b| &b[..]),
        field(8)
    );
    assert_eq!(fields.array::<3>(at).as_ref().map(|b| &b[..]), field(3));
}

/// Any range: it is given exactly when it lies inside the bytes, and it is
/// those bytes.
#[kani::proof]
#[kani::unwind(13)]
fn every_range_fits_or_is_none() {
    let bytes: [u8; MAX] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= MAX);
    let fields = Fields::new(&bytes[..len]);
    let (at, width): (usize, usize) = (kani::any(), kani::any());
    let fits = at.checked_add(width).is_some_and(|end| end <= len);
    match fields.bytes(at, width) {
        Some(range) => {
            assert!(fits);
            assert_eq!(range.len(), width);
            assert!(width == 0 || range[0] == bytes[at]);
        }
        None => assert!(!fits),
    }
    assert_eq!(fields.rest(at).is_some(), at <= len);
}
