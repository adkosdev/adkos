use adkos_bytes::be;

use super::{HEADER, body, expected_len};

/// A response's declared size is used only once checked: a header passes
/// only when it declares at least its own size, and a body only when the
/// size is the response's own.
#[kani::proof]
fn the_declared_size_is_checked_before_use() {
    let bytes: [u8; 14] = kani::any();
    let len: usize = kani::any_where(|&len| len <= 14);
    let response = &bytes[..len];
    if let Some(expected) = expected_len(response) {
        assert!(expected >= HEADER);
    }
    if let Ok(reader) = body(response) {
        let declared = be::u32([bytes[2], bytes[3], bytes[4], bytes[5]]);
        assert_eq!(declared as usize, len);
        assert_eq!(reader.0.len(), len - HEADER);
    }
}
