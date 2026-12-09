use super::{find_keyboard, find_storage};

/// Configuration descriptors of any `N` bytes or fewer.
fn any_descriptors<const N: usize>(bytes: &[u8; N]) -> &[u8] {
    &bytes[..kani::any_where(|&len| len <= N)]
}

/// 16 bytes hold an interface and an endpoint descriptor.
#[kani::proof]
#[kani::unwind(10)]
fn a_hostile_keyboard_never_gets_the_control_endpoint_or_empty_packets() {
    let bytes: [u8; 16] = kani::any();
    if let Some(keyboard) = find_keyboard(any_descriptors(&bytes)) {
        assert!((1..16).contains(&keyboard.endpoint));
        assert!((1..=0x7ff).contains(&keyboard.max_packet));
    }
}

/// 22 bytes hold an interface and two endpoint descriptors.
#[kani::proof]
#[kani::unwind(13)]
fn hostile_storage_never_gets_the_control_endpoint_or_empty_packets() {
    let bytes: [u8; 22] = kani::any();
    if let Some(storage) = find_storage(any_descriptors(&bytes)) {
        assert!((1..16).contains(&storage.input) && (1..16).contains(&storage.output));
        assert!((1..=0x7ff).contains(&storage.packet_in));
        assert!((1..=0x7ff).contains(&storage.packet_out));
    }
}
