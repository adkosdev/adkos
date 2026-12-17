//! Coverage: at least 136 code edges
//!
//! What a hostile USB device (BadUSB) answers the `xhci` driver: its
//! configuration descriptors, a hub descriptor, the head of its device
//! descriptor, a bulk-only status wrapper and a READ CAPACITY answer. Every
//! parser gets the same bytes and must not panic; what it accepts must be
//! something the driver can use safely.
#![no_main]

use adkos_hid::{Outcome, STATUS};
use libfuzzer_sys::fuzz_target;

const MAX_PACKET: u16 = 0x7ff;

fn check_descriptors(data: &[u8]) {
    if let Some(keyboard) = adkos_hid::find_keyboard(data) {
        assert!((1..16).contains(&keyboard.endpoint), "{keyboard:?}");
        assert!((1..=MAX_PACKET).contains(&keyboard.max_packet));
    }
    if let Some(storage) = adkos_hid::find_storage(data) {
        assert!((1..16).contains(&storage.input), "{storage:?}");
        assert!((1..16).contains(&storage.output), "{storage:?}");
        assert!((1..=MAX_PACKET).contains(&storage.packet_in));
        assert!((1..=MAX_PACKET).contains(&storage.packet_out));
    }
    for superspeed in [false, true] {
        if let Some((ports, _, _)) = adkos_hid::hub_ports(data, superspeed) {
            assert!(ports <= adkos_hid::MAX_HUB_PORTS);
        }
    }
    let interfaces = (0..4).take_while(|&index| adkos_hid::interface_class(data, index).is_some());
    assert!(interfaces.count() <= data.len() / 8);
}

fn check_answers(data: &[u8]) {
    if let Some(head) = data.first_chunk::<8>() {
        if let Some(packet) = adkos_hid::control_packet(head) {
            assert!([8, 16, 32, 64].contains(&packet));
        }
        if let Some((blocks, size)) = adkos_hid::capacity(head) {
            assert!(blocks >= 1 && size.is_power_of_two() && (512..=4096).contains(&size));
        }
    }
    if let Some((tag, rest)) = data.split_first_chunk::<4>()
        && let Some(status) = rest.first_chunk::<STATUS>()
    {
        let tag = u32::from_le_bytes(*tag);
        if let Some(Outcome::Passed { .. } | Outcome::Failed) =
            adkos_hid::command_status(tag, status)
        {
            assert_eq!(status[..8], [*b"USBS", tag.to_le_bytes()].concat());
        }
    }
}

fuzz_target!(|data: &[u8]| {
    check_descriptors(data);
    check_answers(data);
});
