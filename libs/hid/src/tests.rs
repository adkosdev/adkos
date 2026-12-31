extern crate std;

use std::vec::Vec;

use super::keys::usage_of;
use super::*;

const QEMU_KEYBOARD: [u8; 34] = [
    9, 2, 34, 0, 1, 1, 0, 0xa0, 50, 9, 4, 0, 0, 1, 3, 1, 1, 0, 9, 0x21, 0x11, 1, 0, 1, 0x22, 63, 0,
    7, 5, 0x81, 3, 8, 0, 10,
];

#[test]
fn finds_the_boot_keyboard_interface_and_its_interrupt_endpoint() {
    assert_eq!(
        find_keyboard(&QEMU_KEYBOARD),
        Some(Keyboard {
            configuration: 1,
            interface: 0,
            endpoint: 1,
            max_packet: 8,
            interval: 10,
        })
    );
    let mut mouse = QEMU_KEYBOARD;
    mouse[16] = 2;
    assert_eq!(find_keyboard(&mouse), None);
    let mut out = QEMU_KEYBOARD;
    out[29] = 0x01;
    assert_eq!(find_keyboard(&out), None);
    assert_eq!(find_keyboard(&QEMU_KEYBOARD[..20]), None);
    let mut broken = QEMU_KEYBOARD;
    broken[9] = 0;
    assert_eq!(find_keyboard(&broken), None);
}

#[test]
fn a_keyboard_endpoint_is_never_the_control_endpoint_or_empty() {
    let mut control = QEMU_KEYBOARD;
    control[29] = 0x80;
    assert_eq!(find_keyboard(&control), None);
    let mut empty = QEMU_KEYBOARD;
    empty[31] = 0;
    assert_eq!(find_keyboard(&empty), None);
    let mut second = QEMU_KEYBOARD.to_vec();
    second.extend_from_slice(&[7, 5, 0x82, 3, 8, 0, 10]);
    second[29] = 0x80;
    assert_eq!(
        find_keyboard(&second).map(|keyboard| keyboard.endpoint),
        Some(2)
    );
}

#[test]
fn a_key_sends_its_sign_with_and_without_shift() {
    for (usage, plain, shift) in [
        (0x04, b"a", b"A"),
        (0x1d, b"z", b"Z"),
        (0x1e, b"1", b"!"),
        (0x27, b"0", b")"),
        (0x28, b"\n", b"\n"),
        (0x2a, b"\x08", b"\x08"),
        (0x2b, b"\t", b"\t"),
        (0x2c, b" ", b" "),
        (0x31, b"\\", b"|"),
        (0x32, b"\\", b"|"),
        (0x33, b";", b":"),
        (0x38, b"/", b"?"),
        (0x54, b"/", b"/"),
        (0x58, b"\n", b"\n"),
        (0x59, b"1", b"1"),
        (0x62, b"0", b"0"),
        (0x63, b".", b"."),
        (0x64, b"<", b">"),
        (0x67, b"=", b"="),
        (0x86, b"=", b"="),
    ] {
        assert_eq!(sent(usage, false, false), plain, "{usage:#x}");
        assert_eq!(sent(usage, true, false), shift, "{usage:#x}");
    }
}

/// Escape, the function keys and the locks send nothing, since nothing is
/// printed of them that a line could lose.
#[test]
fn every_key_that_writes_sends_something() {
    let silent: Vec<u8> = (4..=0x89)
        .filter(|&usage| sent(usage, false, false).is_empty())
        .collect();
    let not_text = [0x29]
        .into_iter()
        .chain(0x39..=0x49)
        .chain([0x4b, 0x4e, 0x53]);
    let beyond = [0x65, 0x66].into_iter().chain(0x68..=0x84).chain([0x88]);
    assert_eq!(silent, not_text.chain(beyond).collect::<Vec<_>>());
    for usage in [0x85, 0x87, 0x89] {
        assert!(!sent(usage, true, false).is_ascii(), "{usage:#x}");
    }
}

/// Both keyboards send the same: every usage that sends something has a
/// scancode of its own but 0x32, which a PS/2 keyboard tells of as 0x31, and
/// the 0x86 of a terminal's keypad.
#[test]
fn a_ps2_keyboard_has_the_same_keys() {
    let codes = (0..=u8::MAX).flat_map(|code| [(code, false), (code, true)]);
    let mut usages: Vec<u8> = codes
        .filter_map(|(code, extended)| usage_of(code, extended))
        .collect();
    usages.sort_unstable();
    let sending: Vec<u8> = (0..=u8::MAX)
        .filter(|&usage| ![0x32, 0x86].contains(&usage) && !sent(usage, false, false).is_empty())
        .collect();
    assert_eq!(usages, sending);
}

#[test]
fn a_ps2_keyboard_types_its_rows_in_order() {
    let typed = |codes: core::ops::RangeInclusive<u8>, shifted| -> Vec<u8> {
        codes
            .filter_map(|code| usage_of(code, false))
            .flat_map(|usage| sent(usage, shifted, false).iter().copied())
            .collect()
    };
    assert_eq!(
        typed(1..=0x39, false),
        b"1234567890-=\x08\tqwertyuiop[]\nasdfghjkl;'`\\zxcvbnm,./* "
    );
    assert_eq!(
        typed(1..=0x39, true),
        b"!@#$%^&*()_+\x08\tQWERTYUIOP{}\nASDFGHJKL:\"~|ZXCVBNM<>?* "
    );
    assert_eq!(typed(0x3a..=0x7f, false), b"789-456+1230.<=\xff\xff\xff");
    let extended = [0x1c, 0x35, 0x47, 0x48, 0x4b, 0x4d, 0x4f, 0x50, 0x53];
    let sent: Vec<u8> = extended
        .into_iter()
        .filter_map(|code| usage_of(code, true))
        .flat_map(|usage| sent(usage, false, false).iter().copied())
        .collect();
    assert_eq!(sent, b"\n/\x1b[H\x1b[A\x1b[D\x1b[C\x1b[F\x1b[B\x1b[3~");
}

#[test]
fn reports_only_newly_pressed_keys() {
    let mut keys: Vec<u8> = Vec::new();
    let previous = [0, 0, 0x0b, 0, 0, 0, 0, 0];
    pressed(&previous, &[0x02, 0, 0x0b, 0x0c, 1, 0, 0, 0], |press| {
        keys.extend(press.sent(Layout::default()));
    });
    assert_eq!(keys, b"I");
    for no_shift in [0, 0x40] {
        keys.clear();
        pressed(&[0; 8], &[no_shift, 0, 0x0c, 0, 0, 0, 0, 0], |press| {
            keys.extend(press.sent(Layout::default()));
        });
        assert_eq!(keys, b"i");
    }
}

#[test]
fn with_either_ctrl_held_only_c_sends_a_byte() {
    for control in [0x01, 0x10] {
        let mut keys: Vec<u8> = Vec::new();
        let report = [control, 0, 0x04, 0x06, 0x28, 0x52, 0, 0];
        pressed(&[0; 8], &report, |press| {
            keys.extend(press.sent(Layout::default()));
        });
        assert_eq!(keys, b"\x03");
        pressed(&report, &report, |press| {
            keys.extend(press.sent(Layout::default()));
        });
        assert_eq!(keys, b"\x03");
    }
}

#[test]
fn editing_keys_send_vt_sequences() {
    let mut keys: Vec<u8> = Vec::new();
    pressed(&[0; 8], &[0, 0, 0x52, 0x50, 0x4c, 0x68, 0, 0], |press| {
        keys.extend(press.sent(Layout::default()));
    });
    assert_eq!(keys, b"\x1b[A\x1b[D\x1b[3~");
}

#[test]
fn finds_bulk_only_storage_and_its_two_endpoints() {
    let config = [
        9, 2, 32, 0, 1, 1, 0, 0x80, 50, //
        9, 4, 0, 0, 2, 8, 6, 0x50, 0, //
        7, 5, 0x81, 2, 64, 0, 0, //
        7, 5, 0x02, 2, 0, 2, 0,
    ];
    assert_eq!(
        find_storage(&config),
        Some(Storage {
            configuration: 1,
            interface: 0,
            input: 1,
            output: 2,
            packet_in: 64,
            packet_out: 512,
        })
    );
    let mut padded = [0; 64];
    padded[..config.len()].copy_from_slice(&config);
    assert_eq!(find_storage(&padded), find_storage(&config));
    assert_eq!(find_storage(&config[..25]), None);
    let mut other = config;
    other[15] = 1;
    assert_eq!(find_storage(&other), None);
    assert_eq!(find_keyboard(&config), None);
}

#[test]
fn storage_ignores_endpoints_that_are_not_bulk() {
    let config = [
        9, 2, 39, 0, 1, 1, 0, 0x80, 50, //
        9, 4, 0, 0, 3, 8, 6, 0x50, 0, //
        7, 5, 0x81, 2, 64, 0, 0, //
        7, 5, 0x02, 2, 0, 2, 0, //
        7, 5, 0x83, 3, 8, 0, 10,
    ];
    let storage = find_storage(&config).unwrap();
    assert_eq!((storage.input, storage.packet_in), (1, 64));
}

#[test]
fn bulk_only_blocks_and_answers_round_trip() {
    let block = command_block(7, 512, true, &read_command(0x0102_0304, 1)).unwrap();
    assert_eq!(&block[..4], b"USBC");
    assert_eq!(
        (block[4], block[8], block[9], block[12], block[14]),
        (7, 0, 2, 0x80, 10)
    );
    assert_eq!(&block[15..21], &[0x28, 0, 1, 2, 3, 4]);
    assert_eq!(block[23], 1);
    assert_eq!(
        write_command(0x0102_0304, 0x0506),
        [0x2a, 0, 1, 2, 3, 4, 0, 5, 6, 0]
    );
    assert_eq!(command_block(1, 0, false, &[0; 17]), None);
    let mut status = [0; STATUS];
    status[..4].copy_from_slice(b"USBS");
    status[4] = 7;
    status[8] = 12;
    assert_eq!(
        command_status(7, &status),
        Some(Outcome::Passed { residue: 12 })
    );
    assert_eq!(command_status(8, &status), None);
    status[12] = 1;
    assert_eq!(command_status(7, &status), Some(Outcome::Failed));
    status[12] = 2;
    assert_eq!(command_status(7, &status), None);
    assert_eq!(capacity(&[0, 0, 0x07, 0xff, 0, 0, 2, 0]), Some((2048, 512)));
    assert_eq!(capacity(&[0, 0, 0, 1, 0, 0, 2, 1]), None);
    assert_eq!(capacity(&[0xff; 8]), None);
}

#[test]
fn control_packet_sizes_are_only_those_full_speed_allows() {
    let head = |packet| [18, 1, 0x10, 1, 0, 0, 0, packet];
    for packet in [8, 16, 32, 64] {
        assert_eq!(control_packet(&head(packet)), Some(packet));
    }
    for packet in [0, 1, 7, 9, 63, 65, 128, 255] {
        assert_eq!(control_packet(&head(packet)), None);
    }
}

#[test]
fn hub_descriptors_and_port_speeds_are_read() {
    let usb2 = |descriptor: &[u8]| hub_ports(descriptor, false);
    let usb3 = |descriptor: &[u8]| hub_ports(descriptor, true);
    assert_eq!(
        usb2(&[9, 0x29, 4, 0x40, 0, 50, 0, 0, 0xff]),
        Some((4, 50, 2))
    );
    assert_eq!(
        usb2(&[9, 0x29, 200, 0, 0, 1, 0, 0, 0]),
        Some((MAX_HUB_PORTS, 1, 0))
    );
    assert_eq!(usb2(&[9, 0x21, 4, 0, 0, 1, 0]), None);
    assert_eq!(usb2(&[3, 0x29, 4]), None);
    let superspeed = [12, 0x2a, 4, 0x60, 0, 50, 0, 0, 0, 0, 0, 0];
    assert_eq!(usb3(&superspeed), Some((4, 50, 0)));
    assert_eq!(
        usb3(&[12, 0x2a, 200, 0, 0, 1, 0, 0, 0, 0, 0, 0]).map(|hub| hub.0),
        Some(MAX_HUB_PORTS)
    );
    assert_eq!(usb3(&[11, 0x2a, 4, 0, 0, 1, 0, 0, 0, 0, 0, 0]), None);
    assert_eq!(usb2(&superspeed), None);
    assert_eq!(usb3(&[9, 0x29, 4, 0x40, 0, 50, 0, 0, 0xff]), None);
    assert_eq!(
        (port_speed(0x0303), port_speed(0x0503), port_speed(0x0103)),
        (2, 3, 1)
    );
}

#[test]
fn names_each_interface_class_within_the_total_length() {
    assert_eq!(interface_class(&QEMU_KEYBOARD, 0), Some([3, 1, 1]));
    assert_eq!(interface_class(&QEMU_KEYBOARD, 1), None);
    let two = [
        9, 2, 27, 0, 2, 1, 0, 0x80, 50, //
        9, 4, 0, 0, 0, 8, 6, 0x50, 0, //
        9, 4, 1, 0, 0, 0xe0, 1, 1, 0,
    ];
    assert_eq!(interface_class(&two, 1), Some([0xe0, 1, 1]));
    assert_eq!(interface_class(&two[..18], 0), Some([8, 6, 0x50]));
    assert_eq!(interface_class(&two[..18], 1), None);
    let mut alternate = two;
    alternate[21] = 1;
    assert_eq!(interface_class(&alternate, 1), None);
    let mut cut = two;
    cut[2] = 18;
    assert_eq!(interface_class(&cut, 0), Some([8, 6, 0x50]));
    assert_eq!(interface_class(&cut, 1), None);
    assert_eq!(interface_class(&[9, 2], 0), None);
}

#[test]
fn names_the_port_speeds() {
    let names: Vec<&str> = (0..7).map(speed_name).collect();
    assert_eq!(
        names,
        [
            "other",
            "full",
            "low",
            "high",
            "super",
            "super-plus",
            "other"
        ]
    );
}

fn sent(usage: u8, shift: bool, control: bool) -> &'static [u8] {
    let held = Held {
        shift,
        control,
        right_alt: false,
    };
    Press { usage, held }.sent(Layout::default())
}

/// The right alt is told of, for a layout with a third sign on its keys, and
/// a key that sends nothing is not.
#[test]
fn a_report_tells_what_is_held() {
    let mut presses = Vec::new();
    pressed(&[0; 8], &[0x40, 0, 0x1f, 0x3a, 0, 0, 0, 0], |press| {
        presses.push(press);
    });
    let held = Held {
        right_alt: true,
        ..Held::default()
    };
    assert_eq!(presses, [Press { usage: 0x1f, held }]);
    presses.clear();
    pressed(&[0; 8], &[0x05, 0, 0x1f, 0, 0, 0, 0, 0], |press| {
        presses.push(press);
    });
    let held = Held {
        control: true,
        ..Held::default()
    };
    assert_eq!(presses, [Press { usage: 0x1f, held }]);
}

/// Some keyboards wrap the arrows and the like in shifts with the prefix,
/// which hold nothing.
#[test]
fn a_ps2_keyboard_tells_what_is_held() {
    let mut keyboard = Scancodes::default();
    let mut held = |codes: &[u8]| {
        for &code in codes {
            assert_eq!(keyboard.press(code), None, "{code:#x}");
        }
        let press = keyboard.press(0x03).unwrap();
        assert_eq!(press.usage, 0x1f);
        assert_eq!(keyboard.press(0x83), None);
        let Held {
            shift,
            control,
            right_alt,
        } = press.held;
        [shift, control, right_alt]
    };
    assert_eq!(held(&[0x38]), [false; 3]);
    assert_eq!(held(&[0xe0, 0x38]), [false, false, true]);
    assert_eq!(held(&[0xb8, 0xe0, 0x2a]), [false, false, true]);
    assert_eq!(held(&[0xe0, 0xb8, 0x36]), [true, false, false]);
    assert_eq!(held(&[0xe0, 0xaa]), [true, false, false]);
    assert_eq!(held(&[0xb6, 0x2a]), [true, false, false]);
    assert_eq!(held(&[0xaa, 0x1d, 0xe0, 0x1d]), [false, true, false]);
    assert_eq!(held(&[0x9d]), [false, true, false]);
    assert_eq!(held(&[0xe0, 0x9d]), [false; 3]);
    assert_eq!(held(&[0x1d]), [false, true, false]);
}

#[test]
fn only_an_unknown_command_or_no_reason_is_a_refusal() {
    assert_eq!(usize::from(REQUEST_SENSE[4]), SENSE);
    let mut sense = [0xff; SENSE];
    for byte in 0..=u8::MAX {
        sense[2] = byte;
        assert_eq!(refuses(&sense), [0, 5].contains(&(byte % 16)), "{byte}");
    }
}
