extern crate std;

use std::vec;

use super::*;

fn descriptor() -> Descriptor {
    Descriptor {
        generation: 0x0102,
        numbers: vec![0, 3, 0x0304],
    }
}

fn decode(raw: &Block) -> Option<Descriptor> {
    Descriptor::decode(raw, Reserved::Zero)
}

#[test]
fn the_bytes_are_where_the_document_says() {
    let raw = *descriptor().encode().unwrap();
    assert_eq!(raw[..8], *b"adkjrnl\x03");
    assert_eq!(raw[8..16], [1, 0, 0, 0, 3, 0, 0, 0]);
    assert_eq!(raw[16..24], [2, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(raw[24..136], [0; 112]);
    assert_eq!((raw[136], raw[144], raw[145]), (3, 4, 3));
    assert!(raw[146..].iter().all(|byte| *byte == 0));
    assert_eq!(decode(&raw), Some(descriptor()));
}

#[test]
fn a_descriptor_that_breaks_a_rule_is_none() {
    for (at, byte) in [
        (0, 0),
        (7, 2),
        (8, 0),
        (8, 2),
        (12, 0),
        (12, 2),
        (12, 4),
        (128, 1),
        (136, 0),
        (144, 2),
    ] {
        let mut raw = *descriptor().encode().unwrap();
        raw[at] = byte;
        if (at, byte) == (144, 2) {
            raw[145] = 0;
        }
        assert_eq!(decode(&raw), None, "{at} {byte}");
    }
    for at in [9, 11, 24, 127, 152, 4095] {
        let mut raw = *descriptor().encode().unwrap();
        raw[at] = 1;
        assert_eq!(decode(&raw), None, "{at}");
        assert_eq!(Descriptor::decode(&raw, Reserved::Any), Some(descriptor()));
    }
}

#[test]
fn extreme_a_descriptor_past_max_slots_is_none() {
    let numbers = |count: u32| Descriptor {
        numbers: (0..u64::from(count)).collect(),
        ..descriptor()
    };
    let most = numbers(MAX_SLOTS);
    let mut raw = *most.encode().unwrap();
    assert_eq!(decode(&raw), Some(most));
    assert_eq!(numbers(MAX_SLOTS + 1).encode(), None);
    assert_eq!(numbers(MAX_SLOTS * 10).encode(), None);
    for count in [MAX_SLOTS + 1, MAX_SLOTS * 10, u32::MAX] {
        raw[12..16].copy_from_slice(&count.to_le_bytes());
        assert_eq!(decode(&raw), None, "{count}");
    }
}
