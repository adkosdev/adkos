extern crate std;

use core::fmt::Write;

use adkos_gpt::installed::{ALIGN, STAGING_BLOCKS};
use adkos_proto::block::Bus;
use adkos_serve::block::Identity;

use super::{Found, Text, confirms, layout};

fn disk(name: &str, sectors: u64, model: &[u8], serial: &[u8]) -> Found {
    let mut text = Text::new();
    write!(text, "{name}").unwrap();
    Found {
        name: text,
        sectors,
        identity: Identity::new(Bus::Nvme, model, serial),
        own: false,
    }
}

#[test]
fn a_disk_is_confirmed_by_what_tells_it_apart() {
    let disks = [
        disk("nvme0", 100, b"Disk A", b"S4EWNX0R123456"),
        disk("nvme1", 100, b"Disk A", b"S4EWNX0R923456"),
        disk("nvme2", 100, b"Disk B", b""),
        disk("nvme3", 200, b"", b""),
    ];
    let [first, _, third, fourth] = &disks;
    assert_eq!(first.confirmation(&disks), Some(&b"123456"[..]));
    assert_eq!(third.confirmation(&disks), Some(&b"Disk B"[..]));
    assert_eq!(fourth.confirmation(&disks), Some(&b"nvme3"[..]));
    let twins = [
        disk("nvme0", 100, b"Disk", b""),
        disk("nvme1", 100, b"Disk", b""),
    ];
    assert_eq!(twins[0].confirmation(&twins), None);
    let same = [
        disk("nvme0", 100, b"Disk", b"ABCDE"),
        disk("nvme1", 100, b"Disk", b"ABCDE"),
    ];
    assert_eq!(same[0].confirmation(&same), None);
}

#[test]
fn a_space_is_typed_as_an_underscore() {
    assert!(confirms(b"Disk B", "Disk_B"));
    assert!(confirms(b"3456", "3456"));
    assert!(!confirms(b"3456", "456"));
    assert!(!confirms(b"3456", "23456"));
    assert!(!confirms(b"Disk B", "Disk B"));
    assert!(!confirms(b"", ""));
}

#[test]
fn the_data_partition_takes_the_rest_of_the_disk() {
    let (esp, slot) = (4096, 8192);
    let sectors = 1 << 20;
    let parts = layout(sectors, esp, slot).unwrap();
    assert_eq!(parts[0], (ALIGN, esp));
    assert_eq!(parts[3].1, STAGING_BLOCKS);
    let (first, data) = parts[4];
    assert_eq!(first % ALIGN, 0);
    assert_eq!(first + data, sectors - 33);
    assert_eq!(layout(first, esp, slot), None);
}

#[test]
fn a_space_and_an_underscore_do_not_tell_disks_apart() {
    let disks = [
        disk("nvme0", 100, b"Disk A", b"ZZZZ1 23"),
        disk("nvme1", 200, b"Disk B", b"ZZZZ1_23"),
    ];
    let [first, second] = &disks;
    let shown: std::string::String = second
        .telling_end(&disks)
        .iter()
        .map(|&byte| char::from(byte))
        .collect();
    let typed = if shown.is_empty() { "Disk_B" } else { &shown };
    let expected = first.confirmation(&disks).unwrap();
    assert!(!confirms(expected, typed), "{shown}");
    let twins = [
        disk("nvme0", 100, b"Disk A", b""),
        disk("nvme1", 100, b"Disk_A", b""),
    ];
    assert_eq!(twins[0].confirmation(&twins), None);
}
