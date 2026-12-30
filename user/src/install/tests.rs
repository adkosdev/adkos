extern crate std;

use core::fmt::Write;

use adkos_gpt::Slot;
use adkos_gpt::installed::{self, ALIGN, Mode, SLOT_BLOCKS, STAGING_BLOCKS};
use adkos_protocols::block::Bus;
use adkos_serve::block::Identity;

use super::{Failure, Found, Text, choose, confirms, layout, parts, sole};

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
fn a_disk_is_chosen_by_its_name_unless_it_is_the_images_own_or_like_another() {
    let mut disks = [
        disk("nvme0", 100, b"Disk A", b"S4EWNX0R123456"),
        disk("nvme1", 100, b"Disk B", b""),
        disk("nvme2", 100, b"Disk B", b""),
    ];
    assert_eq!(choose(&disks, "nvme"), Err(Failure::NotFound));
    assert_eq!(choose(&disks, "nvme0"), Err(Failure::NoImage));
    disks[2].own = true;
    assert_eq!(choose(&disks, "nvme0"), Ok((0, &b"3456"[..])));
    assert_eq!(choose(&disks, "nvme1"), Err(Failure::Alike));
    assert_eq!(choose(&disks, "nvme2"), Err(Failure::Own));
    disks[2].sectors = 200;
    assert_eq!(choose(&disks, "nvme1"), Ok((1, &b"Disk B"[..])));
    disks[1].own = true;
    assert_eq!(choose(&disks, "nvme0"), Err(Failure::NoImage));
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
    let sectors = 1 << 23;
    let mut entries = [0; installed::TABLE];
    let planned = layout(
        &parts(sectors, esp, slot, [[0; 16]; 5], Mode::Strict).unwrap(),
        &mut entries,
    );
    let planned = planned.unwrap();
    assert_eq!(planned[0], (ALIGN, esp));
    assert_eq!(planned[1].1, SLOT_BLOCKS);
    assert_eq!(planned[3].1, STAGING_BLOCKS);
    let (first, data) = planned[4];
    assert_eq!(first % ALIGN, 0);
    assert_eq!(first + data, sectors - 33);
    assert_eq!(parts(first, esp, slot, [[0; 16]; 5], Mode::Strict), None);
}

#[test]
fn slot_a_is_confirmed_and_a_larger_slot_is_kept() {
    let uniques = [[0; 16], [1; 16], [2; 16], [3; 16], [4; 16]];
    let laid = parts(1 << 24, 4096, SLOT_BLOCKS + 1, uniques, Mode::NoIommu).unwrap();
    assert_eq!(laid[2].blocks, SLOT_BLOCKS + 1);
    assert_eq!(laid[3].unique, [3; 16]);
    let slot = Slot::from_attributes(laid[1].attributes);
    assert!(slot.successful && slot.priority > 0);
    assert_eq!(laid[2].attributes, 0);
    assert_eq!(
        Mode::from_attributes(laid[4].attributes),
        Some(Mode::NoIommu)
    );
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

#[test]
fn two_disks_holding_the_booted_slot_give_no_image() {
    assert_eq!(sole([None, Some(1), None]), Some(1));
    assert_eq!(sole([Some(1), None, Some(2)]), None);
    assert_eq!(sole::<u8>([None, None]), None);
}

#[test]
fn every_mode_asked_is_installed_as_itself() {
    use adkos_protocols::install::Mode as Asked;
    for (asked, mode) in [
        (Asked::Strict, Mode::Strict),
        (Asked::NoIommu, Mode::NoIommu),
        (Asked::UnprovenTpm, Mode::UnprovenTpm),
    ] {
        assert_eq!(super::mode(asked), Some(mode));
        assert_eq!(asked.value(), mode.value());
    }
}

#[test]
fn every_install_failure_says_what_happened() {
    use adkos_protocols::install::Failure;
    let all = [
        Failure::NotFound,
        Failure::Own,
        Failure::Unconfirmed,
        Failure::Alike,
        Failure::TooSmall,
        Failure::Failed,
        Failure::NoImage,
    ];
    let texts: std::vec::Vec<&str> = all.iter().map(|&failure| super::explain(failure)).collect();
    for (index, text) in texts.iter().enumerate() {
        assert!(!texts[..index].contains(text), "{text} is said twice");
        assert!(text.is_ascii() && !text.contains('\n'), "{text}");
    }
    assert!(!texts.iter().any(|text| text.contains("newer than")));
    assert_eq!(
        super::explain(Failure::Own),
        "that is the install image's own disk; pick another from ls disk"
    );
}
