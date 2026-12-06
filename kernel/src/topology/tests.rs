extern crate std;

use std::vec;
use std::vec::Vec;

use super::*;

const fn bridge(source: u16, secondary: u8, subordinate: u8, link: Link) -> Bridge {
    Bridge {
        source,
        secondary,
        subordinate,
        link,
    }
}

fn config(header: u32, buses: u32, express: Option<u32>) -> impl FnMut(u8) -> u32 {
    move |offset| match offset {
        0x00 => 0x1234_8086,
        0x04 => u32::from(express.is_some()) << 20,
        0x0c => header << 16,
        0x18 => buses,
        0x34 => 0x40,
        0x40 => 0x50 << 8 | 0x05,
        0x50 => express.unwrap_or(0) << 20 | 0x10,
        _ => 0,
    }
}

#[test]
fn bridges_are_read_with_their_link_and_bad_bus_numbers_are_rejected() {
    let read =
        |source, header, buses, express| Bridge::read(source, config(header, buses, express));
    assert_eq!(
        read(0x0008, 1, 0x0003_0300, Some(7)),
        Some(bridge(0x0008, 3, 3, Link::ToPci))
    );
    assert_eq!(
        read(0x0008, 0x81, 0x0005_0400, Some(8)),
        Some(bridge(0x0008, 4, 5, Link::ToExpress))
    );
    assert_eq!(
        read(0x0008, 1, 0x0002_0200, Some(4)),
        Some(bridge(0x0008, 2, 2, Link::Express))
    );
    assert_eq!(
        read(0x0008, 1, 0x0002_0200, None),
        Some(bridge(0x0008, 2, 2, Link::Conventional))
    );
    assert_eq!(read(0x0008, 0, 0x0002_0200, None), None);
    assert_eq!(read(0x0008, 1, 0x0002_0000, None), None, "secondary bus 0");
    assert_eq!(
        read(0x0308, 1, 0x0002_0200, None),
        None,
        "bus not below the bridge"
    );
    assert_eq!(
        read(0x0008, 1, 0x0001_0300, None),
        None,
        "subordinate below secondary"
    );
    assert_eq!(Bridge::read(0x0008, |_| u32::MAX), None);
    assert_eq!(bridge(0, 3, 4, Link::Express).sources(), 0x0300..=0x04ff);
}

#[test]
fn requests_through_bridges_take_the_ids_linux_would_alias() {
    let bridges = [
        bridge(0x0008, 1, 4, Link::Express),
        bridge(0x0100, 2, 3, Link::ToPci),
        bridge(0x0210, 3, 3, Link::Conventional),
        bridge(0x0010, 5, 5, Link::ToExpress),
    ];
    assert_eq!(aliases(0x0018, &bridges), Some(vec![]));
    assert_eq!(aliases(0x0100, &bridges), Some(vec![]));
    assert_eq!(aliases(0x0208, &bridges), Some(vec![0x0200]));
    assert_eq!(aliases(0x0200, &bridges), Some(vec![]));
    assert_eq!(aliases(0x0308, &bridges), Some(vec![0x0210, 0x0200]));
    assert_eq!(aliases(0x0500, &bridges), Some(vec![0x0010]));
    let clash = [
        bridge(0x0008, 2, 2, Link::Express),
        bridge(0x0010, 2, 2, Link::Express),
    ];
    assert_eq!(aliases(0x0200, &clash), None);
    assert_eq!(
        aliases(0x0200, &[bridge(0x0300, 2, 2, Link::Express)]),
        None
    );
}

#[test]
fn devices_behind_one_root_slot_share_a_group() {
    let root_port = bridge(0x0008, 1, 3, Link::Express);
    let switch_up = bridge(0x0100, 2, 3, Link::Express);
    let switch_down = [
        bridge(0x0200, 3, 3, Link::Express),
        bridge(0x0208, 4, 4, Link::Express),
    ];
    let bridges = [root_port, switch_up, switch_down[0], switch_down[1]];
    assert_eq!(group(0x0300, &bridges), Some(0x0008));
    assert_eq!(group(0x0400, &bridges), Some(0x0008));
    assert_eq!(group(0x0008, &bridges), Some(0x0008));
    assert_eq!(
        group(0x00fa, &bridges),
        Some(0x00f8),
        "one multifunction device"
    );
    assert_eq!(group(0x0010, &bridges), Some(0x0010));
    let clash = [
        bridge(0x0008, 2, 2, Link::Express),
        bridge(0x0010, 2, 2, Link::Express),
    ];
    assert_eq!(group(0x0200, &clash), None);
}

#[test]
fn only_one_device_of_a_group_is_alone() {
    let bridges = [bridge(0x0008, 1, 1, Link::Express)];
    assert!(alone(0x0100, &[0x0010, 0x0100], &bridges));
    assert!(!alone(0x0108, &[0x0100], &bridges));
    assert!(!alone(0x0009, &[0x0100], &bridges), "the root port itself");
    assert!(alone(0x0010, &[0x0100], &bridges));
    let clash = [
        bridge(0x0008, 1, 1, Link::Express),
        bridge(0x0010, 1, 1, Link::Express),
    ];
    assert!(!alone(0x0100, &[], &clash));
}

fn scope(devices: &[u16], bridges: &[Bridge]) -> Scope {
    let mut scope = Scope::new();
    scope.devices.extend_from_slice(devices);
    for bridge in bridges {
        scope.add_bridge(bridge);
    }
    scope
}

#[test]
fn only_a_scope_of_display_controllers_alone_serves_only_graphics() {
    let (gpu, disk) = (0x0010, 0x0018);
    let class = |source| if source == gpu { 0x0300 } else { 0x0108 };
    assert!(scope(&[gpu], &[]).graphics_only(class));
    assert!(!scope(&[gpu, disk], &[]).graphics_only(class));
    assert!(!scope(&[gpu], &[bridge(0x00e0, 1, 1, Link::Express)]).graphics_only(class));
    assert!(!Scope::new().graphics_only(class));
}

#[test]
fn a_unit_that_cannot_start_keeps_only_its_own_devices_from_the_include_all_unit() {
    let (gpu, disk, net) = (0x0010, 0x0208, 0x0018);
    let scoped = scope(&[gpu], &[]);
    let general = Scope::new();
    let units: Vec<(&Scope, bool)> = vec![(&scoped, false), (&general, true)];
    let mut lost = Lost::new();
    assert_eq!(owner(gpu, units.iter().copied(), &lost), Some(0));
    assert_eq!(owner(net, units.iter().copied(), &lost), Some(1));
    let only_general = [(&general, true)];
    lost.add(Some(scope(&[gpu], &[bridge(0x0008, 2, 2, Link::Express)])));
    assert_eq!(owner(gpu, only_general.iter().copied(), &lost), None);
    assert_eq!(owner(disk, only_general.iter().copied(), &lost), None);
    assert_eq!(owner(0x0008, only_general.iter().copied(), &lost), None);
    assert_eq!(owner(net, only_general.iter().copied(), &lost), Some(0));
    lost.add(None);
    assert_eq!(owner(net, only_general.iter().copied(), &lost), None);
    let explicit = scope(&[net], &[]);
    assert_eq!(owner(net, [(&explicit, false)], &lost), Some(0));
    assert_eq!(owner(gpu, [(&explicit, false)], &lost), None);
}
