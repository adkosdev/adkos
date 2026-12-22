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

/// A topology whose functions are the bridges and `others`, with ACS on those listed in `acs`.
fn devices(bridges: &[Bridge], others: &[u16], acs: &[u16]) -> Topology {
    let sources = bridges
        .iter()
        .map(|bridge| bridge.source)
        .chain(others.iter().copied());
    Topology {
        bridges: bridges.to_vec(),
        functions: sources
            .map(|source| Function {
                source,
                acs: acs.contains(&source),
            })
            .collect(),
    }
}

/// A root port at 00:01.0 above a switch whose downstream ports 02:00.0 and 02:01.0 lead to buses
/// 3 and 4, a multifunction device at 00:1f and a device at 00:02.0.
fn switch() -> [Bridge; 4] {
    [
        bridge(0x0008, 1, 4, Link::Express),
        bridge(0x0100, 2, 4, Link::Upstream),
        bridge(0x0200, 3, 3, Link::Express),
        bridge(0x0208, 4, 4, Link::Express),
    ]
}

const ENDPOINTS: [u16; 5] = [0x0300, 0x0400, 0x00f8, 0x00fa, 0x0010];

#[test]
fn without_acs_devices_behind_one_root_slot_share_a_group() {
    let topology = devices(&switch(), &ENDPOINTS, &[]);
    assert_eq!(topology.group(0x0300), Some(0x0008));
    assert_eq!(topology.group(0x0400), Some(0x0008));
    assert_eq!(topology.group(0x0008), Some(0x0008));
    assert_eq!(
        topology.group(0x00fa),
        Some(0x00f8),
        "one multifunction device"
    );
    assert_eq!(topology.group(0x0010), Some(0x0010));
    let clash = [
        bridge(0x0008, 2, 2, Link::Express),
        bridge(0x0010, 2, 2, Link::Express),
    ];
    assert_eq!(devices(&clash, &[0x0200], &[]).group(0x0200), None);
}

#[test]
fn ports_that_isolate_split_their_groups() {
    let every_port = [0x0008, 0x0100, 0x0200, 0x0208];
    let split = devices(&switch(), &ENDPOINTS, &every_port);
    let shared = devices(&switch(), &ENDPOINTS, &[]);
    assert!(split.groups() > shared.groups());
    assert!(shared.groups() >= 1);
    assert_eq!(split.group(0x0300), Some(0x0300));
    assert_eq!(split.group(0x0400), Some(0x0400));
    let without_root = devices(&switch(), &ENDPOINTS, &every_port[1..]);
    assert_eq!(
        without_root.group(0x0300),
        Some(0x0008),
        "the root port lets it out"
    );
    let one_down = devices(&switch(), &ENDPOINTS, &[0x0008, 0x0100, 0x0200]);
    assert_eq!(
        one_down.group(0x0300),
        Some(0x0100),
        "a neighbour without ACS reaches it, but not the root port"
    );
    assert_eq!(one_down.group(0x0400), Some(0x0100));
    let behind_pci = [
        bridge(0x0008, 1, 2, Link::Express),
        bridge(0x0100, 2, 2, Link::ToPci),
    ];
    let conventional = devices(
        &behind_pci,
        &[0x0200, 0x0208],
        &[0x0008, 0x0100, 0x0200, 0x0208],
    );
    assert_eq!(
        conventional.group(0x0208),
        Some(0x0100),
        "PCI cannot isolate"
    );
    let functions = devices(&switch(), &ENDPOINTS, &[0x00f8, 0x00fa]);
    assert_eq!(functions.group(0x00fa), Some(0x00fa));
    let one_function = devices(&switch(), &ENDPOINTS, &[0x00fa]);
    assert_eq!(one_function.group(0x00fa), Some(0x00f8));
}

#[test]
fn only_one_device_of_a_group_is_alone() {
    let topology = devices(
        &[bridge(0x0008, 1, 1, Link::Express)],
        &[0x0100, 0x0108, 0x0010],
        &[],
    );
    assert!(topology.alone(0x0100, &[0x0010, 0x0100]));
    assert!(!topology.alone(0x0108, &[0x0100]));
    assert!(!topology.alone(0x0009, &[0x0100]), "the root port itself");
    assert!(topology.alone(0x0010, &[0x0100]));
    let clash = [
        bridge(0x0008, 1, 1, Link::Express),
        bridge(0x0010, 1, 1, Link::Express),
    ];
    assert!(!devices(&clash, &[0x0100], &[]).alone(0x0100, &[]));
}

/// Extended configuration space with a capability of ID 1 at 0x100 and ACS at 0x140 offering
/// `offered`, whose control word starts at `control`.
fn acs_space(offered: u32, control: u32) -> std::collections::HashMap<u16, u32> {
    std::collections::HashMap::from([
        (0x100, 0x140 << 20 | 1),
        (0x140, 0x0d),
        (0x144, control << 16 | offered),
    ])
}

#[test]
fn acs_isolation_is_turned_on_and_its_bypasses_off_whatever_the_firmware_left() {
    for left in 0..=0x7f {
        let space = std::cell::RefCell::new(acs_space(0x7f, left));
        assert!(enable_acs(
            |offset| space.borrow().get(&offset).copied().unwrap_or(0),
            |offset, value| {
                space.borrow_mut().insert(offset, value);
            }
        ));
        assert_eq!(space.borrow()[&0x144], 0x1f << 16 | 0x7f, "{left:#x}");
    }
}

#[test]
fn turning_on_acs_isolation_keeps_the_enhanced_controls() {
    let space = std::cell::RefCell::new(acs_space(0xff, 0x1f80));
    assert!(enable_acs(
        |offset| space.borrow().get(&offset).copied().unwrap_or(0),
        |offset, value| {
            space.borrow_mut().insert(offset, value);
        }
    ));
    assert_eq!(space.borrow()[&0x144], 0x1f9f << 16 | 0xff);
}

#[test]
fn a_function_whose_redirect_bypass_stays_on_does_not_isolate() {
    for (control, isolates) in [(0x1f, true), (0x3f, false), (0x5f, false)] {
        let stuck = acs_space(0x7f, control);
        assert_eq!(
            enable_acs(|offset| stuck.get(&offset).copied().unwrap_or(0), |_, _| {}),
            isolates,
            "{control:#x}"
        );
    }
}

#[test]
fn only_a_function_whose_controls_stay_on_isolates() {
    let stuck = acs_space(0x1f, 0);
    assert!(!enable_acs(
        |offset| stuck.get(&offset).copied().unwrap_or(0),
        |_, _| {}
    ));
    let none = acs_space(0, 0);
    assert!(enable_acs(
        |offset| none.get(&offset).copied().unwrap_or(0),
        |_, _| {}
    ));
    assert!(!enable_acs(|_| u32::MAX, |_, _| {}), "no extended space");
    assert!(!enable_acs(|_| 0, |_, _| {}));
    assert!(!enable_acs(
        |offset| if offset == 0x100 { 0x100 << 20 | 1 } else { 0 },
        |_, _| {}
    ));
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

#[test]
fn a_function_without_acs_beside_an_upstream_port_reaches_what_is_below_it() {
    let every_port = [0x0008, 0x0100, 0x0200, 0x0208];
    let beside_upstream = devices(&switch(), &[0x0101, 0x0300], &every_port);
    assert_eq!(
        beside_upstream.group(0x0300),
        beside_upstream.group(0x0101),
        "a switch function without ACS"
    );
}

#[test]
fn a_root_port_without_acs_reaches_what_is_below_the_other_ports_of_its_slot() {
    let root_ports = [
        bridge(0x00e0, 1, 1, Link::Express),
        bridge(0x00e1, 2, 2, Link::Express),
    ];
    let beside_root = devices(&root_ports, &[0x0100, 0x0200], &[0x00e0]);
    assert_eq!(
        beside_root.group(0x0100),
        beside_root.group(0x0200),
        "a root port without ACS in the same slot"
    );
}

#[test]
fn a_bridge_to_pci_never_isolates_from_its_other_functions() {
    let bridges = [
        bridge(0x0008, 1, 2, Link::Express),
        bridge(0x0100, 2, 2, Link::ToPci),
    ];
    let topology = devices(&bridges, &[0x0101, 0x0200], &[0x0008, 0x0100, 0x0101]);
    assert_eq!(topology.group(0x0200), topology.group(0x0101));
}

#[test]
fn an_acs_register_that_reads_all_ones_does_not_isolate() {
    let at_the_end = |offset| match offset {
        0x100 => 0xffc << 20 | 1,
        0xffc => 0x0d,
        _ => u32::MAX,
    };
    assert!(!enable_acs(at_the_end, |_, _| {}));
}

/// A bridge's configuration space whose capabilities after the pointer all
/// read `capability`, counting those reads in `walked`, except that read
/// number `express_at` finds a PCI Express root port.
fn endless_capabilities(
    capability: u32,
    express_at: usize,
    walked: &std::cell::Cell<usize>,
) -> impl FnMut(u8) -> u32 {
    move |offset| match offset {
        0x00 => 0x1234_8086,
        0x04 => CAPABILITIES,
        0x0c => 1 << 16,
        0x18 => 0x0001_0100,
        0x34 => 0x40,
        _ => {
            walked.set(walked.get().saturating_add(1));
            if walked.get() == express_at {
                EXPRESS | 4 << 20
            } else {
                capability
            }
        }
    }
}

#[test]
fn a_capability_list_that_loops_is_walked_at_most_its_limit() {
    for capability in [0x40 << 8 | 0x01, 0xfc << 8 | 0x01, u32::MAX] {
        let walked = std::cell::Cell::new(0_usize);
        let config = endless_capabilities(capability, usize::MAX, &walked);
        let bridge = Bridge::read(0, config).unwrap();
        assert_eq!(bridge.link, Link::Conventional);
        assert_eq!(walked.get(), MAX_CAPABILITIES, "{capability:#x}");
    }
    let link = |express_at| {
        let walked = std::cell::Cell::new(0_usize);
        let config = endless_capabilities(0x40 << 8 | 0x01, express_at, &walked);
        Bridge::read(0, config).unwrap().link
    };
    assert_eq!(link(MAX_CAPABILITIES), Link::Express);
    assert_eq!(link(MAX_CAPABILITIES + 1), Link::Conventional);
}

#[test]
fn an_extended_capability_list_that_loops_is_walked_at_most_its_limit() {
    for next in [0x100, 0xffc] {
        let walked = std::cell::Cell::new(0_usize);
        let read = |_| {
            walked.set(walked.get().saturating_add(1));
            next << 20 | 1
        };
        assert!(!enable_acs(read, |_, _| panic!("nothing to turn on")));
        assert_eq!(walked.get(), MAX_EXTENDED, "{next:#x}");
    }
    let walked = std::cell::Cell::new(0_usize);
    let absent = |_| {
        walked.set(walked.get().saturating_add(1));
        u32::MAX
    };
    assert!(!enable_acs(absent, |_, _| panic!("nothing to turn on")));
    assert_eq!(walked.get(), 1);
    let acs_at = |found| {
        let walked = std::cell::Cell::new(0_usize);
        let read = |offset| {
            if offset != 0x100 {
                return 0x001f_001f;
            }
            walked.set(walked.get().saturating_add(1));
            if walked.get() == found {
                ACS
            } else {
                0x100 << 20 | 1
            }
        };
        enable_acs(read, |_, _| {})
    };
    assert!(acs_at(MAX_EXTENDED));
    assert!(!acs_at(MAX_EXTENDED + 1));
}

/// An ACS capability at the last dword, 0xffc, would put its control
/// register at 0x1000, past the 4 KiB extended configuration space: it is
/// not used, and nothing outside the space is read or written.
#[test]
fn an_acs_capability_at_the_last_dword_stays_inside_the_extended_space() {
    let furthest = std::cell::Cell::new(0_u16);
    let read = |offset: u16| {
        furthest.set(furthest.get().max(offset));
        match offset {
            0x100 => 0xffc << 20 | 1,
            0xffc => ACS,
            _ => 0x001f_001f,
        }
    };
    let write = |offset: u16, _| furthest.set(furthest.get().max(offset));
    let isolates = enable_acs(read, write);
    assert!(furthest.get() < 0x1000, "{:#x}", furthest.get());
    assert!(!isolates);
}
