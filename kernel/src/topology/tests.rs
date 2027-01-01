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
    let mut present = config(1, 0x0002_0200, None);
    let absent = |offset| {
        if offset == 0 {
            0x1234_ffff
        } else {
            present(offset)
        }
    };
    assert_eq!(Bridge::read(0x0008, absent), None, "no vendor");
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
    let topology = devices(&bridges, &[], &[]);
    assert_eq!(topology.aliases(0x0018), Some(vec![]));
    assert_eq!(topology.aliases(0x0100), Some(vec![]));
    assert_eq!(topology.aliases(0x0208), Some(vec![0x0200]));
    assert_eq!(topology.aliases(0x0200), Some(vec![]));
    assert_eq!(topology.aliases(0x0308), Some(vec![0x0210, 0x0200]));
    assert_eq!(topology.aliases(0x0500), Some(vec![0x0010]));
    let clash = [
        bridge(0x0008, 2, 2, Link::Express),
        bridge(0x0010, 2, 2, Link::Express),
    ];
    assert_eq!(devices(&clash, &[], &[]).aliases(0x0200), None);
    for source in [0x0200, 0x0300] {
        let own_or_higher_bus = [bridge(source, 2, 2, Link::Express)];
        assert_eq!(devices(&own_or_higher_bus, &[], &[]).aliases(0x0200), None);
    }
}

/// A topology whose functions are the bridges and `others`, with ACS on those listed in `acs`,
/// from a firmware that does not list its root buses.
fn devices(bridges: &[Bridge], others: &[u16], acs: &[u16]) -> Topology {
    devices_below(None, bridges, others, acs)
}

fn devices_below(
    roots: Option<Buses>,
    bridges: &[Bridge],
    others: &[u16],
    acs: &[u16],
) -> Topology {
    let sources = bridges
        .iter()
        .map(|bridge| bridge.source)
        .chain(others.iter().copied());
    let functions = sources
        .map(|source| Function {
            source,
            acs: acs.contains(&source),
        })
        .collect();
    Topology::new(roots, bridges.to_vec(), functions)
}

fn root_buses(buses: &[u8]) -> Buses {
    let mut roots = Buses::EMPTY;
    for &bus in buses {
        roots.insert(bus);
    }
    roots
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

/// Extended configuration space with a capability of ID 0x10d at 0x100 and ACS at 0x140 offering
/// `offered`, whose control word starts at `control`.
fn acs_space(offered: u32, control: u32) -> std::collections::HashMap<u16, u32> {
    std::collections::HashMap::from([
        (0x100, 0x140 << 20 | 0x010d),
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
fn the_enhanced_controls_are_set_where_offered_whatever_the_firmware_left() {
    for left in 0..=0x3f_u32 {
        for (offered, control) in [(0xff, 0x1a9f), (0x7f, left << 7 | 0x1f)] {
            let space = std::cell::RefCell::new(acs_space(offered, left << 7));
            assert!(enable_acs(
                |offset| space.borrow().get(&offset).copied().unwrap_or(0),
                |offset, value| {
                    space.borrow_mut().insert(offset, value);
                }
            ));
            assert_eq!(space.borrow()[&0x144], control << 16 | offered, "{left:#x}");
        }
    }
}

#[test]
fn a_port_that_offers_to_block_io_requests_and_does_not_never_isolates() {
    for (control, isolates) in [(0x1a9f, true), (0x009f, true), (0x1a1f, false)] {
        let stuck = acs_space(0xff, control);
        assert_eq!(
            enable_acs(|offset| stuck.get(&offset).copied().unwrap_or(0), |_, _| {}),
            isolates,
            "{control:#x}"
        );
    }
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

/// A machine with root buses 0 and 0x40: on bus 0 the switch of [`switch`] and a root port to an
/// disk on bus 5, on bus 0x40 a conventional bridge to bus 0x41.
fn two_roots() -> Vec<Bridge> {
    let mut bridges = switch().to_vec();
    bridges.push(bridge(0x0010, 5, 5, Link::Express));
    bridges.push(bridge(0x4008, 0x41, 0x41, Link::Conventional));
    bridges
}

const DISK: u16 = 0x0500;
const BEHIND_PCI: u16 = 0x4100;
const TWO_ROOT_DEVICES: [u16; 5] = [0x0300, 0x0400, DISK, 0x4010, BEHIND_PCI];

/// [`two_roots`] with ACS on every port, and `forged` answering as a bridge.
fn two_roots_with(roots: Option<Buses>, forged: Option<Bridge>) -> Topology {
    let bridges: Vec<_> = two_roots().into_iter().chain(forged).collect();
    let acs: Vec<_> = bridges.iter().map(|bridge| bridge.source).collect();
    devices_below(roots, &bridges, &TWO_ROOT_DEVICES, &acs)
}

const LINKS: [Link; 5] = [
    Link::Express,
    Link::Upstream,
    Link::ToPci,
    Link::ToExpress,
    Link::Conventional,
];

/// How many bridges [`forgeries`] gives at most: Miri, which is slow, takes only the first ones.
const MAX_FORGERIES: usize = if cfg!(miri) { 6 } else { usize::MAX };

/// Every bridge the function `source` can claim to be.
fn forgeries(source: u16) -> impl Iterator<Item = Bridge> {
    let first = ((source >> 8) as u8).saturating_add(1);
    (first..=u8::MAX)
        .flat_map(move |secondary| {
            [secondary, secondary.saturating_add(1), u8::MAX]
                .into_iter()
                .flat_map(move |subordinate| {
                    LINKS.map(|link| bridge(source, secondary, subordinate, link))
                })
        })
        .take(MAX_FORGERIES)
}

#[test]
fn a_device_posing_as_a_bridge_cannot_deny_dma_to_another_port() {
    let roots = Some(root_buses(&[0, 0x40]));
    let honest = two_roots_with(roots, None);
    assert_eq!(honest.group(DISK), Some(DISK));
    for forged in forgeries(0x0300) {
        let topology = two_roots_with(roots, Some(forged));
        for source in [0x0300, 0x0400, DISK, 0x4010, BEHIND_PCI] {
            assert_eq!(
                topology.group(source),
                honest.group(source),
                "{source:#x} {forged:x?}"
            );
            assert_eq!(topology.aliases(source), honest.aliases(source));
        }
        assert!(topology.alone(DISK, &[0x0300]));
    }
}

/// A forged bridge on bus 0 that claims a second root bus must not make a true bridge below that
/// bus look out of place: without it, the devices behind it would lose the alias their DMA carries.
#[test]
fn a_forged_bridge_to_a_second_root_bus_drops_no_alias() {
    let forged = bridge(0x0018, 0x40, 0x40, Link::Express);
    let known = two_roots_with(Some(root_buses(&[0, 0x40])), Some(forged));
    assert_eq!(known.aliases(BEHIND_PCI), Some(vec![0x4008]));
    let unknown = two_roots_with(None, Some(forged));
    assert_eq!(unknown.aliases(BEHIND_PCI), Some(vec![0x4008]));
}

/// The bridges above a bus bound what lies below it by the one that reaches furthest: a second
/// forged claim to the same bus must not cut off the true bridge there.
#[test]
fn two_forged_bridges_cannot_make_a_true_one_look_out_of_place() {
    let bridges = [
        bridge(0x0008, 1, 2, Link::Express),
        bridge(0x0100, 2, 2, Link::Conventional),
        bridge(0x0018, 1, 1, Link::Express),
        bridge(0x0019, 2, 2, Link::Express),
    ];
    let topology = devices_below(Some(root_buses(&[0])), &bridges, &[0x0208], &[]);
    assert_eq!(topology.aliases(0x0208), None);
    assert_eq!(topology.group(0x0208), None);
}

#[test]
fn a_forged_bridge_on_one_root_bus_claims_nothing_below_another() {
    let forged = bridge(0x0018, 0x41, 0x41, Link::Express);
    let topology = two_roots_with(Some(root_buses(&[0, 0x40])), Some(forged));
    assert_eq!(topology.aliases(BEHIND_PCI), Some(vec![0x4008]));
}

#[test]
fn bridges_are_followed_down_whatever_order_they_are_found_in() {
    let mut bridges = two_roots();
    bridges.reverse();
    let topology = devices_below(Some(root_buses(&[0, 0x40])), &bridges, &[], &[]);
    assert_eq!(topology.aliases(0x0300), Some(vec![]));
    assert_eq!(topology.aliases(BEHIND_PCI), Some(vec![0x4008]));
}

#[test]
fn no_forged_bridge_splits_a_group_or_drops_an_alias() {
    let no_acs = |roots, forged: Option<Bridge>| {
        let bridges: Vec<_> = two_roots().into_iter().chain(forged).collect();
        devices_below(roots, &bridges, &TWO_ROOT_DEVICES, &[])
    };
    let groups = |topology: &Topology| TWO_ROOT_DEVICES.map(|source| topology.group(source));
    for roots in [Some(root_buses(&[0, 0x40])), None] {
        let honest = no_acs(roots, None);
        let honest_groups = groups(&honest);
        let honest_aliases = TWO_ROOT_DEVICES.map(|source| honest.aliases(source).unwrap());
        for source in [0x0018, 0x0108, 0x0210, 0x0300, 0x0400, DISK, 0x4010] {
            for forged in forgeries(source) {
                let topology = no_acs(roots, Some(forged));
                let found = groups(&topology);
                for (one, &device) in TWO_ROOT_DEVICES.iter().enumerate() {
                    assert!(
                        topology
                            .aliases(device)
                            .is_none_or(|aliases| honest_aliases[one]
                                .iter()
                                .all(|alias| aliases.contains(alias))),
                        "{device:#x} {forged:x?}"
                    );
                    for other in 0..one {
                        assert!(
                            honest_groups[one] != honest_groups[other]
                                || found[one] == found[other]
                                || found[one].is_none()
                                || found[other].is_none(),
                            "{device:#x} {:#x} {forged:x?}",
                            TWO_ROOT_DEVICES[other]
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn a_bus_nothing_leads_to_is_in_no_group_when_the_root_buses_are_known() {
    let known = devices_below(Some(root_buses(&[0])), &switch(), &[0x0700], &[]);
    assert_eq!(known.group(0x0700), None);
    assert_eq!(known.aliases(0x0700), None);
    assert!(!known.alone(0x0700, &[]));
    assert_eq!(known.group(0x0010), Some(0x0010));
    let unknown = devices(&switch(), &[0x0700], &[]);
    assert_eq!(unknown.group(0x0700), Some(0x0700));
}

/// A true bridge whose last bus is past its parent's still leads to the buses its parent forwards.
#[test]
fn a_bridge_that_reaches_past_its_parent_is_kept_up_to_the_parents_last_bus() {
    let bridges = [
        bridge(0x0008, 1, 3, Link::Express),
        bridge(0x0100, 2, 9, Link::Conventional),
        bridge(0x0200, 3, 3, Link::Conventional),
        bridge(0x0208, 4, 4, Link::Conventional),
        bridge(0x0010, 4, 4, Link::Express),
    ];
    let topology = devices_below(Some(root_buses(&[0])), &bridges, &[], &[]);
    assert_eq!(topology.aliases(0x0308), Some(vec![0x0200, 0x0100]));
    assert_eq!(topology.aliases(0x0400), Some(vec![]));
}

/// The most a hostile switch can show: a chain of buses, each full of ports with ACS. Working out
/// their groups must not walk every bus and function again for each one: the failure this test
/// catches is that it takes hours.
#[test]
fn a_switch_that_fills_every_bus_is_grouped_without_walking_it_for_each_function() {
    let last = if cfg!(miri) { 2 } else { u8::MAX };
    let mut bridges = vec![bridge(0x0008, 1, last, Link::Express)];
    bridges.extend((1..last).map(|bus| {
        let link = if bus % 2 == 1 {
            Link::Upstream
        } else {
            Link::Express
        };
        bridge(u16::from(bus) << 8, bus.saturating_add(1), last, link)
    }));
    let functions: Vec<_> = (0x0100..=u16::from(last) << 8 | 0xff)
        .chain([0x0008, 0x0010])
        .map(|source| Function { source, acs: true })
        .collect();
    let all = functions.len();
    let topology = Topology::new(Some(root_buses(&[0])), bridges, functions);
    assert_eq!(topology.groups(), all);
    assert!(topology.alone(0x0010, &[0x0100]));
}

#[test]
fn only_functions_with_acs_count_as_isolating_and_one_never_found_does_not_isolate() {
    let bridges = [bridge(0x0008, 1, 1, Link::Express)];
    let topology = devices(&bridges, &[0x0100, 0x0010], &[0x0008, 0x0100]);
    assert_eq!(topology.isolating(), 2);
    assert_eq!(devices(&bridges, &[], &[]).isolating(), 0);
    let to_pci = [bridge(0x0008, 1, 1, Link::ToPci)];
    assert_eq!(devices(&to_pci, &[], &[0x0008]).isolating(), 0);
    assert_eq!(topology.group(0x0101), Some(0x0100), "never found");
}

/// The last function of a device or bus counts as much as the first.
#[test]
fn every_function_of_a_device_and_every_port_of_a_switch_must_isolate() {
    let device = devices(&[], &[0x00f9, 0x00ff], &[0x00f9]);
    assert_eq!(device.group(0x00f9), Some(0x00f8));
    let every_port = [0x0008, 0x0100, 0x0200, 0x0208];
    let beside_ports = devices(&switch(), &[0x02f8, 0x0400], &every_port);
    assert_eq!(beside_ports.group(0x0400), Some(0x0100));
}

#[test]
fn outside_a_switch_only_the_port_s_own_device_must_isolate() {
    let bridges = [
        bridge(0x0008, 1, 2, Link::Express),
        bridge(0x0100, 2, 2, Link::Express),
    ];
    let topology = devices(&bridges, &[0x0108, 0x0200], &[0x0008, 0x0100]);
    assert_eq!(topology.group(0x0200), Some(0x0200));
}

/// An upstream port has no neighbour to send to unless its device has other functions.
#[test]
fn an_upstream_port_without_acs_isolates_only_when_alone_in_its_device() {
    let mut bridges = switch();
    bridges[1].source = 0x0101;
    let ports = [0x0008, 0x0200, 0x0208];
    let alone = devices(&bridges, &[0x0300, 0x0108], &ports);
    assert_eq!(alone.group(0x0300), Some(0x0300));
    let beside = devices(&bridges, &[0x0300, 0x0107], &ports);
    assert_eq!(beside.group(0x0300), Some(0x0100));
}

fn enable_acs(config: impl FnMut(u16) -> u32, write: impl FnMut(u16, u32)) -> bool {
    super::enable_acs(&mut Budget(usize::MAX), config, write)
}

const OTHER_PORT: u16 = 0x0008;
const CROWDED_PORT: u16 = 0x0010;
/// Two functions below the other port and two on a second root bus.
const OTHER_FUNCTIONS: [u16; 4] = [0xf000, 0xf001, 0xf800, 0xf801];

/// Scans a machine with two root ports and [`OTHER_FUNCTIONS`], all with ACS. The crowded port
/// claims every bus, even the second root bus, and has `buses` full of functions below it whose
/// extended lists read `list(offset)`. Returns also how many dwords of those lists were read.
fn scan_crowded(buses: RangeInclusive<u8>, list: impl Fn(u16) -> u32) -> (Topology, usize) {
    let walked = std::cell::Cell::new(0_usize);
    let acs = |offset| if offset == EXTENDED { ACS } else { 0x001f_001f };
    let read = |source: u16, offset: u16| {
        let port = [CROWDED_PORT, OTHER_PORT].contains(&source);
        let crowd = source > 0xff && buses.contains(&((source >> 8) as u8));
        if !port && !crowd && !OTHER_FUNCTIONS.contains(&source) {
            return u32::MAX;
        }
        match offset {
            0x00 => 0x1234_8086,
            0x04 => CAPABILITIES,
            0x0c if port => 1 << 16,
            0x0c => 1 << 23,
            0x18 if source == CROWDED_PORT => 0x00ff_0100,
            0x18 => 0x00f0_f000,
            0x34 => 0x40,
            0x40 => EXPRESS | 4 << 20,
            _ if crowd => {
                walked.set(walked.get().saturating_add(1));
                list(offset)
            }
            _ => acs(offset),
        }
    };
    let topology = Topology::scan(Some(root_buses(&[0, 0xf8])), read, |_, _, _| {});
    (topology, walked.get())
}

/// Whether the function at `source` was found to isolate.
fn isolates(topology: &Topology, source: u16) -> bool {
    topology.functions.contains(&Function { source, acs: true })
}

#[test]
fn lists_that_loop_on_every_function_of_a_switch_are_walked_at_most_the_port_s_limit() {
    for last in [1, if cfg!(miri) { 2 } else { u8::MAX - 16 }] {
        let (topology, walked) = scan_crowded(1..=last, |_| u32::from(EXTENDED) << 20 | 1);
        assert_eq!(walked, MAX_WALKED, "{last} buses");
        assert_eq!(topology.functions.len(), usize::from(last) * 256 + 6);
        assert!(!isolates(&topology, 0x0100) && !isolates(&topology, 0x01ff));
        assert!(
            OTHER_FUNCTIONS
                .iter()
                .all(|&other| isolates(&topology, other))
        );
        assert!(isolates(&topology, CROWDED_PORT));
    }
}

/// 16 capabilities on each function, the last of them ACS, use up the limit of a port with exactly
/// one bus full of functions.
#[test]
fn functions_past_the_port_s_limit_do_not_isolate_and_those_within_it_do() {
    const LAST: u16 = EXTENDED + 15 * 8;
    let list = |offset| match offset {
        LAST => ACS,
        0x17c => 0x001f_001f,
        _ => u32::from(offset + 8) << 20 | 1,
    };
    let (within, _) = scan_crowded(1..=1, list);
    assert!((0x0100..=0x01ff).all(|source| isolates(&within, source)));
    let (past, _) = scan_crowded(1..=if cfg!(miri) { 2 } else { 10 }, list);
    assert!((0x0100..=0x01ff).all(|source| isolates(&past, source)));
    assert_eq!(past.isolating(), MAX_WALKED / 16 + 6);
    assert!(OTHER_FUNCTIONS.iter().all(|&other| isolates(&past, other)));
}

#[test]
fn a_bridge_past_the_port_s_limit_counts_as_conventional() {
    let read = |budget| {
        let config = config(1, 0x0002_0200, Some(4));
        Bridge::read_within(&mut Budget(budget), 0x0008, config).map(|found| found.link)
    };
    assert_eq!(read(2), Some(Link::Express));
    assert_eq!(read(1), Some(Link::Conventional));
    assert_eq!(read(0), Some(Link::Conventional));
}

/// A port above a bus full of bridges that each claim bus 2, also full, whose lists all loop.
#[test]
fn a_bridge_below_a_port_spends_its_limit_and_gets_none_of_its_own() {
    let walked = std::cell::Cell::new(0_usize);
    let read = |source: u16, offset: u16| {
        let bridge = source == CROWDED_PORT || source >> 8 == 1;
        if !bridge && source >> 8 != 2 {
            return u32::MAX;
        }
        match offset {
            0x00 => 0x1234_8086,
            0x04 => CAPABILITIES,
            0x0c => u32::from(bridge) << 16 | 1 << 23,
            0x18 if source == CROWDED_PORT => 0x00ef_0100,
            0x18 => 0x00ef_0200,
            0x34 => 0x40,
            0x40 if source == CROWDED_PORT => EXPRESS | 4 << 20,
            _ if source == CROWDED_PORT => 0,
            _ => {
                walked.set(walked.get().saturating_add(1));
                if offset < EXTENDED {
                    0x40 << 8 | 1
                } else {
                    u32::from(EXTENDED) << 20 | 1
                }
            }
        }
    };
    let topology = Topology::scan(None, read, |_, _, _| {});
    assert_eq!(topology.isolating(), 0);
    assert_eq!(walked.get(), MAX_WALKED);
}
