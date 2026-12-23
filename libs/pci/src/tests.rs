use Placement::{Inside, OtherRoot, Outside};
use Space::{Io, Memory};

use super::*;

const MULTIFUNCTION: u32 = 0x80 << 16;
const PORT: u16 = 0x00e0;
const CARD: u16 = 0x0100;
const CARD_REGISTERS: u64 = 0xfe00_0000;

/// A configuration space where each entry gives a function, an offset and
/// its dword. What is not listed reads as zero, and an absent function as all
/// ones. A walk that does not end panics.
fn config(space: &[(u16, u8, u32)]) -> impl FnMut(u16, u8) -> u32 {
    let mut reads = 0..10_000;
    move |source, offset| {
        assert!(reads.next().is_some(), "the walk does not end");
        let dword = |entry: &&(u16, u8, u32)| (entry.0, entry.1) == (source, offset);
        match space.iter().rfind(dword) {
            Some(&(_, _, value)) => value,
            None if space.iter().any(|entry| entry.0 == source) => 0,
            None => u32::MAX,
        }
    }
}

/// A bridge at `source` that leads to `buses` (subordinate in bits 23:16,
/// secondary in 15:8) and forwards the megabytes of `memory`.
fn bridge(source: u16, buses: u32, memory: u32) -> [(u16, u8, u32); 5] {
    [
        (source, ID, 0x1234_8086),
        (source, COMMAND, IO_SPACE | MEMORY_SPACE),
        (source, HEADER, 0x0001_0000),
        (source, BUSES, buses),
        (source, MEMORY_WINDOW, memory),
    ]
}

fn registers(source: u16, base: u64, space: &[(u16, u8, u32)]) -> Placement {
    placement((source >> 8) as u8, (Memory, base, 4), config(space))
}

#[test]
fn a_device_behind_a_bridge_owns_nothing_outside_its_window() {
    let port = bridge(PORT, 0x0001_0100, 0xfe00_fe00);
    assert_eq!(registers(CARD, CARD_REGISTERS, &port), Inside);
    assert_eq!(registers(CARD, CARD_REGISTERS + 0xf_fffc, &port), Inside);
    assert_eq!(registers(CARD, CARD_REGISTERS + 0xf_fffe, &port), Outside);
    for chipset in [0xfec0_0000, 0xfed9_0000, 0xfee0_0000, 0xe000_0000] {
        assert_eq!(registers(CARD, chipset, &port), Outside, "{chipset:#x}");
    }
    assert_eq!(registers(CARD, u64::MAX, &port), Outside, "wraps");
}

#[test]
fn a_device_on_bus_0_is_the_chipset() {
    assert_eq!(registers(0x00a0, 0xfed9_0000, &[]), Inside);
}

#[test]
fn a_bus_no_root_port_leads_to_is_told_from_one_a_switch_hides() {
    let port = bridge(PORT, 0x0003_0100, 0xfe00_fe00);
    assert_eq!(registers(0x4000, CARD_REGISTERS, &port), OtherRoot);
    assert_eq!(registers(0x0300, CARD_REGISTERS, &port), Outside);
}

#[test]
fn a_switch_cannot_widen_its_root_port() {
    let mut space = [(0, 0, 0); 10];
    let (port, switch) = space.split_at_mut(5);
    port.copy_from_slice(&bridge(PORT, 0x0002_0100, 0xfe00_fe00));
    switch.copy_from_slice(&bridge(CARD, 0x0002_0201, 0xfff0_0010));
    assert_eq!(registers(0x0200, CARD_REGISTERS, &space), Inside);
    assert_eq!(registers(0x0200, 0xfed9_0000, &space), Outside);
}

#[test]
fn a_function_past_a_gap_leads_only_in_a_multifunction_device() {
    let last = PORT | 7;
    let mut space = [(0, 0, 0); 7];
    space[..5].copy_from_slice(&bridge(last, 0x0001_0100, 0xfe00_fe00));
    space[5] = (PORT, ID, 0x1234_8086);
    space[6] = (PORT, HEADER, 0);
    assert_eq!(registers(CARD, CARD_REGISTERS, &space), OtherRoot);
    space[6] = (PORT, HEADER, MULTIFUNCTION);
    assert_eq!(registers(CARD, CARD_REGISTERS, &space), Inside);
}

#[test]
fn a_function_without_a_vendor_leads_nowhere() {
    let absent = 0x1234_ffff;
    let mut first = bridge(PORT, 0x0001_0100, 0xfe00_fe00);
    first[0].2 = absent;
    assert_eq!(registers(CARD, CARD_REGISTERS, &first), OtherRoot);
    let mut later = bridge(PORT | 1, 0x0001_0100, 0xfe00_fe00);
    later[0].2 = absent;
    let present = [(PORT, ID, 0x1234_8086), (PORT, HEADER, MULTIFUNCTION)];
    let space = [&later[..], &present].concat();
    assert_eq!(registers(CARD, CARD_REGISTERS, &space), OtherRoot);
    let hidden = [(PORT, ID, absent), (PORT, HEADER, MULTIFUNCTION)];
    let port = bridge(PORT | 1, 0x0001_0100, 0xfe00_fe00);
    let space = [&port[..], &hidden].concat();
    assert_eq!(registers(CARD, CARD_REGISTERS, &space), OtherRoot);
}

#[test]
fn a_bridge_back_to_its_own_bus_is_not_followed() {
    let mut space = [(0, 0, 0); 10];
    let (port, switch) = space.split_at_mut(5);
    port.copy_from_slice(&bridge(PORT, 0x0002_0100, 0xfe00_fe00));
    switch.copy_from_slice(&bridge(CARD, 0x0002_0101, 0xfe00_fe00));
    assert_eq!(registers(0x0200, CARD_REGISTERS, &space), Outside);
}

#[test]
fn a_bridge_in_a_dock_cannot_take_over_a_bus_behind_another_root_port() {
    let (hostile, second_port, switch, disk) = (0x0100, 0x00e8, 0x0200, 0x0300);
    let space = [
        bridge(PORT, 0x0001_0100, 0xfd00_fd00),
        bridge(hostile, 0x0003_0301, 0xfff0_0010),
        bridge(second_port, 0x0003_0200, 0xfe00_fe00),
        bridge(switch, 0x0003_0302, 0xfe00_fe00),
    ];
    assert_eq!(
        registers(disk, CARD_REGISTERS, space.as_flattened()),
        Inside
    );
}

/// Where `range` lies for the card behind a port with `changes` to its
/// registers.
fn behind_port(range: (Space, u64, u64), changes: &[(u8, u32)]) -> Placement {
    let mut space = [(0, 0, 0); 10];
    space[..5].copy_from_slice(&bridge(PORT, 0x0001_0100, 0xfe00_fe00));
    for (entry, &(offset, value)) in space[5..].iter_mut().zip(changes) {
        *entry = (PORT, offset, value);
    }
    placement((CARD >> 8) as u8, range, config(&space))
}

#[test]
fn a_window_at_address_zero_forwards_nothing() {
    let unimplemented = [(PREFETCH_WINDOW, 0)];
    let range = (Memory, 0xa_0000, 0x1000);
    assert_eq!(behind_port(range, &unimplemented), Outside);
}

#[test]
fn a_prefetchable_window_reaches_past_4_gib_only_when_it_is_64_bit() {
    let window = |kind: u32| {
        [
            (PREFETCH_WINDOW, 0x0010_0010 | kind),
            (PREFETCH_BASE_HIGH, 1),
            (PREFETCH_LIMIT_HIGH, 1),
        ]
    };
    let (low, high) = ((Memory, 0x10_0000, 4), (Memory, 0x1_0010_0000, 4));
    assert_eq!(behind_port(high, &window(0x1_0001)), Inside);
    assert_eq!(behind_port(low, &window(0x1_0001)), Outside);
    assert_eq!(behind_port(high, &window(0)), Outside);
    assert_eq!(behind_port(low, &window(0)), Inside);
}

#[test]
fn a_bridge_forwards_only_the_space_it_decodes() {
    let ports = (IO_WINDOW, 0xd0d0);
    let (io, memory) = ((Io, 0xd000, 0x100), (Memory, CARD_REGISTERS, 4));
    assert_eq!(behind_port(io, &[ports, (COMMAND, IO_SPACE)]), Inside);
    assert_eq!(behind_port(io, &[ports, (COMMAND, MEMORY_SPACE)]), Outside);
    assert_eq!(behind_port(memory, &[(COMMAND, MEMORY_SPACE)]), Inside);
    assert_eq!(behind_port(memory, &[(COMMAND, IO_SPACE)]), Outside);
}

#[test]
fn a_32_bit_io_window_counts_its_upper_halves() {
    let io = (Io, 0xd000, 0x100);
    let wide = |high| [(IO_WINDOW, 0xd1d1), (IO_WINDOW_HIGH, high)];
    assert_eq!(behind_port(io, &wide(0)), Inside);
    assert_eq!(behind_port(io, &wide(0x0001_0001)), Outside);
    let narrow = [(IO_WINDOW, 0xd0d0), (IO_WINDOW_HIGH, 0x0001_0001)];
    assert_eq!(behind_port(io, &narrow), Inside);
}

#[test]
fn isa_enable_forwards_the_first_256_ports_of_each_kib() {
    let ports = (IO_WINDOW, 0xd0d0);
    let isa = [ports, (BRIDGE_CONTROL, ISA_ENABLE)];
    for (range, with_isa) in [
        ((Io, 0xd400, 0x100), Inside),
        ((Io, 0xd500, 0x100), Outside),
        ((Io, 0xd0f0, 0x20), Outside),
        ((Io, 0xd000, 0x101), Outside),
        ((Io, 0xd000, 0x500), Outside),
    ] {
        assert_eq!(behind_port(range, &isa), with_isa, "{range:x?}");
        assert_eq!(behind_port(range, &[ports]), Inside, "{range:x?}");
    }
    let memory = (Memory, CARD_REGISTERS + 0x500, 4);
    assert_eq!(behind_port(memory, &isa), Inside, "ISA enable is for ports");
}
