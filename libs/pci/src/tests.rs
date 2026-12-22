use Placement::{Inside, OtherRoot, Outside};
use Space::Memory;

use super::*;

const PORT: u16 = 0x00e0;
const CARD: u16 = 0x0100;
const CARD_REGISTERS: u64 = 0xfe00_0000;

/// A configuration space where each entry gives a function, an offset and
/// its dword; what is not listed reads as zero, and so does no function.
fn config(space: &[(u16, u8, u32)]) -> impl FnMut(u16, u8) -> u32 {
    move |source, offset| {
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
        (source, HEADER, BRIDGE_LAYOUT),
        (source, BUSES, buses),
        (source, MEMORY_WINDOW, memory),
    ]
}

fn registers(source: u16, base: u64, space: &[(u16, u8, u32)]) -> Placement {
    placement(source, (Memory, base, 4), config(space))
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
