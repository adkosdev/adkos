//! Attack: `fuzz pci_config`
//!
//! Which bridges stand between bus 0 and a PCI device, and what they
//! forward to it. A device answers reads of its own configuration space as
//! it likes, so where it says its registers are proves nothing; the bridges
//! above it forward only the addresses inside their windows, so an address
//! outside them is another device's or the chipset's. The loader and the
//! kernel check it before they write to a device's registers.
#![no_std]
#![forbid(unsafe_code)]

mod fields;

const ID: u8 = 0x00;
const COMMAND: u8 = 0x04;
const HEADER: u8 = 0x0c;
const BUSES: u8 = 0x18;
const IO_WINDOW: u8 = 0x1c;
const MEMORY_WINDOW: u8 = 0x20;
const PREFETCH_WINDOW: u8 = 0x24;
const PREFETCH_BASE_HIGH: u8 = 0x28;
const PREFETCH_LIMIT_HIGH: u8 = 0x2c;
const IO_WINDOW_HIGH: u8 = 0x30;
const BRIDGE_CONTROL: u8 = 0x3c;
const ABSENT: u32 = 0xffff;
const MULTIFUNCTION: u32 = 0x80 << 16;
const HEADER_LAYOUT: u32 = 0x7f << 16;
const BRIDGE_LAYOUT: u32 = 1 << 16;
const IO_SPACE: u32 = 1;
const MEMORY_SPACE: u32 = 1 << 1;
const WIDE_PREFETCH: u32 = 1;
const WIDE_IO: u32 = 1;
const ISA_ENABLE: u32 = 1 << 18;

/// The address space a BAR decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Space {
    Io,
    Memory,
}

/// Where a range lies, seen from the bridges above its device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Inside a window of every bridge from bus 0 down to the device, or the
    /// device is on bus 0, part of the chipset.
    Inside,
    /// Some bridge does not forward the whole range to the device.
    Outside,
    /// No PCI-to-PCI bridge on bus 0 leads to the device's bus: it hangs from
    /// another root bus, a `CardBus` bridge or a root port whose function 0 is
    /// hidden, or its bus number is made up.
    OtherRoot,
}

/// Where the `size` bytes at `base` in `space` lie for the function
/// `source` (its bus in bits 15:8), reading the dword at an offset of a
/// function's configuration space through `config`. The walk starts at bus
/// 0, so a bridge further down cannot lead it into another root port's
/// buses.
pub fn placement(
    source: u16,
    (space, base, size): (Space, u64, u64),
    mut config: impl FnMut(u16, u8) -> u32,
) -> Placement {
    let Some(last) = size.checked_sub(1).and_then(|span| base.checked_add(span)) else {
        return Placement::Outside;
    };
    let target = (source >> 8) as u8;
    let mut bus = 0;
    while bus != target {
        let Some((bridge, secondary)) = downstream(&mut config, bus, target) else {
            return if bus == 0 {
                Placement::OtherRoot
            } else {
                Placement::Outside
            };
        };
        let inside = windows(&mut config, bridge, space)
            .iter()
            .any(|&(start, limit)| start != 0 && start <= base && last <= limit);
        let isa_only = space == Space::Io && config(bridge, BRIDGE_CONTROL) & ISA_ENABLE != 0;
        if !inside || (isa_only && !isa_forwarded(base, last)) {
            return Placement::Outside;
        }
        bus = secondary;
    }
    Placement::Inside
}

/// The first bridge on `bus` whose buses include `target`, and its secondary
/// bus. Every function of a multifunction device is visited, those past a
/// gap too. The secondary bus must lie above `bus`, so that walking down
/// always ends.
fn downstream(config: &mut impl FnMut(u16, u8) -> u32, bus: u8, target: u8) -> Option<(u16, u8)> {
    for device in 0..32 {
        let first = u16::from(bus) << 8 | device << 3;
        if config(first, ID) & 0xffff == ABSENT {
            continue;
        }
        let multifunction = config(first, HEADER) & MULTIFUNCTION != 0;
        for function in 0..if multifunction { 8 } else { 1 } {
            let source = first | function;
            if config(source, ID) & 0xffff == ABSENT
                || config(source, HEADER) & HEADER_LAYOUT != BRIDGE_LAYOUT
            {
                continue;
            }
            let [_, secondary, subordinate, _] = config(source, BUSES).to_le_bytes();
            if bus < secondary && (secondary..=subordinate).contains(&target) {
                return Some((source, secondary));
            }
        }
    }
    None
}

/// Whether ports `base..=last` lie in the first 256 ports of one 1 KiB
/// block: a bridge with ISA enable set forwards only those.
const fn isa_forwarded(base: u64, last: u64) -> bool {
    base / 0x400 == last / 0x400 && last % 0x400 < 0x100
}

/// The first and last address of each window a bridge forwards in `space`;
/// a window whose first address is above its last forwards nothing, and so
/// does one at address 0, which is also what a window the bridge does not
/// implement reads as. A bridge whose decoding of `space` is off forwards
/// nothing in it.
fn windows(config: &mut impl FnMut(u16, u8) -> u32, bridge: u16, space: Space) -> [(u64, u64); 2] {
    const NOTHING: (u64, u64) = (1, 0);
    let decoding = match space {
        Space::Io => IO_SPACE,
        Space::Memory => MEMORY_SPACE,
    };
    if config(bridge, COMMAND) & decoding == 0 {
        return [NOTHING; 2];
    }
    if space == Space::Io {
        let word = config(bridge, IO_WINDOW);
        let high = if word & 0xf == WIDE_IO {
            config(bridge, IO_WINDOW_HIGH)
        } else {
            0
        };
        return [fields::io_window(word, high), NOTHING];
    }
    let memory = config(bridge, MEMORY_WINDOW);
    let prefetch = config(bridge, PREFETCH_WINDOW);
    let mut high = |offset| {
        if prefetch & 0xf == WIDE_PREFETCH {
            config(bridge, offset)
        } else {
            0
        }
    };
    let (base_high, limit_high) = (high(PREFETCH_BASE_HIGH), high(PREFETCH_LIMIT_HIGH));
    [
        fields::memory_window(memory),
        fields::prefetch_window(prefetch, base_high, limit_high),
    ]
}

#[cfg(test)]
mod tests;
