//! Attack: `fuzz usb_descriptors`,
//! `libs/hid/src/proofs.rs::a_hostile_keyboard_never_gets_the_control_endpoint_or_empty_packets`

#![no_std]
#![forbid(unsafe_code)]

mod keys;
mod layout;
pub mod requests;
pub mod xhci;

use adkos_bytes::{Fields, be, le};
pub use keys::{Held, Press, Scancodes, Typed, pressed};
pub use layout::{Layout, MOST_WRITTEN, Writer};

pub const REPORT: usize = 8;
const INTERFACE: u8 = 4;
const ENDPOINT: u8 = 5;
const HID: u8 = 3;
const BOOT: u8 = 1;
const KEYBOARD: u8 = 1;
const INTERRUPT: u8 = 3;
const IN: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keyboard {
    pub configuration: u8,
    pub interface: u8,
    pub endpoint: u8,
    pub max_packet: u16,
    pub interval: u8,
}

/// The boot keyboard interface in a configuration's `descriptors` and its
/// interrupt IN endpoint, which is never the control endpoint 0 and takes
/// packets of at least one byte.
#[must_use]
pub fn find_keyboard(descriptors: &[u8]) -> Option<Keyboard> {
    let configuration = *descriptors.get(5)?;
    let mut interface = None;
    let mut rest = descriptors;
    while let [len, kind, ..] = *rest {
        let len = usize::from(len);
        let (descriptor, next) = rest.split_at_checked(len).filter(|_| len >= 2)?;
        match (kind, descriptor) {
            (INTERFACE, [_, _, number, _, _, class, subclass, protocol, ..]) => {
                interface = (*class == HID && *subclass == BOOT && *protocol == KEYBOARD)
                    .then_some(*number);
            }
            (ENDPOINT, [_, _, address, attributes, low, high, interval, ..]) => {
                let max_packet = le::u16([*low, *high]) & 0x7ff;
                if let Some(interface) = interface
                    && address & IN != 0
                    && address & 0x0f != 0
                    && attributes & 3 == INTERRUPT
                    && max_packet > 0
                {
                    return Some(Keyboard {
                        configuration,
                        interface,
                        endpoint: address & 0x0f,
                        max_packet,
                        interval: *interval,
                    });
                }
            }
            _ => {}
        }
        rest = next;
    }
    None
}

const STORAGE: u8 = 8;
const SCSI: u8 = 6;
const BULK_ONLY: u8 = 0x50;
const BULK: u8 = 2;
pub const HUB: u8 = 9;
pub const BLOCK: usize = 31;
pub const STATUS: usize = 13;
const BLOCK_SIGNATURE: u32 = 0x4342_5355;
const STATUS_SIGNATURE: u32 = 0x5342_5355;
const HUB_DESCRIPTOR: u8 = 0x29;
const SUPERSPEED_HUB_DESCRIPTOR: u8 = 0x2a;
pub const MAX_HUB_PORTS: u8 = 15;
const PORT_LOW_SPEED: u16 = 1 << 9;
const PORT_HIGH_SPEED: u16 = 1 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Storage {
    pub configuration: u8,
    pub interface: u8,
    pub input: u8,
    pub output: u8,
    pub packet_in: u16,
    pub packet_out: u16,
}

#[must_use]
pub fn find_storage(descriptors: &[u8]) -> Option<Storage> {
    let configuration = *descriptors.get(5)?;
    let total = Fields::new(descriptors).u16_le(2)?;
    let mut found: Option<Storage> = None;
    let mut rest = descriptors.get(..usize::from(total))?;
    while let [len, kind, ..] = *rest {
        let len = usize::from(len);
        let (descriptor, next) = rest.split_at_checked(len).filter(|_| len >= 2)?;
        match (kind, descriptor) {
            (INTERFACE, [_, _, number, _, _, class, subclass, protocol, ..]) => {
                if found.is_some_and(|storage| storage.input != 0 && storage.output != 0) {
                    break;
                }
                found = (*class == STORAGE && *subclass == SCSI && *protocol == BULK_ONLY)
                    .then_some(Storage {
                        configuration,
                        interface: *number,
                        input: 0,
                        output: 0,
                        packet_in: 0,
                        packet_out: 0,
                    });
            }
            (ENDPOINT, [_, _, address, attributes, low, high, ..]) if attributes & 3 == BULK => {
                let packet = le::u16([*low, *high]) & 0x7ff;
                if let Some(storage) = &mut found
                    && packet > 0
                {
                    if address & IN != 0 {
                        (storage.input, storage.packet_in) = (address & 0x0f, packet);
                    } else {
                        (storage.output, storage.packet_out) = (address & 0x0f, packet);
                    }
                }
            }
            _ => {}
        }
        rest = next;
    }
    found.filter(|storage| storage.input != 0 && storage.output != 0)
}

#[must_use]
pub fn command_block(tag: u32, length: u32, inward: bool, command: &[u8]) -> Option<[u8; BLOCK]> {
    if command.is_empty() || command.len() > 16 {
        return None;
    }
    let mut block = [0; BLOCK];
    block[..4].copy_from_slice(&BLOCK_SIGNATURE.to_le_bytes());
    block[4..8].copy_from_slice(&tag.to_le_bytes());
    block[8..12].copy_from_slice(&length.to_le_bytes());
    block[12] = if inward { IN } else { 0 };
    block[14] = u8::try_from(command.len()).ok()?;
    for (to, from) in block[15..].iter_mut().zip(command) {
        *to = *from;
    }
    Some(block)
}

/// What a device said about a command in its bulk-only status wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The command ran; `residue` bytes of its data were not moved.
    Passed { residue: u32 },
    /// The device refused or could not run the command.
    Failed,
}

/// The outcome in `status`, or `None` when it is not the wrapper for
/// command `tag` or its result is neither passed nor failed (a phase error
/// or a reserved value).
#[must_use]
pub fn command_status(tag: u32, status: &[u8; STATUS]) -> Option<Outcome> {
    let [s0, s1, s2, s3, t0, t1, t2, t3, r0, r1, r2, r3, result] = *status;
    let signature = le::u32([s0, s1, s2, s3]);
    if signature != STATUS_SIGNATURE || le::u32([t0, t1, t2, t3]) != tag {
        return None;
    }
    match result {
        0 => Some(Outcome::Passed {
            residue: le::u32([r0, r1, r2, r3]),
        }),
        1 => Some(Outcome::Failed),
        _ => None,
    }
}

#[must_use]
pub fn capacity(answer: &[u8; 8]) -> Option<(u64, u32)> {
    let [l0, l1, l2, l3, s0, s1, s2, s3] = *answer;
    let (last, size) = (be::u32([l0, l1, l2, l3]), be::u32([s0, s1, s2, s3]));
    (last != u32::MAX && size.is_power_of_two() && (512..=4096).contains(&size))
        .then(|| (u64::from(last) + 1, size))
}

/// SCSI READ CAPACITY (10), whose answer [`capacity`] reads.
pub const READ_CAPACITY: [u8; 10] = [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// SCSI SYNCHRONIZE CACHE (10) for the whole medium.
pub const SYNCHRONIZE_CACHE: [u8; 10] = [0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// The bytes of fixed-format SCSI sense data that [`REQUEST_SENSE`] asks for.
pub const SENSE: usize = 18;
/// REQUEST SENSE for the 18 bytes of fixed-format sense data, which also
/// clears the condition a stick reported, such as a unit attention.
pub const REQUEST_SENSE: [u8; 6] = [0x03, 0, 0, 0, 18, 0];

/// Whether `sense`, asked for once a device failed a command, says that it
/// does not take the command, or gives no reason at all: its key is ILLEGAL
/// REQUEST or NO SENSE. Any other means that something went wrong.
#[must_use]
pub const fn refuses(sense: &[u8; SENSE]) -> bool {
    let [_, _, key, ..] = *sense;
    matches!(key & 0xf, 0 | 5)
}

/// SCSI READ (10) of `count` blocks from `block`.
#[must_use]
pub fn read_command(block: u32, count: u16) -> [u8; 10] {
    block_command(0x28, block, count)
}

/// SCSI WRITE (10) of `count` blocks at `block`.
#[must_use]
pub fn write_command(block: u32, count: u16) -> [u8; 10] {
    block_command(0x2a, block, count)
}

fn block_command(operation: u8, block: u32, count: u16) -> [u8; 10] {
    let [a, b, c, d] = block.to_be_bytes();
    let [high, low] = count.to_be_bytes();
    [operation, 0, a, b, c, d, 0, high, low, 0]
}

/// A hub's ports (at most [`MAX_HUB_PORTS`]), the time its ports take to
/// power on (in 2 ms units) and its transaction translator's think time
/// (bits 6:5 of its characteristics), from its USB 2.0 hub descriptor or
/// its USB 3 hub descriptor (`superspeed`), which has no translator. A
/// descriptor of the other kind is refused.
#[must_use]
pub fn hub_ports(descriptor: &[u8], superspeed: bool) -> Option<(u8, u8, u8)> {
    match (descriptor, superspeed) {
        (&[len, HUB_DESCRIPTOR, ports, characteristics, _, power, ..], false) if len >= 7 => {
            Some((ports.min(MAX_HUB_PORTS), power, characteristics >> 5 & 3))
        }
        (&[len, SUPERSPEED_HUB_DESCRIPTOR, ports, _, _, power, ..], true) if len >= 12 => {
            Some((ports.min(MAX_HUB_PORTS), power, 0))
        }
        _ => None,
    }
}

/// The largest packet a full-speed device's control endpoint takes, from the
/// first 8 bytes of its device descriptor: 8, 16, 32 or 64 bytes, the only
/// sizes USB 2.0 allows it.
#[must_use]
pub fn control_packet(head: &[u8; 8]) -> Option<u8> {
    let [.., packet] = *head;
    matches!(packet, 8 | 16 | 32 | 64).then_some(packet)
}

#[must_use]
pub const fn port_speed(status: u16) -> u32 {
    if status & PORT_LOW_SPEED != 0 {
        2
    } else if status & PORT_HIGH_SPEED != 0 {
        3
    } else {
        1
    }
}

/// The class, subclass and protocol of the `index`th interface (from 0) in
/// a configuration's `descriptors`, counting only each interface's first
/// alternate setting, read within the total length they give and the bytes
/// there are.
#[must_use]
pub fn interface_class(descriptors: &[u8], index: usize) -> Option<[u8; 3]> {
    let total = Fields::new(descriptors).u16_le(2)?;
    let mut rest = descriptors.get(..usize::from(total).min(descriptors.len()))?;
    let mut seen = 0_usize;
    while let [len, kind, ..] = *rest {
        let len = usize::from(len);
        let (descriptor, next) = rest.split_at_checked(len).filter(|_| len >= 2)?;
        if let (INTERFACE, [_, _, _, 0, _, class, subclass, protocol, ..]) = (kind, descriptor) {
            if seen == index {
                return Some([*class, *subclass, *protocol]);
            }
            seen = seen.saturating_add(1);
        }
        rest = next;
    }
    None
}

/// The name of an xHCI port speed (xHCI specification, default Protocol
/// Speed ID mapping), as a report gives it.
#[must_use]
pub const fn speed_name(speed: u32) -> &'static str {
    match speed {
        1 => "full",
        2 => "low",
        3 => "high",
        4 => "super",
        5 => "super-plus",
        _ => "other",
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
