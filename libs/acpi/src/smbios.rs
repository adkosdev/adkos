//! The machine's and the board's names from the SMBIOS tables: the
//! manufacturer, product and version of the System Information (type 1) and
//! Baseboard Information (type 2) structures. Serial numbers, asset tags and
//! UUIDs never appear in a name. SMBIOS is not ACPI, but it is a firmware
//! table read the same way, through [`PhysicalMemory`].
//!
//! Attack: pending LF-8, fuzz the firmware and disk tables

use super::PhysicalMemory;

const ENTRY_64: &[u8] = b"_SM3_";
const ENTRY_32: &[u8] = b"_SM_";
/// The System Information structure, which names the machine.
pub const SYSTEM: u8 = 1;
/// The Baseboard Information structure, which names the main board.
pub const BOARD: u8 = 2;
const END_OF_TABLE: u8 = 127;
const HEADER: usize = 4;
/// Manufacturer, product name and version: the string numbers at these
/// offsets of both structures.
const NAME_FIELDS: [usize; 3] = [4, 5, 6];
/// The serial number's string number, in both structures. A name field that
/// gives the same string number as a per-unit field is skipped.
const SERIAL: usize = 7;
/// The asset tag's string number, in the Baseboard Information structure.
const ASSET_TAG: usize = 8;
/// Tables larger than this are read only this far.
const MAX_TABLE: usize = 64 * 1024;
/// The longest name kept, in bytes.
pub const MAX_NAME: usize = 128;

/// The machine's name, `<manufacturer> <product> <version>`, in printable
/// ASCII (any other byte becomes `?`), at most [`MAX_NAME`] bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Name {
    bytes: [u8; MAX_NAME],
    len: usize,
}

impl Name {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes
            .get(..self.len)
            .unwrap_or_default()
            .trim_ascii_end()
    }

    fn push(&mut self, text: &[u8]) {
        let text = text.trim_ascii();
        if text.is_empty() {
            return;
        }
        let space = usize::from(self.len > 0);
        for &byte in b" ".iter().take(space).chain(text) {
            let Some(slot) = self.bytes.get_mut(self.len) else {
                return;
            };
            *slot = if byte.is_ascii_graphic() || byte == b' ' {
                byte
            } else {
                b'?'
            };
            self.len = self.len.saturating_add(1);
        }
    }
}

/// The name the first structure of type `kind` ([`SYSTEM`] or [`BOARD`])
/// gives, from the SMBIOS entry point at `entry`, or `None` when the tables
/// are missing, malformed or name nothing.
#[must_use]
pub fn name(memory: &impl PhysicalMemory, entry: u64, kind: u8) -> Option<Name> {
    let (address, len) = table(memory, entry)?;
    let table = memory.read(address, len.min(MAX_TABLE))?;
    let (formatted, strings) = structure(table, kind)?;
    let mut name = Name {
        bytes: [0; MAX_NAME],
        len: 0,
    };
    let private: &[usize] = if kind == BOARD {
        &[SERIAL, ASSET_TAG]
    } else {
        &[SERIAL]
    };
    let shared = |number: &u8| private.iter().any(|&at| formatted.get(at) == Some(number));
    for field in NAME_FIELDS {
        if let Some(text) = formatted
            .get(field)
            .filter(|number| !shared(number))
            .and_then(|&number| string(strings, number))
        {
            name.push(text);
        }
    }
    (name.len > 0).then_some(name)
}

/// The address and length of the structure table an entry point names, once
/// the entry point's anchor and checksum hold.
fn table(memory: &impl PhysicalMemory, entry: u64) -> Option<(u64, usize)> {
    let head = memory.read(entry, 7)?;
    let length_at = if head.starts_with(ENTRY_64) { 6 } else { 5 };
    let point = memory.read(entry, usize::from(*head.get(length_at)?))?;
    if point.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte)) != 0 {
        return None;
    }
    let field = |at: usize, len: usize| -> Option<u64> {
        let mut bytes = [0; 8];
        bytes
            .get_mut(..len)?
            .copy_from_slice(point.get(at..at.checked_add(len)?)?);
        Some(u64::from_le_bytes(bytes))
    };
    let (len, address) = if point.starts_with(ENTRY_64) {
        (field(12, 4)?, field(16, 8)?)
    } else if point.starts_with(ENTRY_32) {
        (field(22, 2)?, field(24, 4)?)
    } else {
        return None;
    };
    Some((address, usize::try_from(len).ok()?))
}

/// The formatted area and the string set of the first structure of type
/// `wanted` in `table`.
fn structure(mut table: &[u8], wanted: u8) -> Option<(&[u8], &[u8])> {
    loop {
        let kind = *table.first()?;
        let len = usize::from(*table.get(1)?);
        if len < HEADER || kind == END_OF_TABLE {
            return None;
        }
        let formatted = table.get(..len)?;
        let rest = table.get(len..)?;
        let strings_end = rest.windows(2).position(|pair| pair == [0, 0])?;
        let strings = rest.get(..strings_end)?;
        if kind == wanted {
            return Some((formatted, strings));
        }
        table = rest.get(strings_end.checked_add(2)?..)?;
    }
}

/// String `number` of a string set, counted from 1; 0 means none.
fn string(strings: &[u8], number: u8) -> Option<&[u8]> {
    let index = usize::from(number).checked_sub(1)?;
    strings.split(|&byte| byte == 0).nth(index)
}

#[cfg(test)]
mod limits_tests;

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    struct Memory(Vec<(u64, Vec<u8>)>);

    impl PhysicalMemory for Memory {
        fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
            self.0.iter().find_map(|(start, bytes)| {
                let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
                bytes.get(offset..offset.checked_add(len)?)
            })
        }
    }

    const ENTRY: u64 = 0xf_0000;
    const TABLE: u64 = 0x10_0000;

    fn structure(kind: u8, formatted: &[u8], strings: &[&[u8]]) -> Vec<u8> {
        let mut bytes = std::vec![
            kind,
            u8::try_from(HEADER.checked_add(formatted.len()).unwrap()).unwrap(),
            0,
            0
        ];
        bytes.extend_from_slice(formatted);
        for text in strings {
            bytes.extend_from_slice(text);
            bytes.push(0);
        }
        if strings.is_empty() {
            bytes.push(0);
        }
        bytes.push(0);
        bytes
    }

    fn machine(table: Vec<u8>, entry_64: bool) -> Memory {
        let mut entry = std::vec![0; 32];
        let len = u32::try_from(table.len()).unwrap();
        if entry_64 {
            entry[..5].copy_from_slice(ENTRY_64);
            entry[6] = 24;
            entry[12..16].copy_from_slice(&len.to_le_bytes());
            entry[16..24].copy_from_slice(&TABLE.to_le_bytes());
        } else {
            entry[..4].copy_from_slice(ENTRY_32);
            entry[5] = 31;
            entry[22..24].copy_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
            entry[24..28].copy_from_slice(&u32::try_from(TABLE).unwrap().to_le_bytes());
        }
        let sum = entry.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
        entry[7] = 0_u8.wrapping_sub(sum);
        Memory(std::vec![(ENTRY, entry), (TABLE, table)])
    }

    fn name_of(memory: &Memory) -> Option<Vec<u8>> {
        name(memory, ENTRY, SYSTEM).map(|name| name.as_bytes().to_vec())
    }

    #[test]
    fn names_the_machine_from_either_entry_point() {
        let mut table = structure(0, &[1, 2], &[b"bios vendor", b"1.0"]);
        table.extend(structure(
            SYSTEM,
            &[1, 2, 3, 4],
            &[b"LENOVO ", b"20W0", b"ThinkPad T14", b"SERIAL123"],
        ));
        table.extend(structure(
            BOARD,
            &[1, 2, 3, 4],
            &[b"LENOVO", b"20W0", b"SDK0", b"BSN9"],
        ));
        table.extend(structure(END_OF_TABLE, &[], &[]));
        for entry_64 in [true, false] {
            assert_eq!(
                name_of(&machine(table.clone(), entry_64)).as_deref(),
                Some(&b"LENOVO 20W0 ThinkPad T14"[..])
            );
        }
        let board = name(&machine(table, true), ENTRY, BOARD).unwrap();
        assert_eq!(board.as_bytes(), b"LENOVO 20W0 SDK0");
    }

    #[test]
    fn skips_missing_strings_and_masks_odd_bytes() {
        let table = structure(SYSTEM, &[0, 1, 2, 0], &[b"Box\x07\xff", b"  "]);
        assert_eq!(
            name_of(&machine(table, true)).as_deref(),
            Some(&b"Box??"[..])
        );
        let long = [b'x'; 300];
        let table = structure(SYSTEM, &[1, 1, 1, 0], &[&long]);
        assert_eq!(
            name_of(&machine(table, true)).map(|name| name.len()),
            Some(MAX_NAME)
        );
    }

    #[test]
    fn never_names_the_serial_or_asset_tag_strings() {
        let table = structure(SYSTEM, &[1, 2, 3, 3], &[b"Acme", b"Box", b"SERIAL123"]);
        assert_eq!(
            name_of(&machine(table, true)).as_deref(),
            Some(&b"Acme Box"[..])
        );
        let table = structure(BOARD, &[1, 2, 3, 0, 3], &[b"Acme", b"Board", b"TAG9"]);
        let board = name(&machine(table, true), ENTRY, BOARD).unwrap();
        assert_eq!(board.as_bytes(), b"Acme Board");
    }

    #[test]
    fn refuses_malformed_or_nameless_tables() {
        let nameless = structure(SYSTEM, &[0, 0, 0, 0], &[]);
        assert_eq!(name_of(&machine(nameless, true)), None);
        let short_header = std::vec![SYSTEM, 2, 0, 0, 0, 0];
        assert_eq!(name_of(&machine(short_header, true)), None);
        let unterminated = std::vec![SYSTEM, 8, 0, 0, 1, 0, 0, 0, b'a'];
        assert_eq!(name_of(&machine(unterminated, true)), None);
        let truncated = std::vec![SYSTEM, 30, 0, 0];
        assert_eq!(name_of(&machine(truncated, true)), None);
        let only_end = structure(END_OF_TABLE, &[], &[]);
        assert_eq!(name_of(&machine(only_end, false)), None);
        assert_eq!(
            name(&Memory(std::vec![(ENTRY, std::vec![0; 32])]), ENTRY, SYSTEM),
            None
        );
    }
}
