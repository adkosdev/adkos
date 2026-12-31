//! The machine's and the board's names from the SMBIOS tables, and whether
//! its memory corrects errors. A name is the
//! manufacturer, product and version of the System Information (type 1) and
//! Baseboard Information (type 2) structures. Serial numbers, asset tags and
//! UUIDs never appear in a name. SMBIOS is not ACPI, but it is a firmware
//! table read the same way, through [`PhysicalMemory`].
//!
//! Attack: `fuzz acpi_tables`

use adkos_bytes::Fields;

use super::PhysicalMemory;

const ENTRY_64: &[u8] = b"_SM3_";
const ENTRY_32: &[u8] = b"_SM_";
/// The System Information structure, which names the machine.
pub const SYSTEM: u8 = 1;
/// The Baseboard Information structure, which names the main board.
pub const BOARD: u8 = 2;
/// The Physical Memory Array structure: what the memory is for and how it
/// corrects errors.
const MEMORY_ARRAY: u8 = 16;
const ARRAY_USE: usize = 5;
const SYSTEM_MEMORY: u8 = 3;
const ARRAY_CORRECTION: usize = 6;
/// The Memory Device structure, one for each slot: the bits its module is
/// wide with those that correct errors, those it is wide without them, and
/// its size, 0 when the slot is empty.
const MEMORY_DEVICE: u8 = 17;
const DEVICE_ARRAY: usize = 4;
const TOTAL_WIDTH: usize = 8;
const DATA_WIDTH: usize = 10;
const MODULE_SIZE: usize = 12;
const UNKNOWN_WIDTH: u16 = 0xffff;
const END_OF_TABLE: u8 = 127;
const HEADER: usize = 4;
/// Where a structure's header gives its handle, by which others name it.
const HANDLE: usize = 2;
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
    let (formatted, strings) =
        structures(memory, entry)?.find(|(formatted, _)| formatted.first() == Some(&kind))?;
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

/// How the memory corrects errors, as the firmware tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorCorrection {
    /// What the first array of system memory says: `none`, `parity`,
    /// `single-bit`, `multi-bit`, `crc`, or `unknown`, also for a value the
    /// standard leaves open.
    pub array: &'static str,
    /// The memory modules in the slots of that array.
    pub modules: u16,
    /// Those of [`Self::modules`] that say they have bits beside the data,
    /// which can correct errors.
    pub wider: u16,
}

/// How the memory corrects errors, from the SMBIOS entry point at `entry`,
/// or `None` when the tables are missing or list no system memory. A table
/// that is cut or malformed counts up to there.
#[must_use]
pub fn error_correction(memory: &impl PhysicalMemory, entry: u64) -> Option<ErrorCorrection> {
    let of_kind = |kind| {
        let found = structures(memory, entry)?.map(|(formatted, _)| formatted);
        Some(found.filter(move |formatted| formatted.first() == Some(&kind)))
    };
    let array =
        of_kind(MEMORY_ARRAY)?.find(|array| array.get(ARRAY_USE) == Some(&SYSTEM_MEMORY))?;
    let word = |formatted, at| Fields::new(formatted).u16_le(at);
    let (mut modules, mut wider) = (0_u16, 0_u16);
    for device in of_kind(MEMORY_DEVICE)? {
        let in_array = word(device, DEVICE_ARRAY) == word(array, HANDLE);
        if in_array && word(device, MODULE_SIZE).is_some_and(|size| size != 0) {
            modules = modules.saturating_add(1);
            let more = is_wider(word(device, TOTAL_WIDTH), word(device, DATA_WIDTH));
            wider = wider.saturating_add(u16::from(more));
        }
    }
    let array = match *array.get(ARRAY_CORRECTION)? {
        3 => "none",
        4 => "parity",
        5 => "single-bit",
        6 => "multi-bit",
        7 => "crc",
        _ => "unknown",
    };
    Some(ErrorCorrection {
        array,
        modules,
        wider,
    })
}

/// Whether a module `total` bits wide has more than its `data` bits.
fn is_wider(total: Option<u16>, data: Option<u16>) -> bool {
    let known = |width: &u16| *width != UNKNOWN_WIDTH;
    total
        .filter(known)
        .zip(data.filter(known))
        .is_some_and(|(total, data)| total > data)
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
    let fields = Fields::new(point);
    let (len, address) = if point.starts_with(ENTRY_64) {
        (fields.u32_le(12)?, fields.u64_le(16)?)
    } else if point.starts_with(ENTRY_32) {
        (fields.u16_le(22)?.into(), fields.u32_le(24)?.into())
    } else {
        return None;
    };
    Some((address, usize::try_from(len).ok()?))
}

/// The formatted area and the string set of each structure of the table the
/// entry point at `entry` names, up to its end or the first malformed one.
fn structures(
    memory: &impl PhysicalMemory,
    entry: u64,
) -> Option<impl Iterator<Item = (&[u8], &[u8])>> {
    let (address, len) = table(memory, entry)?;
    let mut table = memory.read(address, len.min(MAX_TABLE))?;
    Some(core::iter::from_fn(move || {
        let (formatted, strings, rest) = structure(table)?;
        table = rest;
        Some((formatted, strings))
    }))
}

/// The formatted area and the string set of the structure at the start of
/// `table`, and what follows it.
fn structure(table: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let kind = *table.first()?;
    let len = usize::from(*table.get(1)?);
    if len < HEADER || kind == END_OF_TABLE {
        return None;
    }
    let (formatted, rest) = table.split_at_checked(len)?;
    let strings_end = rest.windows(2).position(|pair| pair == [0, 0])?;
    let (strings, rest) = rest.split_at_checked(strings_end)?;
    Some((formatted, strings, rest.get(2..)?))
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

    /// The structure of an array used for `used` that corrects as `correction` says.
    fn array(used: u8, correction: u8) -> Vec<u8> {
        structure(MEMORY_ARRAY, &[3, used, correction, 0, 0, 0, 0], &[])
    }

    /// The structure of a module of `size` MiB, `total` bits wide, `data` of them data.
    /// It is in the array of handle 0, which every structure here has.
    fn module(total: u16, data: u16, size: u16) -> Vec<u8> {
        module_of(0, total, data, size)
    }

    fn module_of(array: u16, total: u16, data: u16, size: u16) -> Vec<u8> {
        let words = [array, 0, total, data, size].map(u16::to_le_bytes);
        structure(MEMORY_DEVICE, &words.concat(), &[])
    }

    fn correction_of(structures: &[Vec<u8>]) -> Option<ErrorCorrection> {
        error_correction(&machine(structures.concat(), true), ENTRY)
    }

    #[test]
    fn counts_the_modules_that_can_correct_errors() {
        let found = correction_of(&[
            structure(SYSTEM, &[1, 2, 3, 4], &[b"Acme"]),
            array(4, 3),
            array(3, 6),
            array(3, 3),
            module(72, 64, 8192),
            module(64, 64, 8192),
            module(64, 64, 8192),
            module(72, 64, 0),
            module(0xffff, 64, 8192),
            module(72, 0xffff, 8192),
            module_of(1, 72, 64, 8192),
        ]);
        let expected = ErrorCorrection {
            array: "multi-bit",
            modules: 5,
            wider: 1,
        };
        assert_eq!(found, Some(expected));
    }

    #[test]
    fn names_each_correction_and_no_other() {
        let names = [
            (0, "unknown"),
            (1, "unknown"),
            (2, "unknown"),
            (3, "none"),
            (4, "parity"),
            (5, "single-bit"),
            (6, "multi-bit"),
            (7, "crc"),
            (u8::MAX, "unknown"),
        ];
        for (value, name) in names {
            let found = correction_of(&[array(3, value)]).map(|found| found.array);
            assert_eq!(found, Some(name), "{value}");
        }
    }

    #[test]
    fn tells_no_correction_without_an_array_of_system_memory() {
        assert_eq!(correction_of(&[module(72, 64, 8192)]), None);
        assert_eq!(correction_of(&[array(4, 6)]), None);
        let end = structure(END_OF_TABLE, &[], &[]);
        assert_eq!(correction_of(&[end, array(3, 6)]), None);
        assert_eq!(correction_of(&[structure(MEMORY_ARRAY, &[3], &[])]), None);
        let short = structure(MEMORY_DEVICE, &[0; 9], &[]);
        let found = correction_of(&[array(3, 3), short]).unwrap();
        assert_eq!((found.modules, found.wider), (0, 0));
    }
}
