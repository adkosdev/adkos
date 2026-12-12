//! [`MAX_TABLE`], private, and [`MAX_NAME`] driven to the limit, ten times
//! over it and to absurd values. The SMBIOS tables come from firmware
//! memory, so the length the entry point claims and the strings are
//! whatever the firmware wrote.

extern crate std;

use core::cell::Cell;
use std::vec::Vec;

use super::{ENTRY_64, HEADER, MAX_NAME, MAX_TABLE, SYSTEM, name};
use crate::PhysicalMemory;

const ENTRY: u64 = 0xf_0000;
const TABLE: u64 = 0x100_0000;
/// The length of a 64-bit entry point, where it says so, where it gives the
/// table's length and address, and its checksum byte.
const ENTRY_LEN: u8 = 24;
const ENTRY_LEN_AT: usize = 6;
const TABLE_LEN_AT: usize = 12;
const TABLE_AT: usize = 16;
const CHECKSUM_AT: usize = 7;
/// A structure type no name is read from.
const OTHER: u8 = 200;

/// Firmware memory that remembers the longest read asked of it.
struct Memory {
    regions: Vec<(u64, Vec<u8>)>,
    longest: Cell<usize>,
}

impl PhysicalMemory for Memory {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        self.longest.set(self.longest.get().max(len));
        self.regions.iter().find_map(|(start, bytes)| {
            let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
            bytes.get(offset..offset.checked_add(len)?)
        })
    }
}

/// A 64-bit entry point naming a table of `claimed` bytes at `address`.
fn entry_point(claimed: u32, address: u64) -> Vec<u8> {
    let mut entry = std::vec![0; usize::from(ENTRY_LEN)];
    entry[..ENTRY_64.len()].copy_from_slice(ENTRY_64);
    entry[ENTRY_LEN_AT] = ENTRY_LEN;
    entry[TABLE_LEN_AT..TABLE_LEN_AT + 4].copy_from_slice(&claimed.to_le_bytes());
    entry[TABLE_AT..TABLE_AT + 8].copy_from_slice(&address.to_le_bytes());
    let sum = entry.iter().fold(0_u8, |sum, &byte| sum.wrapping_add(byte));
    entry[CHECKSUM_AT] = 0_u8.wrapping_sub(sum);
    entry
}

/// Memory holding `table` at [`TABLE`], whose entry point claims `claimed`
/// bytes at `address`.
fn machine(table: Vec<u8>, claimed: u32, address: u64) -> Memory {
    Memory {
        regions: std::vec![(ENTRY, entry_point(claimed, address)), (TABLE, table)],
        longest: Cell::new(0),
    }
}

/// A structure of `kind` whose name fields give string numbers `fields`,
/// with `strings`.
fn structure(kind: u8, fields: [u8; 3], strings: &[&[u8]]) -> Vec<u8> {
    let mut bytes = std::vec![kind, u8::try_from(HEADER + 4).unwrap(), 0, 0];
    bytes.extend_from_slice(&fields);
    bytes.push(0);
    for text in strings {
        bytes.extend_from_slice(text);
        bytes.push(0);
    }
    bytes.push(0);
    bytes
}

/// The System Information structure of a machine named `a b c`.
fn named() -> Vec<u8> {
    structure(SYSTEM, [1, 2, 3], &[b"a", b"b", b"c"])
}

/// A table of `len` bytes that ends with [`named`], after a structure of
/// another kind whose one string fills the rest.
fn ending_with_name(len: usize) -> Vec<u8> {
    let system = named();
    let mut table = std::vec![OTHER, u8::try_from(HEADER).unwrap(), 0, 0];
    let filler = len.saturating_sub(system.len()).saturating_sub(HEADER + 2);
    table.resize(HEADER.saturating_add(filler), b'x');
    table.extend_from_slice(&[0, 0]);
    table.extend(system);
    assert_eq!(table.len(), len);
    table
}

/// [`named`], then other bytes up to `len`.
fn starting_with_name(len: usize) -> Vec<u8> {
    let mut table = named();
    table.resize(len, 0xee);
    table
}

fn system_name(memory: &Memory) -> Option<Vec<u8>> {
    name(memory, ENTRY, SYSTEM).map(|name| name.as_bytes().to_vec())
}

#[test]
fn a_table_of_max_table_bytes_is_read_whole() {
    let claimed = u32::try_from(MAX_TABLE).unwrap();
    let memory = machine(ending_with_name(MAX_TABLE), claimed, TABLE);
    assert_eq!(system_name(&memory).as_deref(), Some(&b"a b c"[..]));
    assert_eq!(memory.longest.get(), MAX_TABLE);
}

#[test]
fn ten_times_max_table_bytes_are_read_only_to_the_limit() {
    let ten_times = MAX_TABLE * 10;
    let claimed = u32::try_from(ten_times).unwrap();
    let beyond = machine(ending_with_name(ten_times), claimed, TABLE);
    assert_eq!(system_name(&beyond), None);
    assert_eq!(beyond.longest.get(), MAX_TABLE);
    let within = machine(starting_with_name(ten_times), claimed, TABLE);
    assert_eq!(system_name(&within).as_deref(), Some(&b"a b c"[..]));
    assert_eq!(within.longest.get(), MAX_TABLE);
}

#[test]
fn a_table_claiming_u32_max_bytes_is_read_only_to_max_table() {
    let whole = machine(starting_with_name(MAX_TABLE), u32::MAX, TABLE);
    assert_eq!(system_name(&whole).as_deref(), Some(&b"a b c"[..]));
    assert_eq!(whole.longest.get(), MAX_TABLE);
    let short = machine(named(), u32::MAX, TABLE);
    assert_eq!(system_name(&short), None);
    assert_eq!(short.longest.get(), MAX_TABLE);
    let nowhere = machine(starting_with_name(MAX_TABLE), u32::MAX, u64::MAX);
    assert_eq!(system_name(&nowhere), None);
    let claimed = u32::try_from(MAX_TABLE).unwrap();
    let again = machine(starting_with_name(MAX_TABLE), claimed, TABLE);
    assert_eq!(system_name(&again).as_deref(), Some(&b"a b c"[..]));
}

#[test]
fn a_name_of_max_name_bytes_is_kept_whole() {
    let third = MAX_NAME / 3;
    let manufacturer = std::vec![b'm'; third];
    let product = std::vec![b'p'; third];
    let version = std::vec![b'v'; MAX_NAME - 2 * third - 2];
    let table = structure(SYSTEM, [1, 2, 3], &[&manufacturer, &product, &version]);
    let claimed = u32::try_from(table.len()).unwrap();
    let kept = system_name(&machine(table, claimed, TABLE)).unwrap();
    assert_eq!(kept.len(), MAX_NAME);
    assert_eq!(
        kept,
        [&manufacturer[..], b" ", &product, b" ", &version].concat()
    );
}

#[test]
fn a_name_of_ten_times_max_name_bytes_is_cut_at_the_limit() {
    let long = std::vec![b'n'; MAX_NAME * 10];
    let table = structure(SYSTEM, [1, 1, 1], &[&long]);
    let claimed = u32::try_from(table.len()).unwrap();
    let kept = system_name(&machine(table, claimed, TABLE)).unwrap();
    assert_eq!(kept, long[..MAX_NAME]);
}

#[test]
fn names_from_string_u8_max_of_u8_max_long_strings_are_cut_at_max_name() {
    let strings: Vec<Vec<u8>> = (1..=u8::MAX)
        .map(|number| {
            let letter = if number == u8::MAX { b'z' } else { b'a' };
            std::vec![letter; usize::from(u8::MAX)]
        })
        .collect();
    let strings: Vec<&[u8]> = strings.iter().map(Vec::as_slice).collect();
    let table = structure(SYSTEM, [u8::MAX; 3], &strings);
    assert!(table.len() <= MAX_TABLE);
    let claimed = u32::try_from(table.len()).unwrap();
    let kept = system_name(&machine(table, claimed, TABLE)).unwrap();
    assert_eq!(kept, std::vec![b'z'; MAX_NAME]);
    let named = machine(named(), u32::try_from(named().len()).unwrap(), TABLE);
    assert_eq!(system_name(&named).as_deref(), Some(&b"a b c"[..]));
}

/// A name cut at [`MAX_NAME`] right after a word keeps that word and no
/// dangling separator: the space before a word that does not fit is not a
/// byte of the name.
#[test]
fn a_name_cut_one_byte_short_of_max_name_does_not_end_in_a_space() {
    let manufacturer = std::vec![b'm'; MAX_NAME - 1];
    let table = structure(SYSTEM, [1, 2, 0], &[&manufacturer, b"p"]);
    let claimed = u32::try_from(table.len()).unwrap();
    let kept = system_name(&machine(table, claimed, TABLE)).unwrap();
    assert_eq!(kept, manufacturer);
}
