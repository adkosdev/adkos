//! The firmware's record of when it started the loader.

use super::*;
use crate::fpdt::{BASIC_BOOT, BOOT_POINTER, MAX_BOOT_TABLE, loader_started};

const FBPT: u64 = 0x20_0000;

fn record(kind: u16, data: &[u64]) -> Vec<u8> {
    let mut bytes = Vec::from(kind.to_le_bytes());
    bytes.extend([0, 1, 0, 0, 0, 0]);
    bytes.extend(data.iter().flat_map(|value| value.to_le_bytes()));
    bytes[2] = u8::try_from(bytes.len()).unwrap();
    bytes
}

fn boot_table(records: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::from(*b"FBPT\0\0\0\0");
    bytes.extend(records);
    let len = u32::try_from(bytes.len()).unwrap();
    bytes[4..8].copy_from_slice(&len.to_le_bytes());
    bytes
}

fn found(pointers: &[u8], boot_table: Vec<u8>) -> Result<Option<u64>, Error> {
    let mut memory = with_fadt(sdt(*b"FPDT", pointers));
    memory.0.insert(FBPT, boot_table);
    loader_started(&memory, RSDP)
}

#[test]
fn gives_the_time_the_basic_boot_record_has_for_the_loader() {
    let basic = record(BASIC_BOOT, &[5, 6, 7_000_000, 8, 9]);
    let other = record(0x1001, &[1]);
    let pointers = [record(1, &[1]), record(BOOT_POINTER, &[FBPT])].concat();
    let table = boot_table(&[other, basic].concat());
    assert_eq!(found(&pointers, table), Ok(Some(7_000_000)));
}

#[test]
fn a_boot_table_is_read_only_to_max_boot_table() {
    let pointers = record(BOOT_POINTER, &[FBPT]);
    let basic = record(BASIC_BOOT, &[5, 6, 7, 8, 9]);
    let after = |fillers: usize| {
        let filler = record(3, &[0]).repeat(fillers);
        boot_table(&[filler, basic.clone()].concat())
    };
    let last = (MAX_BOOT_TABLE - 8 - 48) / 16;
    assert_eq!(found(&pointers, after(last)), Ok(Some(7)));
    assert_eq!(found(&pointers, after(last + 1)), Ok(None));
    assert_eq!(found(&pointers, after(10 * MAX_BOOT_TABLE / 16)), Ok(None));
    let mut claims = boot_table(&basic);
    claims[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    let short = found(&pointers, claims.clone());
    assert_eq!(short, Err(Error::Unreadable(FBPT)));
    claims.resize(MAX_BOOT_TABLE, 0);
    assert_eq!(found(&pointers, claims), Ok(Some(7)));
}

#[test]
fn a_firmware_that_does_not_tell_the_time_gives_none() {
    let pointers = record(BOOT_POINTER, &[FBPT]);
    let zero = record(BASIC_BOOT, &[5, 6, 0, 8, 9]);
    let short = record(BASIC_BOOT, &[5, 6]);
    let mut cut = record(BASIC_BOOT, &[5, 6, 7, 8, 9]);
    cut.truncate(40);
    let mut empty = record(3, &[]);
    empty[2] = 0;
    for records in [zero, short, cut, empty, Vec::new()] {
        assert_eq!(found(&pointers, boot_table(&records)), Ok(None));
    }
    let mut headless = boot_table(&[]);
    headless[4..8].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(found(&pointers, headless), Ok(None));
    assert_eq!(found(&[], Vec::new()), Ok(None));
    let without = with_fadt(sdt(*b"SPCR", &[]));
    assert_eq!(loader_started(&without, RSDP), Ok(None));
}

#[test]
fn a_pointer_to_something_else_is_refused() {
    let pointers = record(BOOT_POINTER, &[FBPT]);
    let mut other = boot_table(&[]);
    other[0] = b'S';
    assert_eq!(found(&pointers, other), Err(Error::BadSignature(FBPT)));
    let outside = record(BOOT_POINTER, &[u64::MAX]);
    assert_eq!(
        found(&outside, Vec::new()),
        Err(Error::Unreadable(u64::MAX))
    );
}
