//! How long the firmware took to start the loader, as the Firmware Performance Data Table (FPDT)
//! tells it. The table points at the Firmware Basic Boot Performance Table (FBPT), outside the
//! tables the root lists, whose basic boot record counts nanoseconds since the machine reset.
//! Both hold a list of records: a 16-bit type, the length in bytes and a revision, then its data.
//!
//! Attack: `fuzz acpi_tables`, `mutants libs/acpi/src/fpdt.rs`

use super::{Error, PhysicalMemory, body, find, read, read_array, u16_at, u32_at, u64_at};

/// In the FPDT: where the FBPT is.
pub(super) const BOOT_POINTER: u16 = 0;
const POINTER: usize = 8;
/// In the FBPT: when the firmware reached each step of the boot.
pub(super) const BASIC_BOOT: u16 = 2;
const LOADER_STARTED: usize = 24;
/// The FBPT's signature and its length in bytes. It has no checksum.
const BOOT_TABLE_HEADER: usize = 8;
/// How much of the FBPT is read, since firmware may log thousands of its own records after the
/// basic boot one.
pub(super) const MAX_BOOT_TABLE: usize = 4096;

/// The nanoseconds from the reset of the machine to the start of the loader, or `None` when the
/// firmware does not tell them.
pub fn loader_started(memory: &impl PhysicalMemory, rsdp: u64) -> Result<Option<u64>, Error> {
    let Some((fpdt, _)) = find(memory, rsdp, *b"FPDT")? else {
        return Ok(None);
    };
    let Some(address) = value(body(fpdt), BOOT_POINTER, POINTER) else {
        return Ok(None);
    };
    let header = read_array::<BOOT_TABLE_HEADER>(memory, address)?;
    if !header.starts_with(b"FBPT") {
        return Err(Error::BadSignature(address));
    }
    let len = (u32_at(header, 4) as usize).min(MAX_BOOT_TABLE);
    let records = read(memory, address, len)?.get(BOOT_TABLE_HEADER..);
    Ok(records.and_then(|records| value(records, BASIC_BOOT, LOADER_STARTED)))
}

/// The number at `offset` of the first of `records` of type `kind`, or `None` without one, or
/// where it is 0 or past the record's end.
fn value(mut records: &[u8], kind: u16, offset: usize) -> Option<u64> {
    loop {
        let len = usize::from(*records.get(2)?);
        let (record, rest) = records.split_at_checked(len)?;
        if u16_at(record, 0)? == kind {
            return Some(u64_at(record, offset)).filter(|&value| value != 0);
        }
        records = rest;
    }
}
