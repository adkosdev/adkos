//! [`MAX_IO_APICS`] driven to the limit, ten times over it and to absurd
//! values. The MADT comes from firmware memory, so how many I/O APICs it
//! lists and how long it says it is are whatever the firmware wrote.

use std::collections::BTreeMap;

use adkos_acpi::{Error, IoApic, MAX_IO_APICS, PhysicalMemory, Topology, topology};

const RSDP: u64 = 0xe_0000;
const XSDT: u64 = 0x10_0000;
const MADT: u64 = 0x20_0000;
/// The bytes of a system description table's header (ACPI specification,
/// "System Description Table Header").
const HEADER: usize = 36;
/// Where a table's length and checksum lie in its header.
const LENGTH_AT: usize = 4;
const CHECKSUM_AT: usize = 9;
/// The bytes of an ACPI 2.0 root system description pointer.
const RSDP_LEN: usize = 36;
/// MADT entry types and the length of an I/O APIC entry.
const LOCAL_APIC: u8 = 0;
const IO_APIC: u8 = 1;
const IO_APIC_LEN: u8 = 12;

#[derive(Default)]
struct Memory(BTreeMap<u64, Vec<u8>>);

impl PhysicalMemory for Memory {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        let (start, bytes) = self.0.range(..=address).next_back()?;
        let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
        bytes.get(offset..offset.checked_add(len)?)
    }
}

/// Sets the byte at `at` so that all of `bytes` sums to zero.
fn checksum(bytes: &mut [u8], at: usize) {
    if let Some(byte) = bytes.get_mut(at) {
        *byte = 0;
    }
    let sum = bytes.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
    if let Some(byte) = bytes.get_mut(at) {
        *byte = 0_u8.wrapping_sub(sum);
    }
}

fn sdt(signature: [u8; 4], body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(HEADER.saturating_add(body.len())).unwrap_or(u32::MAX);
    let mut table = Vec::from(signature);
    table.extend_from_slice(&len.to_le_bytes());
    table.resize(HEADER, 0);
    table.extend_from_slice(body);
    checksum(&mut table, CHECKSUM_AT);
    table
}

fn rsdp() -> Vec<u8> {
    let mut pointer = Vec::from(*b"RSD PTR ");
    pointer.resize(15, 0);
    pointer.push(2);
    pointer.resize(24, 0);
    pointer.extend_from_slice(&XSDT.to_le_bytes());
    pointer.resize(RSDP_LEN, 0);
    if let Some(first) = pointer.get_mut(..20) {
        checksum(first, 8);
    }
    checksum(&mut pointer, 32);
    pointer
}

/// A MADT listing `io_apics` I/O APICs, numbered from 0, then one enabled
/// processor.
fn madt(io_apics: usize) -> Vec<u8> {
    let mut body = Vec::from(0xfee0_0000_u32.to_le_bytes());
    body.extend_from_slice(&1_u32.to_le_bytes());
    for number in 0..io_apics {
        let [id, ..] = number.to_le_bytes();
        let base = u32::try_from(number).unwrap_or(u32::MAX).saturating_mul(24);
        body.extend_from_slice(&[IO_APIC, IO_APIC_LEN, id, 0]);
        body.extend_from_slice(&0xfec0_0000_u32.to_le_bytes());
        body.extend_from_slice(&base.to_le_bytes());
    }
    body.extend_from_slice(&[LOCAL_APIC, 8, 0, 0, 1, 0, 0, 0]);
    sdt(*b"APIC", &body)
}

fn machine(madt: Vec<u8>) -> Memory {
    let mut memory = Memory::default();
    memory.0.insert(RSDP, rsdp());
    memory.0.insert(XSDT, sdt(*b"XSDT", &MADT.to_le_bytes()));
    memory.0.insert(MADT, madt);
    memory
}

fn read(memory: &Memory) -> Result<Topology, Error> {
    topology(memory, RSDP, |_| {})
}

/// The I/O APIC [`madt`] lists as `number`.
fn io_apic(number: usize) -> Option<IoApic> {
    Some(IoApic {
        id: u8::try_from(number).ok()?,
        address: 0xfec0_0000,
        base: u32::try_from(number).ok()?.checked_mul(24)?,
    })
}

/// Whether `topology` kept the first [`MAX_IO_APICS`] I/O APICs of
/// [`madt`], counted `listed` and still read the processor after them.
fn kept_the_first(topology: &Topology, listed: usize) -> bool {
    let first: Vec<Option<IoApic>> = (0..MAX_IO_APICS).map(io_apic).collect();
    topology.controllers[..] == first[..]
        && usize::try_from(topology.io_apics).ok() == Some(listed)
        && topology.processors == 1
}

#[test]
fn max_io_apics_are_all_kept() {
    let topology = read(&machine(madt(MAX_IO_APICS))).unwrap();
    assert!(kept_the_first(&topology, MAX_IO_APICS));
}

#[test]
fn ten_times_max_io_apics_keep_the_first_and_count_them_all() {
    let ten_times = MAX_IO_APICS.saturating_mul(10);
    let topology = read(&machine(madt(ten_times))).unwrap();
    assert!(kept_the_first(&topology, ten_times));
    let topology = read(&machine(madt(MAX_IO_APICS))).unwrap();
    assert!(kept_the_first(&topology, MAX_IO_APICS));
}

#[test]
fn a_madt_claiming_u32_max_bytes_is_unreadable() {
    let mut claimed = madt(MAX_IO_APICS);
    if let Some(length) = claimed.get_mut(LENGTH_AT..LENGTH_AT.saturating_add(4)) {
        length.copy_from_slice(&u32::MAX.to_le_bytes());
    }
    checksum(&mut claimed, CHECKSUM_AT);
    assert_eq!(read(&machine(claimed)), Err(Error::Unreadable(MADT)));
    let topology = read(&machine(madt(MAX_IO_APICS))).unwrap();
    assert!(kept_the_first(&topology, MAX_IO_APICS));
}

#[test]
fn io_apic_entries_of_u8_max_bytes_are_counted_without_reading_past_them() {
    let mut body = Vec::from(0xfee0_0000_u32.to_le_bytes());
    body.extend_from_slice(&1_u32.to_le_bytes());
    let ten_times = MAX_IO_APICS.saturating_mul(10);
    for _ in 0..ten_times {
        let mut entry = vec![IO_APIC, u8::MAX];
        entry.resize(usize::from(u8::MAX), 0);
        body.extend_from_slice(&entry);
    }
    let topology = read(&machine(sdt(*b"APIC", &body))).unwrap();
    assert_eq!(usize::try_from(topology.io_apics).ok(), Some(ten_times));
    assert!(topology.controllers.iter().all(Option::is_some));
    body.extend_from_slice(&[IO_APIC, u8::MAX]);
    assert_eq!(
        read(&machine(sdt(*b"APIC", &body))),
        Err(Error::Truncated(MADT))
    );
}

#[test]
#[ignore = "long: runs in the nightly pass through `cargo xtask limits-long`"]
fn extreme_a_million_io_apics_keep_the_first_and_count_them_all() {
    let million = 1_000_000;
    assert!(million > MAX_IO_APICS);
    let topology = read(&machine(madt(million))).unwrap();
    assert!(kept_the_first(&topology, million));
}
