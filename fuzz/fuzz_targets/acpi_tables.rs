//! Hostile firmware tables: ACPI tables a buggy or malicious firmware hands
//! the kernel at boot, and its SMBIOS tables. Every reader the kernel uses
//! runs over them and must not panic and must end.
//!
//! The input lists up to eight tables. Each starts with a byte that picks its
//! signature, a byte of flags and a little-endian 16-bit length, then the
//! table's bytes. Flag bit 0 keeps the length field the fuzzer wrote instead
//! of the table's real length, and bit 1 keeps its checksum, so most tables
//! pass the header checks and reach the readers of their bodies. A valid
//! RSDP and XSDT point at them. Whatever bytes follow the last table are an
//! SMBIOS region, entry point first.
#![no_main]

use std::collections::BTreeMap;

use adkos_acpi::{PhysicalMemory, smbios};
use libfuzzer_sys::fuzz_target;

const RSDP: u64 = 0x1000;
const XSDT: u64 = 0x2000;
const FIRST_TABLE: u64 = 0x10000;
const TABLE_STRIDE: u64 = 0x10000;
const SMBIOS: u64 = 0x10_0000;
const MAX_TABLES: usize = 8;
const HEADER: usize = 36;
const LENGTH: usize = 4;
const CHECKSUM: usize = 9;
const KEEP_LENGTH: u8 = 1;
const KEEP_CHECKSUM: u8 = 2;
const SIGNATURES: [&[u8; 4]; 8] = [
    b"APIC", b"FACP", b"DMAR", b"IVRS", b"MCFG", b"TPM2", b"HPET", b"SSDT",
];

/// Physical memory made of separate regions, each read only inside itself.
struct Memory(BTreeMap<u64, Vec<u8>>);

impl PhysicalMemory for Memory {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        let (start, bytes) = self.0.range(..=address).next_back()?;
        let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
        bytes.get(offset..offset.checked_add(len)?)
    }
}

fn fix_checksum(bytes: &mut [u8], at: usize) {
    if let Some(slot) = bytes.get_mut(at) {
        *slot = 0;
    }
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    if let Some(slot) = bytes.get_mut(at) {
        *slot = 0u8.wrapping_sub(sum);
    }
}

/// An ACPI 2.0 RSDP pointing at `xsdt`, with both checksums right.
fn rsdp(xsdt: u64) -> Vec<u8> {
    let mut pointer = vec![0; 36];
    pointer[..8].copy_from_slice(b"RSD PTR ");
    pointer[15] = 2;
    pointer[20..24].copy_from_slice(&36u32.to_le_bytes());
    pointer[24..32].copy_from_slice(&xsdt.to_le_bytes());
    fix_checksum(&mut pointer[..20], 8);
    fix_checksum(&mut pointer, 32);
    pointer
}

/// A table with `signature` and `body` as its header and body.
fn table(signature: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; HEADER];
    bytes[..4].copy_from_slice(signature);
    bytes.extend_from_slice(body);
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    bytes[LENGTH..LENGTH + 4].copy_from_slice(&len.to_le_bytes());
    fix_checksum(&mut bytes, CHECKSUM);
    bytes
}

/// One fuzzed table: its signature is set, and its length and checksum are
/// made right unless the flags keep the fuzzer's.
fn fuzzed_table(selector: u8, flags: u8, bytes: &[u8]) -> Vec<u8> {
    let mut table = bytes.to_vec();
    if table.len() < HEADER {
        table.resize(HEADER, 0);
    }
    let signature = SIGNATURES[usize::from(selector) % SIGNATURES.len()];
    table[..4].copy_from_slice(signature);
    if flags & KEEP_LENGTH == 0 {
        let len = u32::try_from(table.len()).unwrap_or(u32::MAX);
        table[LENGTH..LENGTH + 4].copy_from_slice(&len.to_le_bytes());
    }
    if flags & KEEP_CHECKSUM == 0 {
        fix_checksum(&mut table, CHECKSUM);
    }
    table
}

/// The memory the input describes.
fn memory(data: &[u8]) -> Memory {
    let mut regions = BTreeMap::new();
    let mut rest = data;
    let mut tables = Vec::new();
    let count = rest
        .first()
        .map_or(0, |count| usize::from(*count) % (MAX_TABLES + 1));
    rest = rest.get(1..).unwrap_or_default();
    for index in 0..count {
        let [selector, flags, low, high, after @ ..] = rest else {
            break;
        };
        let len = usize::from(u16::from_le_bytes([*low, *high])).min(after.len());
        let (bytes, after) = after.split_at(len);
        let address = FIRST_TABLE + TABLE_STRIDE * index as u64;
        regions.insert(address, fuzzed_table(*selector, *flags, bytes));
        tables.push(address);
        rest = after;
    }
    let entries: Vec<u8> = tables
        .iter()
        .flat_map(|address| address.to_le_bytes())
        .collect();
    regions.insert(RSDP, rsdp(XSDT));
    regions.insert(XSDT, table(b"XSDT", &entries));
    regions.insert(SMBIOS, rest.to_vec());
    Memory(regions)
}

/// Runs every reader the kernel uses on the firmware's tables.
fn read_all(memory: &Memory) {
    let _ = adkos_acpi::topology(memory, RSDP, |_| {});
    let _ = adkos_acpi::pm_timer(memory, RSDP);
    let _ = adkos_acpi::chipset_ports(memory, RSDP);
    let _ =
        adkos_acpi::tpm_table(memory, RSDP).map(|table| table.and_then(|table| table.supported()));
    let _ = adkos_acpi::ecam(memory, RSDP, |_| {});
    let _ = adkos_acpi::other_pci_segment(memory, RSDP);
    let _ = adkos_acpi::pre_boot_dma_protection(memory, RSDP);
    let _ = adkos_acpi::remapping(memory, RSDP, |unit| {
        for scope in unit.scopes.flatten() {
            let _ = scope.source(|bridge| Some(bridge.to_le_bytes()[0]));
        }
    });
    let _ = adkos_acpi::reserved_regions(memory, RSDP, |region| {
        region.scopes.for_each(drop);
    });
    let _ = adkos_acpi::amd_remapping(memory, RSDP, |unit| unit.devices(|_, _| {}, |_, _| {}));
    let _ = smbios::name(memory, SMBIOS, smbios::SYSTEM);
    let _ = smbios::name(memory, SMBIOS, smbios::BOARD);
}

fuzz_target!(|data: &[u8]| read_all(&memory(data)));
