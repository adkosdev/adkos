//! Hostile firmware tables: ACPI tables a buggy or malicious firmware hands
//! the kernel at boot, and its SMBIOS tables. Every reader the kernel uses
//! runs over them and must not panic and must end.
//!
//! The input lists up to eight tables. Each starts with a byte that picks its
//! signature, a byte of flags and a little-endian 16-bit length, then the
//! table's bytes. Flag bit 0 keeps the length field the fuzzer wrote instead
//! of the table's real length, and bit 1 keeps its checksum, so most tables
//! pass the header checks and reach the readers of their bodies. A valid
//! RSDP and root table point at them. A byte after the tables shapes the
//! root: bit 0 makes it an ACPI 1.0 RSDP and RSDT, bit 1 adds the next four
//! bytes as one more entry, an address the fuzzer chooses (into another
//! table, the root itself or nowhere), and bit 2 leaves a stray byte at the
//! end of the root's entries. Whatever bytes follow are an SMBIOS region,
//! entry point first.
//!
//! Besides ending without a panic, the readers must agree with the kernel's
//! check for other PCI segments: when `other_pci_segment` finds none, every
//! ECAM region and IOMMU unit they give is on segment 0, as the kernel then
//! assumes. Reserved regions may name any segment, since the loader keeps
//! only those on segment 0.
#![no_main]

use std::collections::BTreeMap;

use adkos_acpi::{PhysicalMemory, smbios};
use libfuzzer_sys::fuzz_target;

const RSDP: u64 = 0x1000;
const ROOT: u64 = 0x2000;
const FIRST_TABLE: u64 = 0x10000;
const TABLE_STRIDE: u64 = 0x10000;
const SMBIOS: u64 = 0x10_0000;
const MAX_TABLES: usize = 8;
const HEADER: usize = 36;
const LENGTH: usize = 4;
const CHECKSUM: usize = 9;
const KEEP_LENGTH: u8 = 1;
const KEEP_CHECKSUM: u8 = 2;
const ACPI_1: u8 = 1;
const EXTRA_ENTRY: u8 = 2;
const STRAY_BYTE: u8 = 4;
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

/// An RSDP pointing at the root table at `root`, with its checksums right:
/// ACPI 1.0 with a 32-bit RSDT address, or 2.0 with a 64-bit XSDT address.
fn rsdp(root: u64, acpi_1: bool) -> Vec<u8> {
    let mut pointer = vec![0; if acpi_1 { 20 } else { 36 }];
    pointer[..8].copy_from_slice(b"RSD PTR ");
    if acpi_1 {
        let root = u32::try_from(root).unwrap_or(u32::MAX);
        pointer[16..20].copy_from_slice(&root.to_le_bytes());
        fix_checksum(&mut pointer, 8);
        return pointer;
    }
    pointer[15] = 2;
    pointer[20..24].copy_from_slice(&36u32.to_le_bytes());
    pointer[24..32].copy_from_slice(&root.to_le_bytes());
    fix_checksum(&mut pointer[..20], 8);
    fix_checksum(&mut pointer, 32);
    pointer
}

/// The root table listing `tables`, shaped by the input's root byte.
fn root(tables: &mut Vec<u64>, shape: u8, extra: Option<u64>) -> Vec<u8> {
    if let Some(extra) = extra.filter(|_| shape & EXTRA_ENTRY != 0) {
        tables.push(extra);
    }
    let mut entries: Vec<u8> = if shape & ACPI_1 != 0 {
        tables
            .iter()
            .flat_map(|address| u32::try_from(*address).unwrap_or(u32::MAX).to_le_bytes())
            .collect()
    } else {
        tables
            .iter()
            .flat_map(|address| address.to_le_bytes())
            .collect()
    };
    if shape & STRAY_BYTE != 0 {
        entries.push(0xff);
    }
    table(
        if shape & ACPI_1 != 0 {
            b"RSDT"
        } else {
            b"XSDT"
        },
        &entries,
    )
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
    let shape = rest.first().copied().unwrap_or(0);
    let extra = rest
        .get(1..5)
        .map(|bytes| u64::from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])));
    rest = rest.get(5..).unwrap_or_default();
    regions.insert(RSDP, rsdp(ROOT, shape & ACPI_1 != 0));
    regions.insert(ROOT, root(&mut tables, shape, extra));
    regions.insert(SMBIOS, rest.to_vec());
    Memory(regions)
}

/// Runs every reader the loader and the kernel use on the firmware's tables.
fn read_all(memory: &Memory) {
    let _ = adkos_acpi::topology(memory, RSDP, |_| {});
    let _ = adkos_acpi::pm_timer(memory, RSDP);
    let _ = adkos_acpi::chipset_ports(memory, RSDP);
    let _ =
        adkos_acpi::tpm_table(memory, RSDP).map(|table| table.and_then(|table| table.supported()));
    let _ = adkos_acpi::pre_boot_dma_protection(memory, RSDP);
    let mut segments = Vec::new();
    let _ = adkos_acpi::ecam(memory, RSDP, |region| segments.push(region.segment));
    let _ = adkos_acpi::remapping(memory, RSDP, |unit| {
        segments.push(unit.segment);
        drive(unit.scopes);
    });
    let _ = adkos_acpi::reserved_regions(memory, RSDP, |region| drive(region.scopes));
    let _ = adkos_acpi::amd_remapping(memory, RSDP, |unit| {
        segments.push(unit.segment);
        unit.devices(|first, last| assert!(first <= last), |_, _| {});
    });
    if adkos_acpi::other_pci_segment(memory, RSDP) == Ok(None) {
        assert!(segments.iter().all(|&segment| segment == 0));
    }
    let _ = smbios::name(memory, SMBIOS, smbios::SYSTEM);
    let _ = smbios::name(memory, SMBIOS, smbios::BOARD);
}

/// Reads every device scope and follows each path through bridges.
fn drive(scopes: adkos_acpi::Scopes<'_>) {
    for scope in scopes.flatten() {
        let _ = scope.source(|bridge| Some(bridge.to_le_bytes()[0]));
    }
}

fuzz_target!(|data: &[u8]| read_all(&memory(data)));
