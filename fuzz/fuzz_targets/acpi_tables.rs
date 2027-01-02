//! Hostile firmware tables: ACPI tables a buggy or malicious firmware hands
//! the kernel at boot, and its SMBIOS tables. Every reader the loader and the
//! kernel use runs over them and must not panic and must end.
//!
//! The input lists up to eight tables. Each starts with a byte that picks its
//! signature, a byte of flags and a little-endian 16-bit length, then the
//! table's bytes. Flag bit 0 keeps the length field the fuzzer wrote instead
//! of the table's real length, and bit 1 keeps its checksum, so most tables
//! pass the header checks and reach the readers of their bodies. A valid
//! RSDP and root table point at them. A byte after the tables shapes the
//! root: bit 0 makes it an ACPI 1.0 RSDP and RSDT, bit 1 inserts one more
//! entry, an address the fuzzer chooses (into another table, the root itself
//! or nowhere), at a position it chooses, and bit 2 leaves a stray byte at
//! the end of the root's entries. Then come that entry's position and its
//! eight bytes, of which an RSDT keeps four. Whatever bytes follow are an
//! SMBIOS region, entry point first.
//!
//! Besides ending without a panic, the readers must agree with the kernel's
//! check for other PCI segments: when `other_pci_segment` finds none, every
//! ECAM region and IOMMU unit they give is on segment 0, as the kernel then
//! assumes. Reserved regions may name any segment, since the loader keeps
//! only those on segment 0. What the kernel then touches must stay inside
//! what it can reach: every PCI configuration dword it would read through
//! the ECAM regions it keeps lies inside those regions, above the first MiB,
//! below the physical window and outside memory; a console UART behind
//! ports ends within the 64 Ki ports; a UART's divisor is never 0 and its
//! interrupt line is a PC-AT one; and as many I/O APICs are kept as were
//! listed, up to the most that fit. The input's first bytes are also read
//! as a root bridge's resource descriptors.
#![no_main]

use std::collections::BTreeMap;

use adkos_acpi::registers::{LOW_MEMORY, overlap};
use adkos_acpi::spcr::{Uart, UartRegisters};
use adkos_acpi::{MAX_IO_APICS, PhysicalMemory, Scopes, SegmentZero, resources, smbios, spcr};
use adkos_bytes::le;
use libfuzzer_sys::fuzz_target;

const RSDP: u64 = 0x1000;
const ROOT: u32 = 0x2000;
const FIRST_TABLE: u64 = 0x10000;
const TABLE_STRIDE: u64 = 0x10000;
const SMBIOS: u64 = 0x10_0000;
const MAX_TABLES: usize = 8;
const HEADER: usize = 36;
const LENGTH: usize = 4;
const CHECKSUM: usize = 9;
const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";
const RSDP_V1_LEN: usize = 20;
const RSDP_V2_LEN: usize = 36;
const RSDP_CHECKSUM: usize = 8;
const RSDP_REVISION: usize = 15;
const RSDT_ADDRESS: usize = 16;
const RSDP_LENGTH: usize = 20;
const XSDT_ADDRESS: usize = 24;
const RSDP_EXTENDED_CHECKSUM: usize = 32;
const KEEP_LENGTH: u8 = 1;
const KEEP_CHECKSUM: u8 = 2;
const ACPI_1: u8 = 1;
const EXTRA_ENTRY: u8 = 2;
const STRAY_BYTE: u8 = 4;
const SIGNATURES: [&[u8; 4]; 11] = [
    b"APIC", b"FACP", b"DMAR", b"IVRS", b"MCFG", b"TPM2", b"HPET", b"SPCR", b"SSDT", b"FPDT",
    b"FBPT",
];
const PORTS: u32 = 0x1_0000;
const UART_REGISTERS: u64 = 8;
const PC_AT_LINES: u8 = 16;
/// The physical window the kernel reaches, and the memory a machine has,
/// for the ECAM regions it keeps.
const PHYSICAL_LIMIT: u64 = 1 << 40;
const MEMORY: [(u64, u64); 2] = [(0, 0x8000_0000), (0x1_0000_0000, 0x2_0000_0000)];
/// The first and last dword of a function's configuration space.
const DWORDS: [u16; 2] = [0, 0xffc];
const DWORD: u64 = 4;

/// Physical memory made of separate regions, each read only inside itself.
struct Memory(BTreeMap<u64, Vec<u8>>);

impl PhysicalMemory for Memory {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        let (start, bytes) = self.0.range(..=address).next_back()?;
        let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
        bytes.get(offset..offset.checked_add(len)?)
    }
}

/// Sets the byte at `at` so that all of `bytes` sums to 0.
fn fix_checksum(bytes: &mut [u8], at: usize) {
    bytes[at] = 0;
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    bytes[at] = 0u8.wrapping_sub(sum);
}

/// An RSDP pointing at the root table, with its checksums right: ACPI 1.0
/// with a 32-bit RSDT address, or 2.0 with a 64-bit XSDT address.
fn rsdp(acpi_1: bool) -> Vec<u8> {
    let mut pointer = vec![0; if acpi_1 { RSDP_V1_LEN } else { RSDP_V2_LEN }];
    pointer[..RSDP_SIGNATURE.len()].copy_from_slice(RSDP_SIGNATURE);
    if acpi_1 {
        pointer[RSDT_ADDRESS..RSDT_ADDRESS + 4].copy_from_slice(&ROOT.to_le_bytes());
        fix_checksum(&mut pointer, RSDP_CHECKSUM);
        return pointer;
    }
    pointer[RSDP_REVISION] = 2;
    let len = RSDP_V2_LEN as u32;
    pointer[RSDP_LENGTH..RSDP_LENGTH + 4].copy_from_slice(&len.to_le_bytes());
    pointer[XSDT_ADDRESS..XSDT_ADDRESS + 8].copy_from_slice(&u64::from(ROOT).to_le_bytes());
    fix_checksum(&mut pointer[..RSDP_V1_LEN], RSDP_CHECKSUM);
    fix_checksum(&mut pointer, RSDP_EXTENDED_CHECKSUM);
    pointer
}

/// The root table listing `tables`: an RSDT of 32-bit addresses, which
/// keeps the low half of each, or an XSDT of 64-bit ones, with a stray byte
/// after them if `stray`.
fn root(tables: &[u64], acpi_1: bool, stray: bool) -> Vec<u8> {
    let mut entries: Vec<u8> = if acpi_1 {
        tables
            .iter()
            .flat_map(|address| address.to_le_bytes()[..4].to_vec())
            .collect()
    } else {
        tables
            .iter()
            .flat_map(|address| address.to_le_bytes())
            .collect()
    };
    if stray {
        entries.push(0xff);
    }
    table(if acpi_1 { b"RSDT" } else { b"XSDT" }, &entries)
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

/// Splits off the first `len` bytes, or all of them if there are fewer.
fn take<'a>(rest: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (taken, after) = rest.split_at(len.min(rest.len()));
    *rest = after;
    taken
}

/// The memory the input describes.
fn memory(data: &[u8]) -> Memory {
    let mut regions = BTreeMap::new();
    let mut rest = data;
    let mut tables = Vec::new();
    let count = take(&mut rest, 1)
        .first()
        .map_or(0, |count| usize::from(*count) % (MAX_TABLES + 1));
    for address in (FIRST_TABLE..).step_by(TABLE_STRIDE as usize).take(count) {
        let [selector, flags, low, high] = *take(&mut rest, 4) else {
            break;
        };
        let bytes = take(&mut rest, usize::from(le::u16([low, high])));
        regions.insert(address, fuzzed_table(selector, flags, bytes));
        tables.push(address);
    }
    let shape = take(&mut rest, 1).first().copied().unwrap_or(0);
    let position = take(&mut rest, 1).first().copied().unwrap_or(0);
    let mut extra = [0; 8];
    let chosen = take(&mut rest, 8);
    extra[..chosen.len()].copy_from_slice(chosen);
    if shape & EXTRA_ENTRY != 0 {
        let at = usize::from(position) % (tables.len() + 1);
        tables.insert(at, le::u64(extra));
    }
    let acpi_1 = shape & ACPI_1 != 0;
    regions.insert(RSDP, rsdp(acpi_1));
    regions.insert(
        u64::from(ROOT),
        root(&tables, acpi_1, shape & STRAY_BYTE != 0),
    );
    regions.insert(SMBIOS, rest.to_vec());
    Memory(regions)
}

/// The topology keeps as many I/O APICs as the MADT lists, up to the most
/// that fit.
fn check_topology(memory: &Memory) {
    if let Ok(topology) = adkos_acpi::topology(memory, RSDP, |_| {}) {
        let kept = topology.controllers.iter().flatten().count() as u64;
        let fit = MAX_IO_APICS as u64;
        assert_eq!(kept, u64::from(topology.io_apics).min(fit));
    }
}

/// The FADT's timer and its reset register have a port; the times of the
/// firmware may be any.
fn check_fadt(memory: &Memory) {
    if let Ok(Some(timer)) = adkos_acpi::pm_timer(memory, RSDP) {
        assert_ne!(timer.port.number(), 0);
    }
    if let Ok(Some(reset)) = adkos_acpi::reset_register(memory, RSDP) {
        assert_ne!(reset.port.number(), 0);
    }
    let _ = adkos_acpi::keyboard_controller(memory, RSDP);
    let _ = adkos_acpi::fpdt::loader_started(memory, RSDP);
}

/// A console UART the kernel can drive: registers that do not wrap, ports
/// inside the port space, a divisor that is not 0 and a PC-AT line.
fn check_uart(memory: &Memory) {
    let Ok(Some(uart)) = spcr::console_uart(memory, RSDP) else {
        return;
    };
    if let UartRegisters::Ports(first) = uart.registers {
        let _ = adkos_acpi::uart_may_have_ports(memory, RSDP, (first, 8));
    }
    let Uart {
        registers,
        divisor,
        line,
    } = uart;
    match registers {
        UartRegisters::Ports(base) => {
            assert!(base != 0 && u64::from(base) + UART_REGISTERS <= u64::from(PORTS));
        }
        UartRegisters::Memory { address, stride } => {
            assert!(address != 0 && matches!(stride, 1 | 4));
            let end = address.checked_add(UART_REGISTERS * u64::from(stride));
            assert!(end.is_some(), "{uart:?}");
        }
    }
    assert_ne!(divisor, Some(0));
    assert!(line.is_none_or(|line| line < PC_AT_LINES));
}

/// Every configuration dword the kernel would read through the regions it
/// keeps, at the first and last device of every bus, lies inside a kept
/// region, above the first MiB, below the window and outside memory.
fn check_config_space(kept: SegmentZero) {
    let ranges: Vec<(u64, u64)> = kept.ranges().collect();
    for &(start, len) in &ranges {
        let end = start + len;
        assert!(
            start >= LOW_MEMORY && end <= PHYSICAL_LIMIT,
            "{start:#x}+{len:#x}"
        );
        assert!(MEMORY.iter().all(|&ram| !overlap((start, end), ram)));
    }
    for bus in 0..=u8::MAX {
        for source in [u16::from(bus) << 8, u16::from(bus) << 8 | 0xff] {
            for offset in DWORDS {
                let Some(at) = kept.config_address(source, offset) else {
                    continue;
                };
                assert!(
                    ranges
                        .iter()
                        .any(|&(start, len)| start <= at && at + DWORD <= start + len),
                    "{source:#x}:{offset:#x} at {at:#x} is outside {ranges:x?}"
                );
            }
        }
    }
}

/// Reads each device scope and follows its path through bridges, whose
/// secondary bus the fuzzer's own bytes give or leave unknown.
fn follow_scopes(scopes: Scopes<'_>, bridges: u8) {
    for scope in scopes.flatten() {
        let _ = scope.source(|bridge| {
            let secondary = bridge.to_le_bytes()[0] ^ bridges;
            (secondary & 1 == 0).then_some(secondary)
        });
    }
}

/// The PCI segments of every ECAM region and IOMMU unit, after following
/// every device scope, and the ECAM regions the kernel would keep.
fn pci_tables(memory: &Memory, bridges: u8) -> (Vec<u16>, SegmentZero) {
    let mut segments = Vec::new();
    let mut kept = SegmentZero::EMPTY;
    let _ = adkos_acpi::ecam(memory, RSDP, |region| {
        segments.push(region.segment);
        kept.add(region, PHYSICAL_LIMIT, MEMORY);
    });
    let _ = adkos_acpi::remapping(memory, RSDP, |unit| {
        segments.push(unit.segment);
        follow_scopes(unit.scopes, bridges);
    });
    let _ = adkos_acpi::reserved_regions(memory, RSDP, |region| {
        follow_scopes(region.scopes, bridges);
    });
    let _ = adkos_acpi::amd_remapping(memory, RSDP, |unit| {
        segments.push(unit.segment);
        unit.devices(
            |first, last| assert!(first <= last),
            |first, last, _| assert!(first <= last),
            |_, _| {},
        );
    });
    (segments, kept)
}

/// Runs every reader the loader and the kernel use on the firmware's tables.
fn read_all(data: &[u8]) {
    let memory = memory(data);
    let bridges = data.last().copied().unwrap_or(0);
    check_topology(&memory);
    check_fadt(&memory);
    check_uart(&memory);
    let _ = adkos_acpi::tpm_table(&memory, RSDP).map(|table| table.and_then(|t| t.supported()));
    let _ = adkos_acpi::pre_boot_dma_protection(&memory, RSDP);
    let (segments, kept) = pci_tables(&memory, bridges);
    if adkos_acpi::other_pci_segment(&memory, RSDP) == Ok(None) {
        assert!(segments.iter().all(|&segment| segment == 0));
    }
    check_config_space(kept);
    let _ = smbios::name(&memory, SMBIOS, smbios::SYSTEM);
    let _ = smbios::name(&memory, SMBIOS, smbios::BOARD);
    if let Some(found) = smbios::error_correction(&memory, SMBIOS) {
        assert!(found.wider <= found.modules);
    }
    let _ = resources::root_bus(|at| data.get(at..)?.first_chunk().copied());
}

fuzz_target!(|data: &[u8]| read_all(data));
