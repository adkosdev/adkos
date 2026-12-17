//! Coverage: at least 350 code edges
//!
//! A hostile PCI configuration space: any number of functions, each dword with
//! any value and any writable bits, as a PCIe or Thunderbolt device chooses.
//! The kernel scans it, sizes every BAR, walks the MSI and MSI-X capabilities
//! and checks every range against the bridges above. It must not panic, must
//! end, must only write to the function it works on, and must only hand out
//! ranges and capability offsets that fit.
//!
//! Each 12-byte record sets one dword: bus, device, function, offset, then the
//! value and the mask of bits a write changes, both little-endian. A function
//! exists once a record names it; its other dwords read as zero. Functions no
//! record names read as all ones, as absent ones do.
#![no_main]

use std::collections::BTreeMap;

use adkos_kernel::pci::{self, Config, Space};
use adkos_kernel::process::Pci;
use libfuzzer_sys::fuzz_target;

const ENABLE: u32 = 1 << 31;
const CONFIG_SIZE: u16 = 0x100;
const FIRST_BAR: u8 = 0x10;
const LAST_BAR: u8 = 0x24;
const MSI_WIDE: u32 = 1 << 23;
/// More than any scan or bridge walk can read: 256 buses of 256 functions,
/// a few dwords each.
const MOST_READS: usize = 1 << 20;
/// Functions the per-function checks visit, so that a run stays fast.
const MOST_FUNCTIONS: usize = 8;

#[derive(Clone, Copy, Default)]
struct Dword {
    value: u32,
    writable: u32,
}

struct HostileConfig {
    functions: BTreeMap<u16, [Dword; 64]>,
    target: Option<u16>,
    reads: usize,
}

impl HostileConfig {
    fn new(data: &[u8]) -> Self {
        let mut functions = BTreeMap::new();
        for record in data.chunks_exact(12) {
            let source = u16::from(record[0]) << 8
                | u16::from(record[1] & 31) << 3
                | u16::from(record[2] & 7);
            let dwords = functions.entry(source).or_insert([Dword::default(); 64]);
            dwords[usize::from(record[3] / 4)] = Dword {
                value: u32::from_le_bytes([record[4], record[5], record[6], record[7]]),
                writable: u32::from_le_bytes([record[8], record[9], record[10], record[11]]),
            };
        }
        Self {
            functions,
            target: None,
            reads: 0,
        }
    }

    /// The function and dword index of `address`, which must be well formed.
    fn locate(address: u32) -> (u16, usize) {
        assert_eq!(address & (ENABLE | 0x7f00_0003), ENABLE, "{address:#x}");
        ((address >> 8) as u16, (address & 0xff) as usize / 4)
    }

    /// Runs `work` against `pci` only, with a fresh read budget.
    fn on<T>(&mut self, pci: Option<&Pci>, work: impl FnOnce(&mut Self) -> T) -> T {
        self.target = pci.map(source);
        self.reads = 0;
        work(self)
    }
}

impl Config for HostileConfig {
    fn pci_read(&mut self, address: u32) -> u32 {
        let (source, index) = Self::locate(address);
        self.reads += 1;
        assert!(self.reads <= MOST_READS, "the kernel does not stop reading");
        self.functions
            .get(&source)
            .map_or(u32::MAX, |dwords| dwords[index].value)
    }

    fn pci_write(&mut self, address: u32, value: u32) {
        let (source, index) = Self::locate(address);
        if let Some(target) = self.target {
            assert_eq!(source, target, "a write to another function");
        }
        if let Some(dwords) = self.functions.get_mut(&source) {
            let dword = &mut dwords[index];
            dword.value = dword.value & !dword.writable | value & dword.writable;
        }
    }
}

fn source(pci: &Pci) -> u16 {
    u16::from(pci.bus) << 8 | u16::from(pci.device) << 3 | u16::from(pci.function)
}

/// Whether a capability of `size` bytes at `at` lies past the standard
/// header and inside the function's 256 bytes.
fn fits(at: u8, size: u16) -> bool {
    at >= 0x40 && at % 4 == 0 && u16::from(at) + size <= CONFIG_SIZE
}

fn check_function(config: &mut HostileConfig, pci: &Pci) {
    let mut found = config.on(Some(pci), |config| pci::ranges(config, pci));
    if let Some((base, count)) = config.on(Some(pci), |config| pci::size_io(config, pci)) {
        assert!(base >= 0x1000 && count.is_power_of_two());
        assert!(u32::from(base) + u32::from(count) <= 0x1_0000);
        found.push((Space::Io, base.into(), count.into()));
    }
    for bar in (FIRST_BAR..=LAST_BAR).step_by(4) {
        if let Some((base, size)) =
            config.on(Some(pci), |config| pci::size_memory(config, pci, bar))
        {
            found.push((Space::Memory, base, size));
        }
    }
    for &(space, base, size) in &found {
        assert!(base != 0 && size.is_power_of_two());
        config.on(None, |config| {
            pci::inside_bridges(config, pci, (space, base, size))
        });
    }
    config.on(Some(pci), |config| {
        pci::is_xhci(config, pci);
        if let Some((at, _)) = pci::message_table(config, pci) {
            assert!(fits(at, 12));
            pci::start_message_interrupts(config, pci, at);
            pci::finish_message_interrupts(config, pci, at, true);
        }
        if let Some(at) = pci::message_capability(config, pci) {
            let header = config.functions[&source(pci)][usize::from(at / 4)].value;
            assert!(fits(at, if header & MSI_WIDE == 0 { 12 } else { 16 }));
            pci::enable_message(config, pci, at, 0xfee0_0000, 0x41);
        }
        pci::allow_dma(config, pci, true);
        pci::allow_dma(config, pci, false);
    });
}

fuzz_target!(|data: &[u8]| {
    let mut config = HostileConfig::new(data);
    let functions = config.on(None, |config| pci::enumerate(config, true));
    for pci in functions.iter().take(MOST_FUNCTIONS) {
        check_function(&mut config, pci);
    }
    config.on(None, |config| pci::stop_dma(config, true));
});
