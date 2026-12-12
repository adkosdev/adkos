//! Takes every xHCI and EHCI controller from the firmware's USB legacy support right before the
//! loader blocks DMA, as Linux and Windows take them at boot. Firmware code in system management
//! mode (SMM) that still drives a USB keyboard would otherwise wait forever for DMA the IOMMU
//! refuses, and the machine would stop. The `xhci` driver takes its controller again when it
//! starts, which then finds it already the system's. A controller's registers are only read or
//! written where the firmware's memory map lists nothing, so a device that declares its registers
//! on memory cannot make the loader write there.

#![expect(
    clippy::cast_possible_truncation,
    reason = "the loader runs on x86_64, where addresses fit in usize"
)]

use core::ops::Range;

use adkos_bootinfo::overlaps;

use crate::uefi::{MemoryMap, PAGE};
use crate::x86_64;

const COMMAND: u8 = 0x04;
const CLASS: u8 = 0x08;
const HEADER_TYPE: u8 = 0x0c;
const BAR: u8 = 0x10;
const ABSENT: u32 = 0xffff;
const MULTIFUNCTION: u32 = 0x80 << 16;
const MEMORY_SPACE: u32 = 1 << 1;
const IO_BAR: u32 = 1;
const BAR_64: u32 = 0b100;
const XHCI: u32 = 0x0c_03_30;
const EHCI: u32 = 0x0c_03_20;
const XHCI_PARAMETERS: u64 = 0x10;
const EHCI_PARAMETERS: u64 = 0x08;
const LEGACY_SUPPORT: u32 = 1;
const FIRMWARE_OWNED: u32 = 1 << 16;
const SYSTEM_OWNED: u32 = 1 << 24;
/// The xHCI legacy control bits Linux keeps when it turns the firmware's SMIs off, and the SMI
/// events it clears by writing them back.
const XHCI_SMI_KEPT: u32 = 0x7 << 1 | 0xff << 5 | 0x7 << 17;
const XHCI_SMI_EVENTS: u32 = 0x7 << 29;
/// Reads of the ownership bit, about a second on real hardware, before the firmware's ownership
/// is cleared regardless, as Linux clears it.
const POLLS: u32 = 1_000_000;
const MAX_CAPABILITIES: usize = 64;
/// EHCI capabilities follow the standard header and need room for their control dword.
const EHCI_FIRST_CAPABILITY: u8 = 0x40;
const EHCI_LAST_CAPABILITY: u8 = 0xf8;

/// Takes every xHCI and EHCI controller on segment 0 whose registers the firmware left decoded.
pub fn take_from_firmware(map: &MemoryMap) {
    for source in (0..=u16::MAX).filter(|&source| present(source)) {
        let class = x86_64::pci_config(source, CLASS) >> 8;
        if class != XHCI && class != EHCI {
            continue;
        }
        let Some(base) = registers(source) else {
            continue;
        };
        let registers = Registers { base, map };
        if class == XHCI {
            take_xhci(&registers);
        } else {
            take_ehci(source, &registers);
        }
    }
}

/// A controller's registers, as the device declares them.
struct Registers<'a> {
    base: u64,
    map: &'a MemoryMap,
}

impl Registers<'_> {
    /// The register at `offset`, unless it lies on anything the memory map lists, such as memory.
    fn at(&self, offset: u64) -> Option<u64> {
        let address = self.base.checked_add(offset)?;
        let listed = self.map.descriptors().map(|descriptor| {
            let start = descriptor.start;
            start..start.saturating_add(descriptor.pages.saturating_mul(PAGE))
        });
        let register: Range<u64> = address..address.checked_add(4)?;
        (!overlaps(listed, &register)).then_some(address)
    }

    /// The value at `offset`, or all ones, as a controller that does not answer reads.
    fn read(&self, offset: u64) -> u32 {
        self.at(offset).map_or(u32::MAX, read)
    }

    fn write(&self, offset: u64, value: u32) {
        if let Some(address) = self.at(offset) {
            write(address, value);
        }
    }
}

fn present(source: u16) -> bool {
    let first = source & !0x7;
    x86_64::pci_config(source, 0) & 0xffff != ABSENT
        && (first == source || x86_64::pci_config(first, HEADER_TYPE) & MULTIFUNCTION != 0)
}

/// The address of a function's registers in its first memory BAR, if it decodes memory.
fn registers(source: u16) -> Option<u64> {
    let low = x86_64::pci_config(source, BAR);
    if x86_64::pci_config(source, COMMAND) & MEMORY_SPACE == 0 || low & IO_BAR != 0 {
        return None;
    }
    let high = if low & 0b110 == BAR_64 {
        x86_64::pci_config(source, BAR.saturating_add(4))
    } else {
        0
    };
    let base = u64::from(high) << 32 | u64::from(low & !0xf);
    (base != 0).then_some(base)
}

/// The xHCI USB legacy support capability lies among the extended capabilities in the
/// controller's registers.
fn take_xhci(registers: &Registers<'_>) {
    let parameters = registers.read(XHCI_PARAMETERS);
    // A controller that does not answer, such as one in D3, reads as all ones.
    if parameters == u32::MAX {
        return;
    }
    let mut next = u64::from(parameters >> 16) << 2;
    let mut at = 0_u64;
    for _ in 0..MAX_CAPABILITIES {
        if next == 0 {
            return;
        }
        at = at.saturating_add(next);
        let header = registers.read(at);
        if header & 0xff == LEGACY_SUPPORT {
            take(|| registers.read(at), |value| registers.write(at, value));
            let control = at.saturating_add(4);
            registers.write(
                control,
                registers.read(control) & XHCI_SMI_KEPT | XHCI_SMI_EVENTS,
            );
            return;
        }
        next = u64::from(header >> 8 & 0xff) << 2;
    }
}

/// The EHCI USB legacy support capability lies in configuration space, at an offset the
/// controller's registers give.
fn take_ehci(source: u16, registers: &Registers<'_>) {
    let mut at = (registers.read(EHCI_PARAMETERS) >> 8 & 0xfc) as u8;
    for _ in 0..MAX_CAPABILITIES {
        if !(EHCI_FIRST_CAPABILITY..=EHCI_LAST_CAPABILITY).contains(&at) {
            return;
        }
        let header = x86_64::pci_config(source, at);
        if header & 0xff == LEGACY_SUPPORT {
            take(
                || x86_64::pci_config(source, at),
                |value| x86_64::write_pci_config(source, at, value),
            );
            x86_64::write_pci_config(source, at.saturating_add(4), 0);
            return;
        }
        at = (header >> 8 & 0xfc) as u8;
    }
}

/// Asks the firmware to give up the controller and waits until it does, or clears its ownership
/// when it does not answer.
fn take(mut read: impl FnMut() -> u32, mut write: impl FnMut(u32)) {
    write(read() | SYSTEM_OWNED);
    if !(0..POLLS).any(|_| read() & FIRMWARE_OWNED == 0) {
        write(read() & !FIRMWARE_OWNED);
    }
}

fn read(address: u64) -> u32 {
    // SAFETY: the firmware's tables map device registers at their own address; one CPU runs.
    unsafe { core::ptr::with_exposed_provenance::<u32>(address as usize).read_volatile() }
}

fn write(address: u64, value: u32) {
    // SAFETY: as in `read`; only the legacy support registers are written.
    unsafe { core::ptr::with_exposed_provenance_mut::<u32>(address as usize).write_volatile(value) }
}
