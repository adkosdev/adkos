//! Takes every xHCI and EHCI controller from the firmware's USB legacy support right before the
//! loader blocks DMA, as Linux and Windows take them at boot. Firmware code in system management
//! mode (SMM) that still drives a USB keyboard would otherwise wait forever for DMA the IOMMU
//! refuses, and the machine would stop. The `xhci` driver takes its controller again when it
//! starts, which then finds it already the system's. A controller's registers are only read or
//! written where the firmware's memory map lists nothing and every bridge above it forwards, so a
//! device that declares its registers on memory, or one behind a PCI Express root port that
//! declares them on an IOMMU unit or behind another port, cannot make the loader write there.
//! What the bridges do not tell apart is in Known debt.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

#![expect(
    clippy::cast_possible_truncation,
    reason = "the loader runs on 64-bit CPUs, where addresses fit in usize"
)]

use adkos_bootinfo::unlisted_register;
use adkos_hid::xhci::capabilities::{extended_capabilities_offset, next_extended_offset};
use adkos_pci::registers::{
    Bar, capability_id, class, ehci_capability, multifunction, next_capability,
};
use adkos_pci::{Placement, Space};

use crate::arch;
use crate::pci::Config;
use crate::uefi::{MemoryMap, MemoryType, PAGE};

const COMMAND: u8 = 0x04;
const CLASS: u8 = 0x08;
const HEADER_TYPE: u8 = 0x0c;
const BAR: u8 = 0x10;
const ABSENT: u32 = 0xffff;
const MEMORY_SPACE: u32 = 1 << 1;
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
pub fn take_from_firmware(map: &MemoryMap, pci: &Config) {
    for source in (0..=u16::MAX).filter(|&source| present(pci, source)) {
        let class = class(pci.read(source, CLASS));
        if class != XHCI && class != EHCI {
            continue;
        }
        let Some(base) = first_memory_bar(pci, source) else {
            continue;
        };
        let limit = arch::physical_limit();
        let registers = Registers {
            base,
            map,
            limit,
            pci,
            source,
        };
        if class == XHCI {
            take_xhci(&registers);
        } else {
            take_ehci(pci, source, &registers);
        }
    }
}

/// A controller's registers, as the device declares them, below the CPU's physical `limit`.
struct Registers<'a> {
    base: u64,
    map: &'a MemoryMap,
    limit: u64,
    pci: &'a Config,
    source: u16,
}

impl Registers<'_> {
    /// The address of the register at `offset`, unless it lies on a region the memory map lists
    /// as anything but device registers, such as memory, past the CPU's physical addresses or
    /// outside the windows of a bridge above the controller. Where no bridge on bus 0 leads to
    /// the controller, no window is checked: on another root bus, its root ports cannot be told
    /// from a forged bridge.
    fn at(&self, offset: u64) -> Option<u64> {
        let listed = self
            .map
            .descriptors()
            .filter(|descriptor| descriptor.kind != MemoryType::DeviceRegisters)
            .map(|descriptor| {
                let start = descriptor.start;
                start..start.saturating_add(descriptor.pages.saturating_mul(PAGE))
            });
        let address = unlisted_register(self.base, offset, listed, self.limit)?;
        let register = (Space::Memory, address, 4);
        let config = |source, offset| self.pci.read(source, offset);
        (adkos_pci::placement((self.source >> 8) as u8, register, config) != Placement::Outside)
            .then_some(address)
    }

    fn read(&self, offset: u64) -> Option<u32> {
        self.at(offset).map(read)
    }
}

fn present(pci: &Config, source: u16) -> bool {
    let first = source & !0x7;
    pci.read(source, 0) & 0xffff != ABSENT
        && (first == source || multifunction(pci.read(first, HEADER_TYPE)))
}

/// The address of a function's registers in its first memory BAR, if it decodes memory.
fn first_memory_bar(pci: &Config, source: u16) -> Option<u64> {
    let low = Bar(pci.read(source, BAR));
    if pci.read(source, COMMAND) & MEMORY_SPACE == 0 || low.is_io() {
        return None;
    }
    let high = if low.is_wide() {
        pci.read(source, BAR.saturating_add(4))
    } else {
        0
    };
    let base = low.memory(high);
    (base != 0).then_some(base)
}

/// The xHCI USB legacy support capability lies among the extended capabilities in the
/// controller's registers. A controller that does not answer, such as one in D3, reads as all
/// ones, and one with a refused register is left to the firmware.
fn take_xhci(registers: &Registers<'_>) {
    let Some(parameters) = registers
        .read(XHCI_PARAMETERS)
        .filter(|&value| value != u32::MAX)
    else {
        return;
    };
    let mut next = extended_capabilities_offset(parameters) as u64;
    let mut offset = 0_u64;
    for _ in 0..MAX_CAPABILITIES {
        if next == 0 {
            return;
        }
        offset = offset.saturating_add(next);
        let control = offset.saturating_add(4);
        let (Some(header), Some(control)) = (registers.at(offset), registers.at(control)) else {
            return;
        };
        let value = read(header);
        if capability_id(value) == LEGACY_SUPPORT {
            take(|| read(header), |value| write(header, value));
            write(control, read(control) & XHCI_SMI_KEPT | XHCI_SMI_EVENTS);
            return;
        }
        next = next_extended_offset(value) as u64;
    }
}

/// The EHCI USB legacy support capability lies in configuration space, at an offset the
/// controller's registers give.
fn take_ehci(pci: &Config, source: u16, registers: &Registers<'_>) {
    let Some(parameters) = registers.read(EHCI_PARAMETERS) else {
        return;
    };
    let mut at = ehci_capability(parameters);
    for _ in 0..MAX_CAPABILITIES {
        if !(EHCI_FIRST_CAPABILITY..=EHCI_LAST_CAPABILITY).contains(&at) {
            return;
        }
        let header = pci.read(source, at);
        if capability_id(header) == LEGACY_SUPPORT {
            take(
                || pci.read(source, at),
                |value| pci.write(source, at, value),
            );
            pci.write(source, at.saturating_add(4), 0);
            return;
        }
        at = next_capability(header);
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
    // SAFETY: callers pass a `Registers::at` address, on no memory and below the physical limit, which the firmware's tables map at its own address; one CPU runs.
    unsafe { core::ptr::with_exposed_provenance::<u32>(address as usize).read_volatile() }
}

fn write(address: u64, value: u32) {
    // SAFETY: as in `read`; only the legacy support registers are written.
    unsafe { core::ptr::with_exposed_provenance_mut::<u32>(address as usize).write_volatile(value) }
}
