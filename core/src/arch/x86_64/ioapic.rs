//! The I/O APICs, which carry the interrupts of ISA devices and of PCI
//! devices without message interrupts, and the chipset registers no device
//! may claim.
//!
//! Attack: pending LF-4, register fields in library functions tested over their
//! whole range

use alloc::vec::Vec;
use core::ptr::with_exposed_provenance_mut;
use core::sync::atomic::{AtomicBool, Ordering};

use adkos_acpi::io_apic::VERSION_REGISTER;
use adkos_acpi::{ISA_LINES, PhysicalMemory, Topology, event_timers};

use adkos_bootinfo::MemoryRegion;

use super::PAGE;
use crate::registers;
use crate::sync::SpinLock;

/// The top of the 32-bit space, which x86 chipsets keep for their own
/// registers: I/O APICs, HPET, TPM, local APICs and interrupt messages, and
/// the firmware's flash.
pub const CHIPSET: (u64, u64) = (0xfec0_0000, 0x140_0000);
/// The parts of [`CHIPSET`] that raise interrupts: where I/O APICs lie, those the firmware does not
/// list or the kernel leaves out among them, the four places a chipset can put its HPET, whose
/// comparators send any interrupt message, and where a write is an interrupt message.
const INTERRUPTS: [(u64, u64); 3] = [
    (0xfec0_0000, 0x10_0000),
    (0xfed0_0000, 0x4000),
    (0xfee0_0000, 0x10_0000),
];
/// Chipsets place I/O APICs at steps of 1 KiB, so the registers of one never cross a page.
const ALIGNMENT: u64 = 0x400;
const SELECT: usize = 0;
const WINDOW: usize = 4;
const LOW_ACTIVE: u32 = 1 << 13;
const LEVEL: u32 = 1 << 15;
const MASKED: u32 = 1 << 16;
/// The ISA lines routed so far, each to one owner until reboot.
static ROUTED: [AtomicBool; ISA_LINES] = [const { AtomicBool::new(false) }; ISA_LINES];

static ROUTING: SpinLock<Option<Topology>> = SpinLock::new(None);
/// The HPETs the firmware lists.
static TIMERS: SpinLock<Vec<u64>> = SpinLock::new(Vec::new());
/// Held while a redirection entry is written through an I/O APIC's select and window registers.
static REDIRECTIONS: SpinLock<()> = SpinLock::new(());

/// Keeps the I/O APICs and ISA routes the firmware lists for later routing. An I/O APIC whose
/// registers may not lie where the table says is left out, so nothing writes there and no line
/// it serves is routed.
pub fn keep_routing(mut topology: Topology, memory: &[MemoryRegion]) {
    for controller in &mut topology.controllers {
        *controller = controller.filter(|apic| {
            apic.address.is_multiple_of(ALIGNMENT)
                && registers::allowed(memory, apic.address, ALIGNMENT)
        });
    }
    *ROUTING.lock() = Some(topology);
}

/// Keeps where the HPETs the firmware lists are. The kernel uses none; it only keeps programs off
/// them.
pub fn keep_timers(firmware: &impl PhysicalMemory, rsdp: u64) {
    if let Ok(timers) = event_timers(firmware, rsdp) {
        *TIMERS.lock() = timers.collect();
    }
}

/// Every range where an access could raise an interrupt: [`INTERRUPTS`], and the
/// [`driven_interrupt_controllers`] and the HPETs, wherever else they lie.
pub fn interrupt_controllers() -> Vec<(u64, u64)> {
    let mut ranges = driven_interrupt_controllers();
    ranges.extend(INTERRUPTS);
    ranges.extend(
        TIMERS
            .lock()
            .iter()
            .map(|start| (start & !(PAGE - 1), PAGE)),
    );
    ranges
}

/// The registers of the local APIC and of the I/O APICs the kernel keeps.
pub fn driven_interrupt_controllers() -> Vec<(u64, u64)> {
    let mut ranges = Vec::from([(super::local_apic(), PAGE)]);
    if let Some(topology) = *ROUTING.lock() {
        let io_apics = topology.controllers.iter().flatten();
        ranges.extend(io_apics.map(|apic| (apic.address, PAGE)));
    }
    ranges
}

struct IoApic(*mut u32);

impl IoApic {
    fn read(&self, register: u32) -> u32 {
        // SAFETY: the pointer is a mapped, uncached I/O APIC register window; the select and window registers are 16 bytes apart.
        unsafe {
            self.0.add(SELECT).write_volatile(register);
            self.0.add(WINDOW).read_volatile()
        }
    }

    fn write(&self, register: u32, value: u32) {
        // SAFETY: as in `read`.
        unsafe {
            self.0.add(SELECT).write_volatile(register);
            self.0.add(WINDOW).write_volatile(value);
        }
    }
}

/// Routes ISA interrupt `line` to a vector `owner` waits on, through the I/O
/// APIC that serves it and the interrupt remapping table when there is one.
/// A line is routed once: a second call answers `None` and changes nothing.
pub fn route_legacy(line: u8, owner: u32) -> Option<u8> {
    let _registers = REDIRECTIONS.lock();
    let topology = (*ROUTING.lock())?;
    let route = *topology.isa.get(usize::from(line))?;
    let routed = ROUTED.get(usize::from(line))?;
    if routed.load(Ordering::Relaxed) {
        return None;
    }
    for controller in topology.controllers.iter().flatten() {
        let Some(window) = crate::map_register_page(controller.address) else {
            continue;
        };
        let apic = IoApic(with_exposed_provenance_mut(window.address() as usize));
        let Some(redirection) = controller.redirection(apic.read(VERSION_REGISTER), route.gsi)
        else {
            continue;
        };
        let vector = super::claim_vector(owner)?;
        let destination = (super::message_address() >> 12 & 0xff) as u32;
        let mut low = u32::from(vector);
        if route.low_active {
            low |= LOW_ACTIVE;
        }
        if route.level {
            low |= LEVEL;
        }
        let Some(entry) = super::iommu::io_apic_entry(controller.id, vector, route.level) else {
            super::interrupts::unclaim(vector);
            return None;
        };
        let high = if entry == 0 {
            destination << 24
        } else {
            (entry >> 32) as u32
        };
        apic.write(redirection, MASKED);
        apic.write(redirection.saturating_add(1), high);
        apic.write(redirection, low | entry as u32);
        routed.store(true, Ordering::Relaxed);
        return Some(vector);
    }
    None
}
