use alloc::vec::Vec;
use core::ops::RangeInclusive;

use adkos_bootinfo::{MemoryRegion, PAGE_SIZE};

use crate::process::Pci;

const ENABLE: u32 = 1 << 31;
const ID: u8 = 0x00;
const COMMAND: u8 = 0x04;
const CLASS: u8 = 0x08;
const HEADER: u8 = 0x0c;
const BAR0: u8 = 0x10;
const LAST_BAR: u8 = 0x24;
const EXPANSION_ROM: u8 = 0x30;
const ROM_ADDRESS: u32 = 0xffff_f800;
const ROM_ENABLE: u32 = 1;
const ABSENT: u16 = 0xffff;
const MULTIFUNCTION: u32 = 0x80 << 16;
const IO_SPACE: u32 = 1;
/// Ports below this belong to the chipset: PCI configuration, timers,
/// interrupt controllers, serial, PS/2 and ACPI.
const FIRST_DEVICE_PORT: u16 = 0x1000;
const BUS_MASTER: u32 = 1 << 2;
const MEMORY_SPACE: u32 = 1 << 1;
const CAPABILITIES: u32 = 1 << 20;
const CAPABILITY_POINTER: u8 = 0x34;
const MSIX: u32 = 0x11;
const MSI: u32 = 0x05;
const MSI_ENABLE: u32 = 1 << 16;
const MSI_WIDE: u32 = 1 << 23;
const MSI_MULTIPLE: u32 = 0b111 << 20;
const LEGACY_OFF: u32 = 1 << 10;
const MSIX_ENABLE: u32 = 1 << 31;
const FUNCTION_MASK: u32 = 1 << 30;
const MAX_CAPABILITIES: usize = 48;
const CONFIG_SIZE: u16 = 0x100;
const HEADER_LAYOUT: u32 = 0x7f << 16;
const BRIDGE_LAYOUT: u32 = 1 << 16;
const BUSES: u8 = 0x18;
const IO_WINDOW: u8 = 0x1c;
const MEMORY_WINDOW: u8 = 0x20;
const PREFETCH_WINDOW: u8 = 0x24;
const PREFETCH_BASE_HIGH: u8 = 0x28;
const PREFETCH_LIMIT_HIGH: u8 = 0x2c;
const WIDE_PREFETCH: u32 = 1;
const WIDE_IO: u64 = 1;
const IO_WINDOW_HIGH: u8 = 0x30;
const BRIDGE_CONTROL: u8 = 0x3c;
const ISA_ENABLE: u32 = 1 << 18;
const DISPLAY_CLASS: u16 = 0x03;
const IOMMU_CLASS: u16 = 0x0806;
const HOST_BRIDGE_CLASS: u16 = 0x0600;
pub const USB_CLASS: u16 = 0x0c03;
const XHCI_INTERFACE: u32 = 0x30;

/// Access to PCI configuration space: the dword at `address`, in the layout
/// of the configuration address port (enable bit, bus, device, function and
/// a dword-aligned offset below 256). A device answers reads as it likes, so
/// nothing read here is trusted.
pub trait Config {
    fn pci_read(&mut self, address: u32) -> u32;
    fn pci_write(&mut self, address: u32, value: u32);
}

const fn address(pci: &Pci, offset: u8) -> u32 {
    ENABLE
        | (pci.bus as u32) << 16
        | (pci.device as u32) << 11
        | (pci.function as u32) << 8
        | (offset & 0xfc) as u32
}

pub fn bus_master(
    pci: &Pci,
    on: bool,
    read: impl FnOnce(u32) -> u32,
    write: impl FnOnce(u32, u32),
) {
    let at = address(pci, COMMAND);
    let command = read(at) & 0xffff;
    write(
        at,
        if on {
            command | BUS_MASTER
        } else {
            command & !BUS_MASTER
        },
    );
}

/// Turns bus mastering on, or turns it off together with memory and I/O decoding, so that a
/// device refused DMA neither sends it nor answers the peer-to-peer writes of a device in its
/// group, which never reach the IOMMU.
pub fn allow_dma(platform: &mut impl Config, pci: &Pci, allowed: bool) {
    let command = read_command(platform, pci);
    let command = if allowed {
        command | BUS_MASTER
    } else {
        command & !(BUS_MASTER | MEMORY_SPACE | IO_SPACE)
    };
    write_command(platform, pci, command);
}

fn read(platform: &mut impl Config, pci: &Pci, offset: u8) -> u32 {
    platform.pci_read(address(pci, offset))
}

/// The command register, the low 16 bits of the dword at offset 4 (PCI Local
/// Bus Specification, "Command Register"): bit 0 I/O space, bit 1 memory
/// space, bit 2 bus master, bit 10 interrupt disable.
fn read_command(platform: &mut impl Config, pci: &Pci) -> u32 {
    read(platform, pci, COMMAND) & 0xffff
}

/// Writes the command register. The status register above it is written as
/// zero, which clears none of its write-one-to-clear bits.
fn write_command(platform: &mut impl Config, pci: &Pci, command: u32) {
    platform.pci_write(address(pci, COMMAND), command);
}

/// The low dword of a base address register (PCI Local Bus Specification,
/// "Base Address Registers"). Bit 0 is set for an I/O BAR, whose bits 31:2
/// hold the port. A memory BAR has its type in bits 2:1 (`10` for a 64-bit
/// BAR, whose high dword is the next register) and its address in bits 31:4.
#[derive(Debug, Clone, Copy)]
struct Bar(u32);

impl Bar {
    const fn is_io(self) -> bool {
        self.0 & 1 != 0
    }

    const fn port(self) -> u32 {
        self.0 & !0b11
    }

    const fn is_wide(self) -> bool {
        self.0 & 0b110 == 0b100
    }

    /// The memory address, with `high` the next register's value for a
    /// 64-bit BAR.
    fn memory(self, high: u32) -> u64 {
        u64::from(high) << 32 | u64::from(self.0 & !0xf)
    }
}

/// Lists every function on segment 0; with `past_gaps` also a multi-function
/// device's functions after a missing one.
pub fn enumerate(platform: &mut impl Config, past_gaps: bool) -> Vec<Pci> {
    let mut found = Vec::new();
    each_function(platform, past_gaps, |_, pci| found.push(pci));
    found
}

/// Whether `pci` is a USB controller with the xHCI programming interface,
/// rather than an EHCI, OHCI or UHCI one that no driver speaks.
pub fn is_xhci(platform: &mut impl Config, pci: &Pci) -> bool {
    pci.class == USB_CLASS && read(platform, pci, CLASS) >> 8 & 0xff == XHCI_INTERFACE
}

/// Turns bus mastering off on every PCI endpoint the firmware left it on, so that no device
/// reaches memory before the kernel isolates it for a driver, and returns how many it stopped.
/// It allocates nothing, so it runs before the kernel has memory. Bridges keep forwarding, since
/// their endpoints are stopped.
pub fn stop_dma(platform: &mut impl Config, framebuffer: bool) -> usize {
    let mut stopped = 0_usize;
    each_function(platform, true, |platform, pci| {
        let endpoint = read(platform, &pci, HEADER) & HEADER_LAYOUT == 0;
        let command = read_command(platform, &pci);
        if endpoint && command & BUS_MASTER != 0 && !keeps_dma(pci.class, framebuffer) {
            write_command(platform, &pci, command & !BUS_MASTER);
            stopped = stopped.saturating_add(1);
        }
    });
    stopped
}

/// Whether a function of `class` keeps the bus mastering the firmware left: the IOMMU, which
/// reads its own tables, a USB controller, for the `xhci` driver and the OHCI and UHCI controllers
/// the loader leaves to the firmware, and, while the boot `framebuffer` is shown, a display
/// controller, which may scan it out of memory.
const fn keeps_dma(class: u16, framebuffer: bool) -> bool {
    class == IOMMU_CLASS || class == USB_CLASS || framebuffer && is_display(class)
}

#[must_use]
pub const fn is_display(class: u16) -> bool {
    class >> 8 == DISPLAY_CLASS
}

/// Visits every function on segment 0. With `past_gaps` a multi-function device's functions
/// after a missing one are visited too; without it the scan stops at the gap, as drivers are
/// offered today.
fn each_function<P: Config>(platform: &mut P, past_gaps: bool, mut found: impl FnMut(&mut P, Pci)) {
    for bus in 0..=u8::MAX {
        each_function_on(platform, bus, past_gaps, &mut found);
    }
}

/// Visits every function on `bus`, as [`each_function`] does.
fn each_function_on<P: Config>(
    platform: &mut P,
    bus: u8,
    past_gaps: bool,
    found: &mut impl FnMut(&mut P, Pci),
) {
    for device in 0..32 {
        let mut functions = 1;
        let mut function = 0;
        while function < functions {
            let mut pci = Pci {
                bus,
                device,
                function,
                vendor: ABSENT,
                id: 0,
                class: 0,
            };
            function = function.saturating_add(1);
            let [vendor, id] = split(read(platform, &pci, ID));
            if vendor == ABSENT && past_gaps {
                continue;
            }
            if vendor == ABSENT {
                break;
            }
            if pci.function == 0 && read(platform, &pci, HEADER) & MULTIFUNCTION != 0 {
                functions = 8;
            }
            pci.vendor = vendor;
            pci.id = id;
            pci.class = split(read(platform, &pci, CLASS))[1];
            found(platform, pci);
        }
    }
}

/// Sizes BAR 0 as an I/O range with the device's I/O decoding off, and
/// leaves it off for [`decode_io`] to turn on once the range is claimed. A
/// range below port `0x1000`, past port `0xffff` or whose size is not
/// a power of two is refused, so a device cannot hand its driver the
/// chipset's ports.
pub fn size_io(platform: &mut impl Config, pci: &Pci) -> Option<(u16, u16)> {
    let bar = Bar(read(platform, pci, BAR0));
    if !bar.is_io() {
        return None;
    }
    let command = read_command(platform, pci);
    write_command(platform, pci, command & !IO_SPACE);
    platform.pci_write(address(pci, BAR0), u32::MAX);
    let mask = Bar(read(platform, pci, BAR0)).port();
    platform.pci_write(address(pci, BAR0), bar.0);
    let base = u16::try_from(bar.port()).ok()?;
    let count = u16::try_from(mask.wrapping_neg() & 0xffff)
        .ok()
        .filter(|count| count.is_power_of_two())?;
    (base >= FIRST_DEVICE_PORT && base.checked_add(count.saturating_sub(1)).is_some())
        .then_some((base, count))
}

/// Turns on the device's I/O decoding.
pub fn decode_io(platform: &mut impl Config, pci: &Pci) {
    let command = read_command(platform, pci);
    write_command(platform, pci, command | IO_SPACE);
}

/// Sizes memory BAR `bar`. The device's memory and I/O decoding stay off,
/// for [`decode_memory`] to turn on once the range is claimed; a BAR that is
/// not a memory BAR, or has no size that is a power of two, leaves the
/// command register as it was.
pub fn size_memory(platform: &mut impl Config, pci: &Pci, bar: u8) -> Option<(u64, u64)> {
    if Bar(read(platform, pci, bar)).is_io() || !(BAR0..=LAST_BAR).contains(&bar) {
        return None;
    }
    let command = read_command(platform, pci);
    write_command(platform, pci, command & !(MEMORY_SPACE | IO_SPACE));
    let sized = size_bar(platform, pci, bar)
        .0
        .filter(|sized| sized.0 == Space::Memory);
    if sized.is_none() {
        write_command(platform, pci, command);
    }
    sized.map(|(_, base, size)| (base, size))
}

/// The ranges every BAR and the expansion ROM of an endpoint decode, sized
/// with its decoding off and the command register restored afterwards;
/// nothing for a bridge, an IOMMU, whose registers the kernel reserves
/// itself, or a host bridge, which may stop forwarding to memory while its
/// decoding is off.
pub fn ranges(platform: &mut impl Config, pci: &Pci) -> Vec<(Space, u64, u64)> {
    let mut found = Vec::new();
    let skipped = [IOMMU_CLASS, HOST_BRIDGE_CLASS].contains(&pci.class);
    if read(platform, pci, HEADER) & HEADER_LAYOUT != 0 || skipped {
        return found;
    }
    let command = read_command(platform, pci);
    write_command(platform, pci, command & !(MEMORY_SPACE | IO_SPACE));
    let mut bar = BAR0;
    while bar <= LAST_BAR {
        let (sized, next) = size_bar(platform, pci, bar);
        found.extend(sized);
        bar = next;
    }
    found.extend(size_rom(platform, pci));
    write_command(platform, pci, command);
    found
}

/// The range the expansion ROM of an endpoint whose decoding is off decodes,
/// its BAR restored; none if turned off, as firmware may leave a stale base.
fn size_rom(platform: &mut impl Config, pci: &Pci) -> Option<(Space, u64, u64)> {
    let value = read(platform, pci, EXPANSION_ROM);
    platform.pci_write(address(pci, EXPANSION_ROM), u32::MAX);
    let mask = read(platform, pci, EXPANSION_ROM) & ROM_ADDRESS;
    platform.pci_write(address(pci, EXPANSION_ROM), value);
    let base = u64::from(value & ROM_ADDRESS);
    let size = u64::from(mask.wrapping_neg());
    let enabled = value & ROM_ENABLE != 0 && base != 0;
    (enabled && size.is_power_of_two()).then_some((Space::Memory, base, size))
}

/// Sizes BAR `bar` of a device whose decoding is off, restores its value,
/// and returns what it decodes, if anything, and the offset of the next BAR.
fn size_bar(platform: &mut impl Config, pci: &Pci, bar: u8) -> (Option<(Space, u64, u64)>, u8) {
    let mut size = |offset: u8| {
        let value = read(platform, pci, offset);
        platform.pci_write(address(pci, offset), u32::MAX);
        let mask = read(platform, pci, offset);
        platform.pci_write(address(pci, offset), value);
        (value, mask)
    };
    let (low, low_mask) = size(bar);
    let (low, low_mask) = (Bar(low), Bar(low_mask));
    if low.is_io() {
        let count = u64::from(low_mask.port().wrapping_neg() & 0xffff);
        let base = u64::from(low.port());
        let sized = (base != 0 && count.is_power_of_two()).then_some((Space::Io, base, count));
        return (sized, bar.saturating_add(4));
    }
    let wide = low.is_wide() && bar < LAST_BAR;
    let (high, high_mask) = if wide {
        size(bar.saturating_add(4))
    } else {
        (0, u32::MAX)
    };
    let base = low.memory(high);
    let size = low_mask.memory(high_mask).wrapping_neg();
    let sized = (base != 0 && size.is_power_of_two()).then_some((Space::Memory, base, size));
    (sized, bar.saturating_add(if wide { 8 } else { 4 }))
}

/// Turns on the device's memory decoding.
pub fn decode_memory(platform: &mut impl Config, pci: &Pci) {
    let command = read_command(platform, pci);
    write_command(platform, pci, command | MEMORY_SPACE);
}

/// The address space a BAR decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Space {
    Io,
    Memory,
}

/// Whether the `size` bytes at `base` in `space` lie inside the windows of
/// every bridge between bus 0 and the device, so that a device behind a
/// bridge cannot claim the chipset's ports or registers. The walk starts at
/// bus 0, so a bridge further down cannot lead it into another root port's
/// buses. A device on bus 0 is part of the chipset; one whose bus no bridge
/// leads to is refused.
pub fn inside_bridges(
    platform: &mut impl Config,
    pci: &Pci,
    (space, base, size): (Space, u64, u64),
) -> bool {
    let Some(last) = size.checked_sub(1).and_then(|span| base.checked_add(span)) else {
        return false;
    };
    let mut bus = 0;
    while bus != pci.bus {
        let Some((bridge, secondary)) = downstream(platform, bus, pci.bus) else {
            return false;
        };
        let inside = windows(platform, &bridge, space)
            .iter()
            .any(|&(start, limit)| start != 0 && start <= base && last <= limit);
        let isa_only =
            space == Space::Io && read(platform, &bridge, BRIDGE_CONTROL) & ISA_ENABLE != 0;
        if !inside || (isa_only && !isa_forwarded(base, last)) {
            return false;
        }
        bus = secondary;
    }
    true
}

/// The first bridge on `bus` whose buses include `target`, and its secondary
/// bus. Every function on `bus` is visited, past gaps too. The secondary bus
/// must lie above `bus`, so that walking down always ends.
fn downstream(platform: &mut impl Config, bus: u8, target: u8) -> Option<(Pci, u8)> {
    let mut found = None;
    each_function_on(platform, bus, true, &mut |platform, bridge| {
        let [_, secondary, subordinate, _] = read(platform, &bridge, BUSES).to_le_bytes();
        let leads = read(platform, &bridge, HEADER) & HEADER_LAYOUT == BRIDGE_LAYOUT
            && bus < secondary
            && (secondary..=subordinate).contains(&target);
        found = found.or(leads.then_some((bridge, secondary)));
    });
    found
}

/// Whether ports `base..=last` lie in the first 256 ports of one 1 KiB
/// block: a bridge with ISA enable set forwards only those.
const fn isa_forwarded(base: u64, last: u64) -> bool {
    base / 0x400 == last / 0x400 && last % 0x400 < 0x100
}

/// The first and last address of each window a bridge forwards in `space`;
/// a window whose first address is above its last forwards nothing, and so
/// does one at address 0, which is also what a window the bridge does not
/// implement reads as. A bridge whose decoding of `space` is off forwards
/// nothing in it.
fn windows(platform: &mut impl Config, bridge: &Pci, space: Space) -> [(u64, u64); 2] {
    const NOTHING: (u64, u64) = (1, 0);
    let decoding = if space == Space::Io {
        IO_SPACE
    } else {
        MEMORY_SPACE
    };
    if read_command(platform, bridge) & decoding == 0 {
        return [NOTHING; 2];
    }
    if space == Space::Io {
        let word = u64::from(read(platform, bridge, IO_WINDOW));
        let high = if word & 0xf == WIDE_IO {
            u64::from(read(platform, bridge, IO_WINDOW_HIGH))
        } else {
            0
        };
        return [
            (
                (high & 0xffff) << 16 | (word & 0xf0) << 8,
                (high >> 16) << 16 | (word >> 8 & 0xf0) << 8 | 0xfff,
            ),
            NOTHING,
        ];
    }
    let memory = u64::from(read(platform, bridge, MEMORY_WINDOW));
    let prefetch = read(platform, bridge, PREFETCH_WINDOW);
    let mut high = |offset| {
        if prefetch & 0xf == WIDE_PREFETCH {
            u64::from(read(platform, bridge, offset)) << 32
        } else {
            0
        }
    };
    let (base_high, limit_high) = (high(PREFETCH_BASE_HIGH), high(PREFETCH_LIMIT_HIGH));
    let prefetch = u64::from(prefetch);
    [
        (
            (memory & 0xfff0) << 16,
            (memory >> 16 & 0xfff0) << 16 | 0xf_ffff,
        ),
        (
            base_high | (prefetch & 0xfff0) << 16,
            limit_high | (prefetch >> 16 & 0xfff0) << 16 | 0xf_ffff,
        ),
    ]
}

/// Physical addresses from here on alias lower ones, since page table
/// entries ignore their bits 52 and up.
pub(crate) const PHYSICAL_END: u64 = 1 << 52;

/// The physical ranges a device's registers must stay clear of: every region
/// of the firmware's memory map, reserved ones included, the kernel's own
/// registers, and the registers already claimed for another device.
#[derive(Debug)]
pub struct Claims {
    taken: Vec<(u64, u64)>,
}

impl Claims {
    #[must_use]
    pub fn new(memory: &[MemoryRegion], kernel: Vec<(u64, u64)>) -> Self {
        let mut taken = kernel;
        taken.extend(memory.iter().map(|region| (region.start, region.bytes())));
        Self { taken }
    }

    /// Keeps the pages of `size` bytes at `base` from every later claim.
    pub fn reserve(&mut self, base: u64, size: u64) {
        self.taken.push((base, size));
    }

    /// Claims the pages of `size` bytes at `base` for one device, unless they
    /// reach memory or registers that are not the device's.
    pub fn take(&mut self, base: u64, size: u64) -> bool {
        let Some(end) = base
            .checked_add(size.max(PAGE_SIZE))
            .filter(|&end| end <= PHYSICAL_END)
        else {
            return false;
        };
        let free = base.is_multiple_of(PAGE_SIZE)
            && !self.taken.iter().any(|&(start, size)| {
                start < end && base < start.saturating_add(size.max(PAGE_SIZE))
            });
        if free {
            self.taken.push((base, size));
        }
        free
    }
}

/// Finds the capability `id` and its header, if its `size` bytes fit in the
/// standard config space.
fn capability(platform: &mut impl Config, pci: &Pci, id: u32, size: u16) -> Option<(u8, u32)> {
    if read(platform, pci, COMMAND) & CAPABILITIES == 0 {
        return None;
    }
    let mut at = (read(platform, pci, CAPABILITY_POINTER) & 0xfc) as u8;
    for _ in 0..MAX_CAPABILITIES {
        if at < 0x40 {
            return None;
        }
        let header = read(platform, pci, at);
        if header & 0xff == id {
            return (u16::from(at).saturating_add(size) <= CONFIG_SIZE).then_some((at, header));
        }
        at = ((header >> 8) & 0xfc) as u8;
    }
    None
}

/// The offset of the MSI-X capability of `pci` and the address of the first
/// entry of its table, read without changing the device.
pub fn message_table(platform: &mut impl Config, pci: &Pci) -> Option<(u8, u64)> {
    let (at, _) = capability(platform, pci, MSIX, 12)?;
    let location = read(platform, pci, at.saturating_add(4));
    let bar = BAR0.saturating_add(((location & 7) as u8).saturating_mul(4));
    if bar > BAR0 + 20 {
        return None;
    }
    let low = Bar(read(platform, pci, bar));
    if low.is_io() {
        return None;
    }
    let high = if low.is_wide() && bar < BAR0 + 20 {
        read(platform, pci, bar.saturating_add(4))
    } else {
        0
    };
    let base = low.memory(high);
    let table = base.checked_add(u64::from(location & !7))?;
    (base != 0).then_some((at, table))
}

/// Turns on the memory decoding of `pci` and its MSI-X capability at `at`,
/// with every entry masked until [`finish_message_interrupts`].
pub fn start_message_interrupts(platform: &mut impl Config, pci: &Pci, at: u8) {
    let header = read(platform, pci, at);
    decode_memory(platform, pci);
    platform.pci_write(address(pci, at), header | MSIX_ENABLE | FUNCTION_MASK);
}

pub fn message_capability(platform: &mut impl Config, pci: &Pci) -> Option<u8> {
    let (at, header) = capability(platform, pci, MSI, 12)?;
    let size = if header & MSI_WIDE == 0 { 12 } else { 16 };
    (u16::from(at).saturating_add(size) <= CONFIG_SIZE).then_some(at)
}

pub fn enable_message(platform: &mut impl Config, pci: &Pci, at: u8, address: u64, data: u32) {
    let header = read(platform, pci, at);
    let low = u32::try_from(address & u64::from(u32::MAX)).unwrap_or(0);
    let high = u32::try_from(address >> 32).unwrap_or(0);
    platform.pci_write(self::address(pci, at.saturating_add(4)), low);
    let data_at = if header & MSI_WIDE == 0 {
        at.saturating_add(8)
    } else {
        platform.pci_write(self::address(pci, at.saturating_add(8)), high);
        at.saturating_add(12)
    };
    platform.pci_write(self::address(pci, data_at), data);
    let command = read_command(platform, pci);
    write_command(platform, pci, command | LEGACY_OFF);
    platform.pci_write(self::address(pci, at), header & !MSI_MULTIPLE | MSI_ENABLE);
}

pub fn finish_message_interrupts(platform: &mut impl Config, pci: &Pci, at: u8, enabled: bool) {
    let header = read(platform, pci, at) & !FUNCTION_MASK;
    let header = if enabled {
        header
    } else {
        header & !MSIX_ENABLE
    };
    platform.pci_write(address(pci, at), header);
}

fn split(word: u32) -> [u16; 2] {
    let [a, b, c, d] = word.to_le_bytes();
    [u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d])]
}

/// The physical address of the configuration dword at `offset` of function `source` in an ECAM
/// region that covers `buses` and whose bus 0 starts at `base` (PCI Express Base Specification,
/// "Enhanced Configuration Access Mechanism"), or `None` when the region does not cover the
/// function's bus or `offset` is not an aligned dword of its 4 KiB space.
#[must_use]
pub fn ecam_address(base: u64, buses: RangeInclusive<u8>, source: u16, offset: u16) -> Option<u64> {
    let [_, bus] = source.to_le_bytes();
    (buses.contains(&bus) && offset < 0x1000 && offset.is_multiple_of(4))
        .then(|| base.checked_add(u64::from(source) << 12 | u64::from(offset)))
        .flatten()
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A device that answers every read with any value, and checks that the
    /// kernel only ever touches the dwords of `pci`. `last` is the latest
    /// answer, the capability header once a walk has found one.
    struct AnyDevice {
        pci: Pci,
        last: u32,
    }

    impl AnyDevice {
        fn check(&self, at: u32) {
            assert_eq!(at & !0xff, address(&self.pci, 0));
            assert_eq!(at & 3, 0);
        }
    }

    impl Config for AnyDevice {
        fn pci_read(&mut self, address: u32) -> u32 {
            self.check(address);
            self.last = kani::any();
            self.last
        }

        fn pci_write(&mut self, address: u32, _value: u32) {
            self.check(address);
        }
    }

    fn any_device() -> AnyDevice {
        AnyDevice {
            pci: Pci {
                bus: kani::any(),
                device: kani::any::<u8>() & 31,
                function: kani::any::<u8>() & 7,
                vendor: kani::any(),
                id: kani::any(),
                class: kani::any(),
            },
            last: 0,
        }
    }

    #[kani::proof]
    #[kani::unwind(50)]
    fn the_msi_walk_ends_and_stays_inside_the_config_space() {
        let mut device = any_device();
        let pci = device.pci;
        if let Some(at) = message_capability(&mut device, &pci) {
            let size = if device.last & MSI_WIDE == 0 { 12 } else { 16 };
            assert!(at >= 0x40 && at % 4 == 0 && u16::from(at) + size <= CONFIG_SIZE);
        }
    }

    #[kani::proof]
    #[kani::unwind(50)]
    fn the_msix_walk_ends_and_stays_inside_the_config_space() {
        let mut device = any_device();
        let pci = device.pci;
        if let Some((at, _)) = message_table(&mut device, &pci) {
            assert!(at >= 0x40 && at % 4 == 0 && u16::from(at) + 12 <= CONFIG_SIZE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device whose capability list, past its pointer, reads `capability`
    /// at every offset, counting those reads, except that read number
    /// `msix_at` finds MSI-X.
    struct EndlessCapabilities {
        capability: u32,
        msix_at: usize,
        walked: usize,
    }

    impl Config for EndlessCapabilities {
        fn pci_read(&mut self, address: u32) -> u32 {
            match (address & 0xfc) as u8 {
                COMMAND => CAPABILITIES,
                CAPABILITY_POINTER => 0x40,
                _ => {
                    self.walked = self.walked.saturating_add(1);
                    if self.walked == self.msix_at {
                        MSIX
                    } else {
                        self.capability
                    }
                }
            }
        }

        fn pci_write(&mut self, _: u32, _: u32) {
            panic!("a lookup writes nothing");
        }
    }

    #[test]
    fn a_capability_list_that_loops_is_walked_at_most_its_limit() {
        let pci = Pci {
            bus: 0,
            device: 0,
            function: 0,
            vendor: 0x8086,
            id: 0x1234,
            class: 0,
        };
        for capability in [0x40 << 8 | 0x01, 0xfc << 8 | 0x01, u32::MAX] {
            let mut device = EndlessCapabilities {
                capability,
                msix_at: usize::MAX,
                walked: 0,
            };
            assert_eq!(message_table(&mut device, &pci), None);
            assert_eq!(device.walked, MAX_CAPABILITIES, "{capability:#x}");
        }
        let msix_at = |msix_at| {
            let mut device = EndlessCapabilities {
                capability: 0x40 << 8 | 0x01,
                msix_at,
                walked: 0,
            };
            capability(&mut device, &pci, MSIX, 12)
        };
        assert_eq!(msix_at(MAX_CAPABILITIES), Some((0x40, MSIX)));
        assert_eq!(msix_at(MAX_CAPABILITIES + 1), None);
    }
}
