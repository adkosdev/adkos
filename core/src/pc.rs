//! The kernel's start on `x86_64` PCs: the boot information, memory, ACPI, PCI, the TPM, the
//! processors and the first processes.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

use alloc::vec::Vec;

use core::fmt::{self, Write};
use core::ptr::with_exposed_provenance_mut;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::layout::REGISTERS_START;
use crate::arch::{self, Arch, Chipset, Cpu, InterruptController, Paging, Timer};
use crate::boot_info::slice;
use crate::console::{self, Serial};
#[cfg(kasan)]
use crate::kasan;
use crate::user::{self, System};
use crate::{entropy, fadt, heap, iommu, log, pci, registers, scheduler, screen, stop, sync};
use adkos_acpi::{PhysicalMemory, Topology, smbios};
use adkos_bootinfo::{BootInfo, Buses, MemoryRegion, physical_window};
use adkos_kernel::Message;
use adkos_kernel::clock::tsc::LogLine;
use adkos_kernel::pci::Config;
use adkos_kernel::tpm::{self, Tpm};
use adkos_kernel::{
    Boot, FRAME_SIZE, Fault, Frame, FrameAllocator, FreeFrames, Hardware, MAX_LINE, Plan, Platform,
    Use, Work, ZONE_MAPS, Zones, logged, say,
};
use adkos_report::records;
use zeroize::Zeroize;

/// KASAN's redzones and its lack of stack slot reuse make frames several times larger.
pub(crate) const STACK_SCALE: usize = if cfg!(kasan) { 4 } else { 1 };

#[global_allocator]
static KERNEL_HEAP: heap::KernelHeap = heap::KernelHeap;

static FRAMES: sync::SpinLock<Option<Zones<'static>>> = sync::SpinLock::new(None);

/// Under KASAN, frames are poisoned in the physical window while they are free.
fn handed_out(address: u64, bytes: u64) -> u64 {
    #[cfg(kasan)]
    kasan::frames_allocated(address, bytes);
    let _ = bytes;
    address
}

fn freed(address: u64) {
    #[cfg(kasan)]
    kasan::frame_freed(address);
    let _ = address;
}

/// Which allocation from now on is refused, counting from 1; 0 for none or
/// once it was.
static REFUSED: AtomicU64 = AtomicU64::new(0);
/// Whether a boot scenario asked to refuse an allocation.
static ASKED: AtomicBool = AtomicBool::new(false);

/// Whether this allocation is the one that [`Platform::refuse_frame`] asked to
/// refuse. Those of the kernel's own half are never counted: [`room_for`]
/// promised them.
pub(crate) fn refused() -> bool {
    cfg!(feature = "scenarios")
        && REFUSED.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
            left.checked_sub(1)
        }) == Ok(1)
}

/// Where a boot scenario asked to refuse an allocation: whether it was, and
/// the KiB that no program holds: free, in the kernel's heap or in its stacks,
/// which keep what they once took.
pub(crate) fn refusal() -> Option<(bool, u64)> {
    (cfg!(feature = "scenarios") && ASKED.load(Ordering::Relaxed)).then(|| {
        let heap = heap::HEAP.lock().mapped() as u64 / 1024;
        (
            REFUSED.load(Ordering::Relaxed) == 0,
            free_frames()
                .kib()
                .saturating_add(heap)
                .saturating_add(scheduler::stacks_kib()),
        )
    })
}

fn allocate(purpose: Use) -> Option<u64> {
    let address = FRAMES.lock().as_mut()?.allocate(purpose)?.address();
    Some(handed_out(address, FRAME_SIZE as u64))
}

/// A frame a program or a device may write.
pub(crate) fn allocate_frame() -> Option<u64> {
    if refused() {
        return None;
    }
    allocate(Use::Program)
}

/// A frame for data only the kernel writes.
pub(crate) fn allocate_kernel_frame() -> Option<u64> {
    allocate(Use::Kernel)
}

/// A frame for a page table of a program or an IOMMU table.
pub(crate) fn allocate_table() -> Option<u64> {
    if refused() {
        return None;
    }
    allocate(Use::Table)
}

/// A frame for a page table of the kernel's own half.
pub(crate) fn allocate_kernel_table() -> Option<u64> {
    allocate(Use::Table)
}

pub(crate) fn allocate_contiguous(pages: u32, purpose: Use) -> Option<u64> {
    if refused() {
        return None;
    }
    let address = FRAMES
        .lock()
        .as_mut()?
        .allocate_contiguous(pages, purpose)?;
    Some(handed_out(
        address,
        u64::from(pages).saturating_mul(FRAME_SIZE as u64),
    ))
}

pub(crate) fn allocate_large() -> Option<u64> {
    if refused() {
        return None;
    }
    let address = FRAMES.lock().as_mut()?.allocate_large()?;
    Some(handed_out(address, arch::LARGE))
}

/// Takes back the frame at `address`, wiped, so that no memory of a program
/// that ended or gave it back outlives its use.
pub(crate) fn free_frame(address: u64) {
    arch::clear_frame(address);
    if let Some(frames) = FRAMES.lock().as_mut() {
        frames.free(address);
        freed(address);
    }
}

/// Whether the frame at `address` lies where `purpose` allows.
pub(crate) fn lies_in(address: u64, purpose: Use) -> bool {
    let frames = FRAMES.lock();
    frames.as_ref().map(|zones| zones.purpose(address)) == Some(purpose)
}

pub(crate) fn free_frames() -> FreeFrames {
    FRAMES.lock().as_ref().map_or_default(Zones::free_frames)
}

/// Whether `pages` frames of the kernel's own and the `tables` that map them
/// are free.
pub(crate) fn room_for(pages: u64, tables: u64) -> bool {
    let free = free_frames();
    free.program.saturating_add(free.guard) >= pages && free.tables >= tables
}

pub(crate) struct Machine {
    line: [u8; MAX_LINE],
    len: usize,
    pub(crate) physical_offset: u64,
    /// The CPU's counter when the loader started, if the loader said.
    loader_started: Option<u64>,
}

impl Write for Machine {
    #[expect(
        clippy::indexing_slicing,
        reason = "`len` goes back to 0 when it reaches `MAX_LINE`"
    )]
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            self.line[self.len] = byte;
            self.len = self.len.saturating_add(1);
            if byte == b'\n' || self.len == MAX_LINE {
                let _guard = user::OUTPUT.lock();
                Serial::write_bytes(&self.line[..self.len]);
                self.len = 0;
            }
        }
        Ok(())
    }
}

impl Config for Machine {
    fn pci_read(&mut self, address: u32) -> u32 {
        pci::read((address >> 8) as u16, (address & 0xfc) as u16)
    }

    fn pci_write(&mut self, address: u32, value: u32) {
        pci::write((address >> 8) as u16, (address & 0xfc) as u16, value);
    }
}

impl Platform for Machine {
    fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE] {
        let address = self.direct_map::<[u8; FRAME_SIZE]>(frame.address());
        // SAFETY: allocated frames are owned by the caller and mapped through the physical window.
        unsafe { &mut *address }
    }

    fn allocate_frame(&mut self) -> Option<Frame> {
        let frame = FRAMES.lock().as_mut()?.allocate(Use::Program)?;
        handed_out(frame.address(), FRAME_SIZE as u64);
        Some(frame)
    }

    fn free_frame(&mut self, frame: Frame) {
        free_frame(frame.address());
    }

    fn free_frames(&self) -> FreeFrames {
        free_frames()
    }

    fn heap_mapped(&self) -> usize {
        heap::HEAP.lock().mapped()
    }

    fn keep_log(&mut self, keep: bool) {
        log::keep(keep);
    }

    fn spawn(&mut self, work: Work) -> bool {
        scheduler::spawn(work)
    }

    fn yield_now(&mut self) {
        scheduler::yield_now();
    }

    fn refuse_frame(&mut self, number: u64) {
        REFUSED.store(number, Ordering::Relaxed);
        ASKED.store(true, Ordering::Relaxed);
    }

    fn inject(&mut self, fault: Fault) -> ! {
        arch::inject(fault)
    }

    fn ticks(&self) -> u64 {
        Arch::ticks()
    }

    fn milliseconds(&self) -> u64 {
        clock()
    }

    fn since_loader(&self) -> Option<u64> {
        Arch::milliseconds_between(self.loader_started?, Arch::timestamp())
    }

    fn switches(&self) -> Option<adkos_report::records::Switches> {
        heap::COUNTING.load(Ordering::Relaxed).then(arch::switches)
    }

    fn take_lock_cycles(&mut self) -> Option<adkos_kernel::LockCycles> {
        user::take_lock_cycles()
    }

    fn wait_for_interrupt(&mut self) {
        Arch::wait_for_interrupt();
    }

    fn start_process(&mut self, id: u32, image: &'static [u8], argument: u64) -> bool {
        user::spawn(id, adkos_kernel::process::Image::Static(image), argument)
    }

    type Locks = sync::SpinLocks;

    fn system(&mut self, work: &mut dyn FnMut(&mut System)) {
        work(&mut user::SYSTEM.lock());
    }

    fn isolate(&mut self, pci: &adkos_kernel::process::Pci) -> bool {
        iommu::isolate(pci)
    }

    fn allows_dma(&mut self, pci: &adkos_kernel::process::Pci) -> bool {
        iommu::allows_dma(pci)
    }

    fn relax_dma(&mut self) {
        iommu::relax();
    }

    fn only_relaxed(&mut self, pci: &adkos_kernel::process::Pci) -> bool {
        iommu::only_relaxed(pci)
    }

    fn allow_dma_without_iommu(&mut self) {
        iommu::allow_without_iommu();
    }

    fn iommu(&mut self) -> (bool, bool) {
        iommu::found()
    }

    fn probe_isolation(
        &mut self,
        pci: &adkos_kernel::process::Pci,
        registers: u64,
    ) -> Option<(bool, bool)> {
        if !cfg!(feature = "scenarios") {
            return None;
        }
        let base = 0x8000_0000
            | u32::from(pci.bus) << 16
            | u32::from(pci.device) << 11
            | u32::from(pci.function) << 8;
        let (allowed, blocked) = iommu::probe(pci, registers, &mut |offset, value| {
            let address = base | u32::from(offset);
            match value {
                Some(value) => {
                    self.pci_write(address, value);
                    0
                }
                None => self.pci_read(address),
            }
        })?;
        for (step, value) in [allowed, blocked].into_iter().filter_map(Result::err) {
            say!(self, "adkos: iommu probe failed at {step} value={value:#x}");
        }
        Some((allowed.is_ok(), blocked.is_ok()))
    }

    fn distrust_iommu(&mut self) {
        iommu::distrust();
    }

    fn kernel_registers(&mut self) -> Vec<(u64, u64)> {
        let mut ranges = Arch::interrupt_ranges();
        ranges.extend(Arch::interrupt_controller_registers());
        ranges.extend(iommu::registers());
        ranges.extend(pci::regions());
        ranges.extend(console::registers());
        ranges
    }

    fn read_indexed_register(&mut self, select: u64, index: u32) -> Option<u32> {
        let select = map_register_page(select)?;
        select.register(4)?;
        select.write(0, index);
        Some(select.read(4))
    }

    fn bypass_iommu(&mut self, pci: &adkos_kernel::process::Pci) {
        iommu::bypass(pci);
    }

    fn bypasses_iommu(&mut self, pci: &adkos_kernel::process::Pci) -> bool {
        iommu::bypasses(pci)
    }

    fn chipset_space(&mut self) -> Vec<(u64, u64)> {
        Arch::chipset_space()
    }

    fn keyboard_controller(&mut self) -> bool {
        fadt::keyboard_controller()
    }

    fn image_pages(&self, image: &[u8]) -> u64 {
        user::image_pages(image)
    }

    fn stop(&mut self) {
        Arch::halt()
    }

    fn restart(&mut self) {
        stop::restart()
    }

    fn interrupt(
        &mut self,
        table: u64,
        pci: &adkos_kernel::process::Pci,
        owner: u32,
    ) -> Option<u32> {
        let entry = map_register_page(table)?;
        let message = Arch::claim_message(pci, owner)?;
        let (address, data) = (message.address, message.data);
        let words = [address as u32, (address >> 32) as u32, data, 0];
        for (offset, word) in (0..).step_by(4).zip(words) {
            entry.write(offset, word);
        }
        Some(message.interrupt)
    }

    fn message(&mut self, pci: &adkos_kernel::process::Pci, owner: u32) -> Option<Message> {
        Arch::claim_message(pci, owner)
    }

    fn legacy_interrupt(&mut self, line: u8, owner: u32) -> Option<u32> {
        Arch::route_legacy_line(line, owner)
    }
}

/// Milliseconds since the timer started: the architecture's counter, or, where it cannot keep
/// the time, the timer's ticks, which miss the time a CPU does not run.
pub(crate) fn clock() -> u64 {
    Arch::milliseconds().unwrap_or_else(|| Arch::ticks().saturating_mul(MILLISECONDS_PER_TICK))
}

const TIMER_HZ: u32 = 100;
/// A tick in milliseconds; `TIMER_HZ` divides 1000.
const MILLISECONDS_PER_TICK: u64 = 1000 / TIMER_HZ as u64;
pub(crate) const PAGE: u64 = 4096;
const NANOSECONDS_PER_MILLISECOND: u64 = 1_000_000;
const REGISTERS_ROOM: u64 = 1 << 43;
const REGISTERS_SIZE: u64 = 256 * PAGE;
static REGISTERS: AtomicU64 = AtomicU64::new(REGISTERS_START);
static REGISTERS_NEXT: AtomicU64 = AtomicU64::new(REGISTERS_START);

fn place_registers(random: Option<u64>) {
    let start =
        REGISTERS_START.saturating_add(adkos_bootinfo::slide(random, REGISTERS_ROOM, arch::LARGE));
    REGISTERS.store(start, Ordering::Relaxed);
    REGISTERS_NEXT.store(start, Ordering::Relaxed);
}

/// Maps the page of device registers at `physical` and returns the place
/// of `physical` in it.
pub(crate) fn map_register_page(physical: u64) -> Option<RegisterPage> {
    let page = REGISTERS_NEXT.fetch_add(PAGE, Ordering::Relaxed);
    let end = REGISTERS
        .load(Ordering::Relaxed)
        .saturating_add(REGISTERS_SIZE);
    (page < end && Arch::map_registers(page, physical & !(PAGE - 1), allocate_table))
        .then_some(RegisterPage(page.saturating_add(physical % PAGE)))
}

/// A place in a page of device registers that `map_register_page` mapped
/// uncached for the rest of the boot; it reaches only the 32-bit registers
/// that lie after it in that page.
#[derive(Clone, Copy)]
pub(crate) struct RegisterPage(u64);

impl RegisterPage {
    /// Where the place lies in the kernel's address space.
    pub(crate) const fn address(self) -> u64 {
        self.0
    }

    fn register(self, offset: u64) -> Option<*mut u32> {
        let at = self.0.checked_add(offset)?;
        let in_page = at / PAGE == self.0 / PAGE && at % PAGE <= PAGE - 4;
        (in_page && at.is_multiple_of(4)).then(|| with_exposed_provenance_mut(at as usize))
    }

    /// The little-endian register `offset` bytes on, or all ones outside
    /// the page.
    fn read(self, offset: u64) -> u32 {
        self.register(offset).map_or(u32::MAX, |register| {
            // SAFETY: `register` is an aligned register inside a page `map_register_page` mapped uncached and never unmaps.
            u32::from_le(unsafe { register.read_volatile() })
        })
    }

    /// Writes the little-endian register `offset` bytes on, if it lies in
    /// the page.
    fn write(self, offset: u64, value: u32) {
        if let Some(register) = self.register(offset) {
            // SAFETY: `register` is an aligned register inside a page `map_register_page` mapped uncached and never unmaps.
            unsafe { register.write_volatile(value.to_le()) };
        }
    }
}

pub(crate) struct Firmware<'a> {
    pub(crate) physical_offset: u64,
    pub(crate) memory: &'a [MemoryRegion],
}

impl PhysicalMemory for Firmware<'_> {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        let end = address.checked_add(len as u64)?;
        let memory = registers::memory(self.memory).map(|(start, end)| start..end);
        if end > physical_window(memory)? {
            return None;
        }
        self.memory
            .iter()
            .any(|region| region.start <= address && end <= region.end())
            .then(|| {
                let pointer = core::ptr::with_exposed_provenance::<u8>(
                    self.physical_offset.saturating_add(address) as usize,
                );
                // SAFETY: the range was checked to lie inside a region of the memory map and below the end of the physical window, which maps all of it.
                unsafe { core::slice::from_raw_parts(pointer, len) }
            })
    }
}

/// Logs the CPU protections and the speculation mitigations in force.
fn log_protections(machine: &mut Machine) {
    logged(write!(machine, "adkos: protections"));
    for (name, enabled) in arch::protections() {
        logged(write!(
            machine,
            " {name}={}",
            if enabled { "on" } else { "off" }
        ));
    }
    say!(machine);
    logged(write!(machine, "adkos: speculation"));
    for (name, state) in arch::speculation() {
        logged(write!(machine, " {name}={state}"));
    }
    say!(machine);
}

/// Reaches PCI configuration through the MCFG table's ECAM region, before anything walks the
/// bus, so that the first walk already sees every function of segment 0.
fn start_pci(machine: &mut Machine, memory: &[MemoryRegion], rsdp: u64) {
    let firmware = Firmware {
        physical_offset: machine.physical_offset,
        memory,
    };
    let mut ecam = false;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a table that is missing or broken gives no region, and the line below says `none`"
    )]
    let _ = adkos_acpi::ecam(&firmware, rsdp, |region| ecam |= pci::start(region, memory));
    say!(
        machine,
        "adkos: pci config={}",
        if ecam { "ecam" } else { "none" }
    );
}

fn discover(
    machine: &mut Machine,
    memory: &[MemoryRegion],
    info: &BootInfo,
    framebuffer: bool,
    one_cpu: bool,
) -> Option<Hardware> {
    let rsdp = info.acpi_rsdp;
    let firmware = Firmware {
        physical_offset: machine.physical_offset,
        memory,
    };
    let segment = adkos_acpi::other_pci_segment(&firmware, rsdp);
    if segment != Ok(None) {
        say!(
            machine,
            "adkos: stopped: devices on a PCI segment other than 0 could reach memory ({segment:?})"
        );
        Arch::halt()
    }
    let mut processors = Vec::new();
    let topology =
        adkos_acpi::topology(&firmware, rsdp, |id| processors.push(id)).unwrap_or_else(|error| {
            say!(machine, "adkos: acpi error {error:?}, assuming one cpu");
            Topology {
                processors: 1,
                ..Topology::new()
            }
        });
    arch::keep_routing(topology, memory);
    arch::keep_timers(&firmware, rsdp);
    let pm_timer = fadt::keep(&firmware, rsdp);
    let tpm = match adkos_acpi::tpm_table(&firmware, rsdp) {
        Ok(Some(table)) => match table.supported() {
            Some(found) => start_tpm(found, memory).map_err(tpm::Missing::Refused),
            None => Err(tpm::Missing::Unsupported {
                start_method: table.start_method,
                control: table.control_area,
            }),
        },
        Ok(None) => Err(tpm::Missing::NoTable),
        Err(_) => Err(tpm::Missing::Unreadable),
    };
    say!(machine, "{}", tpm::Line(&tpm));
    let (units, started) = arch::start_iommus(&firmware, rsdp, memory);
    iommu::choose_addresses(memory);
    let remapped = started == units
        && arch::start_interrupt_remapping(
            topology.controllers.iter().flatten().map(|apic| apic.id),
        );
    let translating = iommu::found_translating();
    let blocking = iommu::block(framebuffer);
    let pre_boot = adkos_acpi::pre_boot_dma_protection(&firmware, rsdp) == Ok(true);
    let iommu = records::Iommu {
        units,
        active: started > 0,
        blocking,
        pre_boot,
        translating,
    };
    say!(machine, "{iommu}");
    say!(machine, "{}", records::Remapping { on: remapped });
    let roots = info.root_buses();
    let (acs, groups) = iommu::read_topology(roots);
    say!(
        machine,
        "adkos: pci roots={}",
        roots.unwrap_or(Buses::EMPTY)
    );
    say!(machine, "adkos: pci acs={acs}");
    say!(machine, "adkos: pci groups={groups}");
    let counter = arch::counter_rate(info.counter_hz());
    say!(machine, "adkos: tsc {}", LogLine(counter));
    let counter_hz = counter.and_then(|rate| rate.chosen).map(|chosen| chosen.hz);
    if let Err(reason) = arch::start_clock(counter_hz) {
        say!(
            machine,
            "adkos: clock counts timer ticks and loses time a cpu does not run: {reason}"
        );
    }
    if arch::start_stolen_time(allocate_kernel_frame) {
        say!(machine, "adkos: stolen time left out of the cpu time");
    }
    let timer = arch::start_timer(machine.physical_offset, TIMER_HZ, pm_timer, counter_hz)
        .inspect_err(|reason| {
            say!(machine, "adkos: no timer: {reason}");
        })
        .ok()?;
    let others = if one_cpu { &[] } else { &*processors };
    let online = start_processors(machine, memory, others);
    log_state(machine);
    Some(Hardware {
        processors: topology.processors,
        online: online as u32,
        io_apics: topology.io_apics,
        apic: timer.apic,
        clock: timer.clock,
        timer_hz: TIMER_HZ,
        timer_input_hz: timer.input_hz,
        tpm,
    })
}

/// Starts the other CPUs among `processors`, says how many it asked for did not start, and
/// returns how many run.
fn start_processors(machine: &mut Machine, memory: &[MemoryRegion], processors: &[u32]) -> usize {
    match arch::start_processors(machine.physical_offset, memory, processors) {
        Ok(started) => {
            if started.missing > 0 {
                say!(
                    machine,
                    "adkos: cpus that did not start={}",
                    started.missing
                );
            }
            started.online
        }
        Err(reason) => {
            say!(machine, "adkos: cannot start other cpus: {reason}");
            1
        }
    }
}

/// Logs whether every CPU that started keeps the state the kernel set.
fn log_state(machine: &mut Machine) {
    if arch::state_left().next().is_none() {
        say!(machine, "adkos: check cpu-state ok");
        return;
    }
    logged(write!(machine, "adkos: check cpu-state failed:"));
    for name in arch::state_left() {
        logged(write!(machine, " {name}"));
    }
    say!(machine);
}

/// The TPM the firmware names, with a CRB's buffers read from its control
/// area and checked against the memory map.
fn start_tpm(found: adkos_acpi::Tpm, memory: &[MemoryRegion]) -> Result<Tpm, &'static str> {
    let interface = match found.interface {
        adkos_acpi::TpmInterface::Fifo => tpm::Interface::Fifo,
        adkos_acpi::TpmInterface::Crb => tpm::Interface::Crb,
        adkos_acpi::TpmInterface::AcpiStart => tpm::Interface::AcpiStart,
    };
    let mut page = None;
    Tpm::new(found.control, interface, memory, |offset| {
        let control = *page.get_or_insert_with(|| map_register_page(found.control));
        control.map_or(u32::MAX, |control| control.read(offset))
    })
}

/// Splits the free memory of the machine into its zones, and says where the
/// table zone lies. False if there is too little.
fn start_frames(machine: &mut Machine, memory: &[MemoryRegion]) -> bool {
    let Some(plan) = Plan::of(memory) else {
        return false;
    };
    let words = FrameAllocator::words(memory);
    let pointer = machine.direct_map::<u64>(plan.maps.start);
    // SAFETY: the plan sets this range aside for the free maps, and it is mapped through the physical window.
    let maps = unsafe { core::slice::from_raw_parts_mut(pointer, words.saturating_mul(ZONE_MAPS)) };
    let mut maps = maps.chunks_mut(words.max(1));
    let maps = core::array::from_fn(|_| maps.next().unwrap_or_default());
    let zones = Zones::new(memory, maps, &plan);
    say!(machine, "{plan}");
    *FRAMES.lock() = Some(zones);
    true
}

/// What the kernel learns from the loader and from the machine.
fn boot<'a>(
    info: &'a BootInfo,
    (command_line, machine): (&'a str, &'a [u8]),
    hardware: Option<Hardware>,
) -> Boot<'a> {
    Boot {
        memory: slice::<MemoryRegion>(info.memory_map),
        command_line,
        machine,
        clock: info.clock(),
        release: info.release(),
        secure_boot: info.secure_boot(),
        event_log: info.event_log().map_or_default(slice::<u8>),
        loader: info.loader().map_or_default(slice::<u8>),
        install_image: info.install_image(),
        install_mode: info.mode(),
        serial: console::serial_port(),
        initrd: slice::<u8>(info.initrd),
        program_keys: slice::<u8>(info.keys),
        base_slot: info.base_slot,
        display: info
            .display
            .is_usable()
            .then_some(adkos_kernel::process::Display {
                base: info.display.base,
                size: info.display.size,
                width: info.display.width,
                height: info.display.height,
                stride: info.display.stride,
                format: info.display.format,
            }),
        hardware,
    }
}

/// Says how many time stamp counter cycles each barrier against speculation
/// takes on this CPU, `none` for one it lacks, so a test mode report shows
/// what the protections cost.
fn log_barrier_costs(machine: &mut impl Write) {
    logged(write!(machine, "adkos: barrier cycles"));
    for (name, cycles) in arch::barrier_costs() {
        logged(match cycles {
            Some(cycles) => write!(machine, " {name}={cycles}"),
            None => write!(machine, " {name}=none"),
        });
    }
    say!(machine);
}

/// Names the main board and the processor model, and says what the
/// processor offers, so a boot log says what hardware it ran on.
fn log_hardware(machine: &mut Machine, memory: &[MemoryRegion], smbios: u64) {
    let board = machine.name(memory, smbios, smbios::BOARD);
    let board = board.as_ref().map_or(&[][..], smbios::Name::as_bytes);
    let brand = arch::cpu_brand().unwrap_or([0; 48]);
    let cpu = brand.split(|&byte| byte == 0).next().unwrap_or_default();
    for (what, name) in [("board", board), ("cpu", cpu)] {
        let name = name.trim_ascii();
        let name = if name.is_empty() {
            &b"unknown"[..]
        } else {
            name
        };
        logged(write!(machine, "adkos: {what} "));
        for &byte in name {
            let shown = if byte.is_ascii_graphic() || byte == b' ' {
                byte
            } else {
                b'?'
            };
            logged(write!(machine, "{}", char::from(shown)));
        }
        say!(machine);
    }
    say!(machine, "adkos: processor {}", arch::processor());
}

impl Machine {
    /// The name that the SMBIOS structure of type `kind` at `entry` gives,
    /// if any.
    fn name(&self, memory: &[MemoryRegion], entry: u64, kind: u8) -> Option<smbios::Name> {
        let firmware = Firmware {
            physical_offset: self.physical_offset,
            memory,
        };
        (entry != 0).then(|| smbios::name(&firmware, entry, kind))?
    }

    fn direct_map<T>(&self, physical: u64) -> *mut T {
        with_exposed_provenance_mut(self.physical_offset.saturating_add(physical) as usize)
    }
}

/// Logs how long the firmware took from the machine's reset to the loader's start, `none` when
/// its tables do not tell it.
fn log_firmware_time(machine: &mut Machine, memory: &[MemoryRegion], rsdp: u64) {
    let firmware = Firmware {
        physical_offset: machine.physical_offset,
        memory,
    };
    match adkos_acpi::fpdt::loader_started(&firmware, rsdp) {
        Ok(Some(nanoseconds)) => {
            let ms = nanoseconds / NANOSECONDS_PER_MILLISECOND;
            say!(machine, "adkos: firmware ms={ms}");
        }
        _ => say!(machine, "adkos: firmware ms=none"),
    }
}

/// Logs how the firmware says the memory corrects errors, `untold` when it does not.
fn log_error_correction(machine: &mut Machine, memory: &[MemoryRegion], smbios: u64) {
    let firmware = Firmware {
        physical_offset: machine.physical_offset,
        memory,
    };
    let found = (smbios != 0).then(|| smbios::error_correction(&firmware, smbios));
    match found.flatten() {
        Some(found) => say!(
            machine,
            "adkos: ecc array={} modules={} wider={}",
            found.array,
            found.modules,
            found.wider
        ),
        None => say!(machine, "adkos: ecc array=untold"),
    }
}

/// Logs the barrier costs and starts the lock, heap and scheduler timing that
/// the self-test reports.
fn start_measuring(machine: &mut Machine) {
    log_barrier_costs(machine);
    user::TIME_LOCK.store(true, Ordering::Relaxed);
    heap::COUNTING.store(true, Ordering::Relaxed);
    scheduler::TIMING.store(true, Ordering::Relaxed);
}

pub(crate) extern "sysv64" fn start(boot_info: *mut BootInfo) -> ! {
    // SAFETY: the loader passes a valid pointer to the boot information, or null.
    let Some(info) = (unsafe { boot_info.as_mut() }).filter(|info| info.is_compatible()) else {
        say!(Serial::console(), "adkos: incompatible boot information");
        Arch::halt()
    };
    let entered = Arch::timestamp();
    Arch::start_boot_cpu(info.physical_offset);
    let console = console::start(info);
    let loader_random = info.random().map(entropy::start).is_some();
    info.random.zeroize();
    let info = &*info;
    heap::place(entropy::layout_word());
    scheduler::place_stacks(entropy::layout_word());
    place_registers(entropy::layout_word());
    let mut machine = Machine {
        line: [0; MAX_LINE],
        len: 0,
        physical_offset: info.physical_offset,
        loader_started: info.loader_started(),
    };
    let given = if loader_random { "yes" } else { "no" };
    say!(machine, "adkos: random bytes from the loader={given}");
    let framebuffer = info.display.is_usable();
    let memory = slice::<MemoryRegion>(info.memory_map);
    start_pci(&mut machine, memory, info.acpi_rsdp);
    let stopped = adkos_kernel::pci::stop_dma(&mut machine, framebuffer);
    say!(machine, "adkos: bus mastering stopped functions={stopped}");
    let command_line = core::str::from_utf8(slice::<u8>(info.command_line)).unwrap_or_else(|_| {
        say!(machine, "adkos: boot options are not UTF-8, ignoring them");
        ""
    });
    if adkos_kernel::selftest(command_line) {
        stop::stay_stopped();
    }
    if !start_frames(&mut machine, memory) {
        say!(
            machine,
            "adkos: no run of free memory holds the page tables and their guards"
        );
        Arch::halt()
    }
    if !Arch::share_kernel_half(allocate_table) {
        say!(machine, "adkos: no memory for the kernel page tables");
        Arch::halt()
    }
    let window = REGISTERS
        .load(Ordering::Relaxed)
        .saturating_add(arch::LARGE);
    screen::start(&info.display, window, |page, physical| {
        Arch::map_framebuffer(page, physical, allocate_table)
    });
    #[cfg(kasan)]
    {
        if let Err(error) = kasan::init(info.physical_offset, memory) {
            say!(machine, "adkos: kasan: {error}");
            Arch::halt()
        }
        if !kasan::self_test(&mut machine) {
            Arch::halt()
        }
    }
    log::start(command_line);
    console::log(&mut machine, console);
    say!(machine, "{}", records::Version);
    log_protections(&mut machine);
    if adkos_kernel::selftest(command_line) {
        log_firmware_time(&mut machine, memory, info.acpi_rsdp);
        log_error_correction(&mut machine, memory, info.smbios());
        start_measuring(&mut machine);
        arch::open_interrupt_calls();
    }
    if let Some(exposure) = arch::speculation_left_open() {
        say!(
            machine,
            "adkos: stopped: programs could read the kernel through {} on this CPU; it needs newer microcode or a hypervisor that exposes its branch controls",
            exposure.name()
        );
        Arch::halt()
    }
    log_self_checks(&mut machine);
    let one_cpu = adkos_kernel::one_cpu(command_line);
    let hardware = discover(&mut machine, memory, info, framebuffer, one_cpu);
    if let Some(ms) = info
        .loader_started()
        .and_then(|started| Arch::milliseconds_between(started, entered))
    {
        say!(machine, "adkos: loader to kernel ms={ms}");
    }
    log_hardware(&mut machine, memory, info.smbios());
    let name = machine.name(memory, info.smbios(), smbios::SYSTEM);
    let name = name.as_ref().map_or(&[][..], smbios::Name::as_bytes);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "it fails only when the console refuses text, which `Machine` never does"
    )]
    let _ = adkos_kernel::start(&mut machine, boot(info, (command_line, name), hardware));
    if hardware.is_none() {
        Arch::halt()
    }
    loop {
        scheduler::yield_now();
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    stop::after(|| say!(Serial::console(), "adkos: panic: {info}"))
}

/// Logs the kernel's checks of its own page tables, of its image and of its
/// locks.
fn log_self_checks(machine: &mut Machine) {
    let checks = [
        ("page-tables", user::check_page_tables as fn() -> bool),
        ("image read-only", image_read_only),
        ("locks", sync::exclusive),
    ];
    for (name, check) in checks {
        let checked = if check() { "ok" } else { "failed" };
        say!(machine, "adkos: check {name} {checked}");
    }
}

/// Whether the kernel's code, its constants and the data the loader
/// relocated, from `__image_start` to `__relro_end`, are mapped read only.
fn image_read_only() -> bool {
    unsafe extern "C" {
        static __image_start: u8;
        static __relro_end: u8;
    }
    Arch::is_read_only(
        &raw const __image_start as usize as u64,
        &raw const __relro_end as usize as u64,
    )
}
