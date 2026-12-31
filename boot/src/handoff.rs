//! Attack: pending COB-4, fuzz the boot handoff and the release index

use adkos_bootinfo::{
    BootInfo, Buses, Clock, Display, MINIMUM_PHYSICAL_WINDOW, MemoryKind, MemoryRegion,
    PHYSICAL_OFFSET, PHYSICAL_WINDOW_AREA, Release, SecureBoot, Span, TPM_RANDOM, covers,
    kernel_map, overlaps, slide, tpm_random,
};
use adkos_gpt::installed::Mode;

use crate::arch;
use crate::iommu::{Tables, Takeover};
use crate::paging::{Access, AddressSpace, LARGE_PAGE, LOWER_HALF_END, Table};
use crate::pci::Config;
use crate::uefi::{
    Firmware, Kept, MemoryDescriptor, MemoryMap, MemoryType, PAGE, PAGE_SIZE, Status,
};
use crate::{BootError, Kernel, Verified};
use adkos_acpi::PhysicalMemory;

const GIB: u64 = 1 << 30;
const GIB_STEP: usize = 1 << 30;
const LARGE_STEP: usize = 1 << 21;

/// A kernel built for KASAN keeps its shadow at `0xffff_9000_0000_0000`, so
/// its loader (`ADKOS_KASAN` set at build time) keeps the window below it.
const WINDOW_AREA: u64 = if option_env!("ADKOS_KASAN").is_some() {
    1 << 44
} else {
    PHYSICAL_WINDOW_AREA
};

#[derive(Debug)]
pub struct Handoff {
    map: MemoryMap,
    regions: &'static mut [MemoryRegion],
    info: &'static mut BootInfo,
    address_space: AddressSpace,
    entry: u64,
    offset: u64,
    command_line: Span,
    initrd: Span,
    keys: Span,
    display: Display,
    acpi_rsdp: u64,
    base_slot: u64,
    smbios: u64,
    clock: Clock,
    release: Release,
    secure_boot: SecureBoot,
    event_log: Span,
    loader: Span,
    install_image: bool,
    mode: Mode,
    counter_hz: u64,
    root_buses: Buses,
    random: [u8; 32],
    devicetree: Span,
    takeover: Takeover,
    pci: Config,
    kept: &'static [Kept],
}

/// The loader's way to PCI configuration space and the IOMMU tables that block DMA at the
/// handover, both logged.
fn prepare_dma_block(firmware: &Firmware, framebuffer: bool) -> (Config, Takeover) {
    let rsdp = firmware.acpi_rsdp();
    let memory = firmware.memory_map_buffer().ok().and_then(|mut map| {
        firmware.read_memory_map(&mut map).ok()?;
        Some(map)
    });
    let pci = Config::find(&Tables, rsdp, memory.as_ref());
    say!(
        firmware,
        "adkos-boot: pci config={}",
        if pci.found() { "ecam" } else { "none" }
    );
    let takeover = Takeover::prepare(firmware, rsdp, &pci, framebuffer);
    say!(
        firmware,
        "adkos-boot: iommu units={} ready to block",
        takeover.units()
    );
    (pci, takeover)
}

pub fn prepare(
    firmware: &Firmware,
    kernel: &Kernel,
    command_line: &'static [u8],
    verified: &Verified,
) -> Result<Handoff, BootError> {
    let info = allocate_info(firmware)?;
    let display = firmware.display();
    let (pci, takeover) = prepare_dma_block(firmware, display.is_usable());
    let mut map = firmware.memory_map_buffer()?;
    firmware.read_memory_map(&mut map)?;
    let shown = clear_of_ram(display, &map);
    if shown != display {
        say!(firmware, "adkos-boot: framebuffer listed as RAM, not used");
    }
    let display = shown;
    let top = map
        .descriptors()
        .map(|descriptor| end_of(&descriptor))
        .fold(MINIMUM_PHYSICAL_WINDOW, u64::max)
        .checked_next_multiple_of(GIB)
        .ok_or(Status::OUT_OF_RESOURCES)?;
    let room = WINDOW_AREA
        .checked_sub(top)
        .ok_or(Status::OUT_OF_RESOURCES)?;
    let offset = PHYSICAL_OFFSET.saturating_add(slide(arch::random(firmware.random()), room, GIB));
    let (start, end) = kernel.executable.span();
    let kernel_span = (
        start.saturating_add(kernel.slide),
        end.saturating_add(kernel.slide),
    );
    let tables = table_count(offset, top, kernel_span).ok_or(Status::OUT_OF_RESOURCES)?;
    let mut address_space =
        AddressSpace::new(firmware.allocate_kept_array::<Table>(tables, [0; 512])?);
    let empty = MemoryRegion {
        start: 0,
        pages: 0,
        kind: MemoryKind::Reserved,
    };
    let kept = firmware.take_kept();
    let room = map
        .capacity()
        .saturating_mul(2)
        .saturating_add(kept.len().saturating_mul(2));
    let regions = firmware.allocate_array(room, empty)?;
    let huge = map_window(&mut address_space, (offset, top), &map, (kernel, &display))?;
    say!(
        firmware,
        "adkos-boot: physical window {} GiB, {huge} in 1 GiB pages",
        top / GIB
    );
    map_kernel(&mut address_space, kernel, offset)?;
    map_trampoline(&mut address_space)?;
    let event_log = copy_event_log(firmware, offset)?;
    Ok(Handoff {
        map,
        regions,
        info,
        address_space,
        entry: kernel.executable.entry().saturating_add(kernel.slide),
        offset,
        command_line: span(offset, command_line),
        initrd: span(offset, verified.initrd),
        keys: span(offset, verified.keys),
        display,
        acpi_rsdp: firmware.acpi_rsdp(),
        base_slot: verified.base_slot,
        smbios: firmware.smbios_entry(),
        clock: firmware.clock(),
        release: verified.release,
        secure_boot: firmware.secure_boot(),
        event_log,
        loader: span(offset, verified.loader),
        install_image: verified.install_image,
        mode: verified.mode,
        counter_hz: crate::clock::counter_hz(firmware),
        root_buses: firmware.root_buses().unwrap_or(Buses::EMPTY),
        random: random(firmware),
        devicetree: copy_devicetree(firmware, offset)?,
        takeover,
        pci,
        kept,
    })
}

/// Random bytes of the TPM and of the firmware's generator hashed together,
/// so that no one of them decides the result, or zeros without either.
fn random(firmware: &Firmware) -> [u8; 32] {
    let mut buffer = [0; 64];
    let tpm = firmware.tpm(&TPM_RANDOM, &mut buffer).and_then(tpm_random);
    let rng = firmware.random();
    say!(
        firmware,
        "adkos-boot: random bytes for the kernel tpm={} firmware={}",
        if tpm.is_some() { "yes" } else { "no" },
        if rng.is_some() { "yes" } else { "no" }
    );
    let mut bytes = [0; 32];
    if tpm.is_some() || rng.is_some() {
        let sources = [tpm.unwrap_or_default(), rng.unwrap_or_default()];
        let digest = adkos_sign::sha512(sources.as_flattened());
        bytes.copy_from_slice(&digest[..32]);
    }
    bytes
}

/// Memory for the boot information, which [`Handoff`] fills in at the end.
fn allocate_info(firmware: &Firmware) -> Result<&'static mut BootInfo, Status> {
    let empty = BootInfo::new(
        Span::default(),
        Span::default(),
        Span::default(),
        Span::default(),
        Display::NONE,
        0,
        0,
    );
    #[expect(clippy::indexing_slicing, reason = "an array of one value")]
    let info = &mut firmware.allocate_array(1, empty)?[0];
    Ok(info)
}

/// Copies the TPM event log out of boot services memory, which the kernel
/// may reuse, into loader data it keeps; an empty span without a log.
fn copy_event_log(firmware: &Firmware, offset: u64) -> Result<Span, Status> {
    let Some(log) = firmware.event_log() else {
        return Ok(Span::default());
    };
    let copy = firmware.allocate_array(log.len(), 0u8)?;
    copy.copy_from_slice(log);
    Ok(span(offset, copy))
}

/// A copy of the firmware's Devicetree blob in memory the kernel keeps, since
/// firmware does not always place it where the kernel would not reuse it.
fn copy_devicetree(firmware: &Firmware, offset: u64) -> Result<Span, Status> {
    let address = firmware.devicetree();
    let blob = Tables
        .read(address, 8)
        .and_then(|header| adkos_bootinfo::devicetree_size(header.try_into().ok()?))
        .and_then(|size| Tables.read(address, size));
    let Some(blob) = blob else {
        return Ok(Span::default());
    };
    let copy = firmware.allocate_array(blob.len(), 0u8)?;
    copy.copy_from_slice(blob);
    Ok(span(offset, copy))
}

/// How many page tables the address space needs for a physical window of
/// `top` bytes at `offset` and a kernel at `start..end`, or `None` when the
/// count overflows. The window's large pages split for the kernel's frames,
/// one more than its own tables at most, and at both ends of the framebuffer.
fn table_count(offset: u64, top: u64, (start, end): (u64, u64)) -> Option<usize> {
    let last = offset.checked_add(top)?.checked_sub(1)?;
    let window_directories = (last >> 39).checked_sub(offset >> 39)?.checked_add(1)?;
    let kernel_tables = (end.checked_sub(1)? / LARGE_PAGE)
        .checked_sub(start / LARGE_PAGE)?
        .checked_add(1)?;
    let tables = 7u64
        .checked_add(window_directories)?
        .checked_add(top / GIB)?
        .checked_add(kernel_tables.checked_mul(2)?)?
        .checked_add(4)?;
    usize::try_from(tables).ok()
}

fn end_of(descriptor: &MemoryDescriptor) -> u64 {
    descriptor
        .start
        .saturating_add(descriptor.pages.saturating_mul(PAGE))
}

/// The memory the firmware lists that the kernel may use or read as RAM.
fn ram(map: &MemoryMap) -> impl Iterator<Item = core::ops::Range<u64>> + Clone {
    map.descriptors()
        .filter(|descriptor| {
            !matches!(
                descriptor.kind,
                MemoryType::Reserved | MemoryType::Other | MemoryType::DeviceRegisters
            )
        })
        .map(|descriptor| descriptor.start..end_of(&descriptor))
}

/// `display`, or none when the firmware also lists part of its framebuffer
/// as RAM: the kernel could use those frames, and the screen would draw over
/// them.
fn clear_of_ram(display: Display, map: &MemoryMap) -> Display {
    let framebuffer = display.base..display.base.saturating_add(display.size);
    if overlaps(ram(map), &framebuffer) {
        Display::NONE
    } else {
        display
    }
}

/// Maps the physical window: `top` bytes at `offset`, without the
/// framebuffer. Returns how many 1 GiB pages it has.
fn map_window(
    address_space: &mut AddressSpace,
    (offset, top): (u64, u64),
    map: &MemoryMap,
    (kernel, display): (&Kernel, &Display),
) -> Result<u64, Status> {
    let (start, end) = kernel.executable.span();
    let image = kernel.physical..kernel.physical.saturating_add(end.saturating_sub(start));
    let ram = ram(map);
    let huge = map_physical_memory(
        address_space,
        (offset, top, arch::huge_pages()),
        &ram,
        &image,
    )?;
    leave_out_framebuffer(address_space, (offset, top), display)?;
    Ok(huge)
}

/// Maps every gibibyte below `top`, with one 1 GiB page where the CPU allows it and RAM fills the
/// whole gibibyte, so no page spans memory of different cache types; 2 MiB pages elsewhere and
/// around the kernel's `image`, whose read-only pages [`map_kernel`] splits off. A 2 MiB page
/// that holds no RAM holds device registers, if anything, and is mapped as [`Access::Registers`].
fn map_physical_memory(
    address_space: &mut AddressSpace,
    (offset, top, huge_pages): (u64, u64, bool),
    ram: &(impl Iterator<Item = core::ops::Range<u64>> + Clone),
    image: &core::ops::Range<u64>,
) -> Result<u64, Status> {
    let access = Access::Writable;
    let mut huge = 0u64;
    for gibibyte in (0..top).step_by(GIB_STEP) {
        let whole = gibibyte..gibibyte.saturating_add(GIB);
        let holds_image = image.start < whole.end && whole.start < image.end;
        if huge_pages && !holds_image && covers(ram, &whole) {
            address_space.map_huge(offset.saturating_add(gibibyte), gibibyte, access)?;
            huge = huge.saturating_add(1);
            continue;
        }
        let near_ram = overlaps(ram.clone(), &whole);
        for physical in (gibibyte..gibibyte.saturating_add(GIB)).step_by(LARGE_STEP) {
            let large = physical..physical.saturating_add(LARGE_STEP as u64);
            let access = if near_ram && overlaps(ram.clone(), &large) {
                access
            } else {
                Access::Registers
            };
            address_space.map_large(offset.saturating_add(physical), physical, access)?;
        }
    }
    Ok(huge)
}

/// Takes the framebuffer out of the physical window, since the boot screen
/// and `display` map it write-combining and a frame has one cache type.
fn leave_out_framebuffer(
    address_space: &mut AddressSpace,
    (offset, top): (u64, u64),
    display: &Display,
) -> Result<(), Status> {
    if !display.is_usable() {
        return Ok(());
    }
    let end = display.base.saturating_add(display.size).min(top);
    let size = end.saturating_sub(display.base).next_multiple_of(PAGE);
    address_space.unmap(offset.saturating_add(display.base), size)
}

fn map_trampoline(address_space: &mut AddressSpace) -> Result<(), Status> {
    let code = (arch::enter as *const ()).addr() as u64;
    let first = code & !(PAGE - 1);
    if first.saturating_add(2 * PAGE) > LOWER_HALF_END {
        return Err(Status::LOAD_ERROR);
    }
    for page in [first, first.saturating_add(PAGE)] {
        address_space.map_page(page, page, Access::Executable)?;
    }
    Ok(())
}

/// Maps the kernel image at its place, and what is read only there also
/// read only in the physical window at `offset`.
fn map_kernel(
    address_space: &mut AddressSpace,
    kernel: &Kernel,
    offset: u64,
) -> Result<(), Status> {
    let protected = kernel.executable.read_only_after_relocation();
    for segment in kernel.executable.segments() {
        if segment.executable && segment.writable {
            return Err(Status::LOAD_ERROR);
        }
        let first = segment.address & !(PAGE - 1);
        for page in (first..segment.end()).step_by(PAGE_SIZE) {
            let read_only = protected.is_some_and(|(start, end)| start <= page && page < end);
            let access = Access::of_segment(segment.executable, segment.writable && !read_only);
            let physical = page
                .checked_sub(kernel.base)
                .and_then(|place| kernel.physical.checked_add(place))
                .ok_or(Status::LOAD_ERROR)?;
            let virtual_address = page.saturating_add(kernel.slide);
            address_space.map_page(virtual_address, physical, access)?;
            if !access.is_writable() {
                let alias = offset.saturating_add(physical);
                address_space.map_page(alias, physical, Access::Constant)?;
            }
        }
    }
    Ok(())
}

impl Handoff {
    /// Leaves the firmware and enters the kernel; `started` is the CPU's counter when the
    /// loader started.
    pub fn start(self, firmware: Firmware, started: u64) -> Status {
        say!(&firmware, "adkos-boot: starting kernel");
        let Self {
            map,
            regions,
            info,
            address_space,
            entry,
            offset,
            command_line,
            initrd,
            keys,
            display,
            acpi_rsdp,
            base_slot,
            smbios,
            clock,
            release,
            secure_boot,
            event_log,
            loader,
            install_image,
            mode,
            counter_hz,
            root_buses,
            random,
            devicetree,
            takeover,
            pci,
            kept,
        } = self;
        firmware.restart_within(0);
        let map = match firmware.exit_boot_services(map) {
            Ok(map) => map,
            Err(status) => return status,
        };
        crate::usb::take_from_firmware(&map, &pci);
        takeover.block();
        let len = translate(&map, kept, regions);
        let memory_map = Span {
            address: virtual_of(offset, regions.as_ptr()),
            len: len as u64,
        };
        *info = BootInfo {
            physical_offset: offset,
            ..BootInfo::new(
                memory_map,
                command_line,
                initrd,
                keys,
                display,
                acpi_rsdp,
                base_slot,
            )
        };
        info.smbios = smbios;
        info.clock = clock;
        info.release = release;
        info.secure_boot = secure_boot;
        info.event_log = event_log;
        info.loader = loader;
        info.install_image = u32::from(install_image);
        info.mode = u32::from(mode.value());
        info.counter_hz = counter_hz;
        info.root_buses = root_buses;
        info.random = random;
        info.devicetree = devicetree;
        info.loader_started = started;
        let argument = virtual_of(offset, core::ptr::from_ref(info));
        // SAFETY: boot services are gone and the address space maps the trampoline, the kernel image and the boot information.
        unsafe { arch::enter(address_space.root(), entry, argument) }
    }
}

fn span(offset: u64, bytes: &[u8]) -> Span {
    Span {
        address: virtual_of(offset, bytes.as_ptr()),
        len: bytes.len() as u64,
    }
}

fn virtual_of<T>(offset: u64, pointer: *const T) -> u64 {
    offset.saturating_add(pointer.addr() as u64)
}

/// The memory map for the kernel, with the `kept` pages marked as its own.
/// `regions` holds, beyond the map's descriptors, one slot per descriptor
/// for the pieces overlaps split off and two per kept range, for the
/// loader's pieces a range splits off.
fn translate(map: &MemoryMap, kept: &[Kept], regions: &mut [MemoryRegion]) -> usize {
    let mut len = 0usize;
    for (slot, descriptor) in regions.iter_mut().zip(map.descriptors()) {
        *slot = MemoryRegion {
            start: descriptor.start,
            pages: descriptor.pages,
            kind: kind(descriptor.kind),
        };
        len = len.saturating_add(1);
    }
    kernel_map(
        regions,
        len,
        kept.iter().map(|range| (range.start, range.pages)),
    )
}

const fn kind(memory: MemoryType) -> MemoryKind {
    match memory {
        MemoryType::Conventional | MemoryType::BootServicesCode | MemoryType::BootServicesData => {
            MemoryKind::Usable
        }
        MemoryType::LoaderCode | MemoryType::LoaderData => MemoryKind::Bootloader,
        MemoryType::AcpiReclaim => MemoryKind::AcpiReclaimable,
        MemoryType::AcpiNonVolatile => MemoryKind::AcpiNonVolatile,
        MemoryType::RuntimeServicesCode | MemoryType::RuntimeServicesData => {
            MemoryKind::FirmwareRuntime
        }
        MemoryType::Unusable => MemoryKind::Defective,
        MemoryType::Reserved | MemoryType::Other | MemoryType::DeviceRegisters => {
            MemoryKind::Reserved
        }
    }
}
