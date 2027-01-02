//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

use adkos_acpi::{PhysicalMemory, resources};
use adkos_bootinfo::{Buses, Clock, Display, DisplayFormat, SecureBoot};
use adkos_bytes::{Fields, le};
use adkos_gpt::device_path;
use adkos_keys::RootKey;
use core::cell::RefCell;
use core::ffi::c_void;
use core::fmt;
use core::ptr;

use crate::iommu::Tables;

pub type Handle = *mut c_void;

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status(usize);

impl Status {
    const ERROR: usize = 1 << (usize::BITS - 1);
    pub const SUCCESS: Self = Self(0);
    pub const LOAD_ERROR: Self = Self(Self::ERROR | 1);
    pub const INVALID_PARAMETER: Self = Self(Self::ERROR | 2);
    pub const UNSUPPORTED: Self = Self(Self::ERROR | 3);
    pub const BUFFER_TOO_SMALL: Self = Self(Self::ERROR | 5);
    const DEVICE_ERROR: Self = Self(Self::ERROR | 7);
    pub const OUT_OF_RESOURCES: Self = Self(Self::ERROR | 9);
    pub const NOT_FOUND: Self = Self(Self::ERROR | 0xe);
    const VOLUME_FULL: Self = Self(Self::ERROR | 0xb);
    pub const SECURITY_VIOLATION: Self = Self(Self::ERROR | 0x1a);

    fn result(self) -> Result<(), Self> {
        if self == Self::SUCCESS {
            Ok(())
        } else {
            Err(self)
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "status {:#x}", self.0)
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Guid(u32, u16, u16, [u8; 8]);

impl Guid {
    /// The GUID whose bytes, in the order UEFI stores them, are `bytes`.
    const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(
            le::u32([bytes[0], bytes[1], bytes[2], bytes[3]]),
            le::u16([bytes[4], bytes[5]]),
            le::u16([bytes[6], bytes[7]]),
            [
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ],
        )
    }
}

const LOADED_IMAGE: Guid = Guid(
    0x5b1b_31a1,
    0x9562,
    0x11d2,
    [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const SIMPLE_FILE_SYSTEM: Guid = Guid(
    0x964e_5b22,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const DEVICE_PATH: Guid = Guid(
    0x0957_6e91,
    0x6d3f,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const BLOCK_IO: Guid = Guid(
    0x964e_5b21,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const BY_PROTOCOL: u32 = 2;
const GRAPHICS_OUTPUT: Guid = Guid(
    0x9042_a9de,
    0x23dc,
    0x4a38,
    [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
);
const EDID_ACTIVE: Guid = Guid(
    0xbd8c_1056,
    0x9f36,
    0x44ec,
    [0x92, 0xa8, 0xa6, 0x33, 0x7f, 0x81, 0x79, 0x86],
);
const EDID_DISCOVERED: Guid = Guid(
    0x1c0c_34f6,
    0xd380,
    0x41fa,
    [0xa0, 0x49, 0x8a, 0xd0, 0x6c, 0x1a, 0x66, 0xaa],
);
const TCG2: Guid = Guid(
    0x607f_766c,
    0x7455,
    0x42be,
    [0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
);
const RNG: Guid = Guid(
    0x3152_bca5,
    0xeade,
    0x433d,
    [0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44],
);

const PCI_ROOT_BRIDGE_IO: Guid = Guid(
    0x2f70_7ebb,
    0x4a1a,
    0x11d4,
    [0x9a, 0x38, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);

/// The start of `EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL` (UEFI 2.10, 14.2).
#[repr(C)]
struct PciRootBridge {
    parent: Handle,
    access_and_attributes: [usize; 16],
    configuration: unsafe extern "efiapi" fn(*mut Self, *mut *const u8) -> Status,
    segment: u32,
}

#[repr(C)]
struct Rng {
    get_info: usize,
    get_rng: unsafe extern "efiapi" fn(*mut Self, *const Guid, usize, *mut u8) -> Status,
}

const EVENT_HEADER: u32 = 14;
const LOADER_EVENT: u32 = 0x0d;
/// The longest description an event of ours carries in the event log.
const MAX_EVENT_NAME: usize = 24;
/// Where the event's data starts: after its size and its header.
const EVENT_DATA: usize = 4 + EVENT_HEADER as usize;

#[repr(C)]
struct Tcg2 {
    get_capability: usize,
    get_event_log: unsafe extern "efiapi" fn(*mut Self, u32, *mut u64, *mut u64, *mut u8) -> Status,
    hash_log_extend_event: unsafe extern "efiapi" fn(*mut Self, u64, u64, u64, *mut u8) -> Status,
    submit_command: unsafe extern "efiapi" fn(*mut Self, u32, *const u8, u32, *mut u8) -> Status,
}

const ACPI_20_TABLE: Guid = Guid(
    0x8868_e871,
    0xe4f1,
    0x11d3,
    [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);
const ACPI_10_TABLE: Guid = Guid(
    0xeb9d_2d30,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
/// The flattened Devicetree blob (`EFI_DTB_TABLE_GUID`).
const DEVICETREE_TABLE: Guid = Guid(
    0xb1b6_21d5,
    0xf19c,
    0x41a5,
    [0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0],
);
const SMBIOS_3_TABLE: Guid = Guid(
    0xf2fd_1544,
    0x9794,
    0x4a2c,
    [0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94],
);
const SMBIOS_TABLE: Guid = Guid(
    0xeb9d_2d31,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);

/// `EFI_TIME`.
#[repr(C)]
#[derive(Debug, Default)]
struct Time {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    pad: u8,
    nanosecond: u32,
    zone: i16,
    daylight: u8,
    pad_end: u8,
}

#[repr(C)]
#[derive(Debug)]
struct TableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Debug)]
pub struct SystemTable {
    header: TableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: Handle,
    console_in: *mut c_void,
    console_out_handle: Handle,
    console_out: *mut TextOutput,
    standard_error_handle: Handle,
    standard_error: *mut TextOutput,
    runtime_services: *const RuntimeServices,
    boot_services: *mut BootServicesTable,
    configuration_table_len: usize,
    configuration_table: *const ConfigurationTable,
}

#[repr(C)]
#[derive(Debug)]
pub struct RuntimeServices {
    header: TableHeader,
    get_time: unsafe extern "efiapi" fn(*mut Time, *mut c_void) -> Status,
    time: [usize; 3],
    set_virtual_address_map: usize,
    convert_pointer: usize,
    get_variable: unsafe extern "efiapi" fn(
        *const u16,
        *const Guid,
        *mut u32,
        *mut usize,
        *mut c_void,
    ) -> Status,
    get_next_variable_name: usize,
    set_variable:
        unsafe extern "efiapi" fn(*const u16, *const Guid, u32, usize, *const c_void) -> Status,
}

/// The vendor GUID the key list version and security floor of `root` are
/// kept under, one per root key ([`adkos_keys::rollback_namespace`]).
fn rollback_variables(root: &RootKey) -> Guid {
    Guid::from_bytes(adkos_keys::rollback_namespace(root))
}

const KEY_VERSION: [u16; 16] = utf16(b"AdkosKeyVersion");
const BASE_FLOOR: [u16; 15] = utf16(b"AdkosBaseFloor");
const NON_VOLATILE_BOOT_ONLY: u32 = 0x1 | 0x2;
const GLOBAL_VARIABLES: Guid = Guid(
    0x8be4_df61,
    0x93ca,
    0x11d2,
    [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);
const SECURE_BOOT: [u16; 11] = utf16(b"SecureBoot");
/// The longest name of a Secure Boot variable this loader sets, with its
/// terminating zero.
const SECURE_NAME: usize = 4;
const SETUP_MODE: [u16; 10] = utf16(b"SetupMode");
/// `EFI_TCG2_EVENT_LOG_FORMAT_TCG_2`: the crypto-agile event log.
const CRYPTO_AGILE_LOG: u32 = 2;

/// `path` in null terminated UTF-16, when it has at most 63 units.
fn file_name(path: &str) -> Result<[u16; 64], Status> {
    let mut name = [0u16; 64];
    let mut units = path.encode_utf16();
    for slot in name.iter_mut().take(63) {
        *slot = units.next().unwrap_or(0);
    }
    if units.next().is_some() {
        return Err(Status::INVALID_PARAMETER);
    }
    Ok(name)
}

/// A Secure Boot variable's `name` in null terminated UTF-16.
fn variable_name(name: &str) -> Option<[u16; SECURE_NAME]> {
    let mut units = [0u16; SECURE_NAME];
    let mut text = name.encode_utf16();
    for slot in units.iter_mut().take(SECURE_NAME - 1) {
        *slot = text.next().unwrap_or(0);
    }
    text.next().is_none().then_some(units)
}

#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "only evaluated in constants, where a bad index fails the build"
)]
const fn utf16<const N: usize>(text: &[u8]) -> [u16; N] {
    let mut units = [0; N];
    let mut at = 0;
    while at < text.len() {
        units[at] = text[at] as u16;
        at += 1;
    }
    units
}

#[repr(C)]
#[derive(Debug)]
struct ConfigurationTable {
    vendor_guid: Guid,
    vendor_table: *const c_void,
}

#[repr(C)]
#[derive(Debug)]
struct TextOutput {
    reset: usize,
    output_string: unsafe extern "efiapi" fn(*mut Self, *const u16) -> Status,
}

#[repr(C)]
#[derive(Debug)]
struct BootServicesTable {
    header: TableHeader,
    raise_tpl: usize,
    restore_tpl: usize,
    allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    free_pages: unsafe extern "efiapi" fn(u64, usize) -> Status,
    get_memory_map:
        unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    allocate_pool: unsafe extern "efiapi" fn(u32, usize, *mut *mut u8) -> Status,
    free_pool: usize,
    events_and_protocol_installation: [usize; 9],
    handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    reserved: usize,
    protocol_lookup_and_image_services: [usize; 8],
    exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
    get_next_monotonic_count: usize,
    stall: unsafe extern "efiapi" fn(usize) -> Status,
    set_watchdog_timer: unsafe extern "efiapi" fn(usize, u64, usize, *const u16) -> Status,
    driver_and_open_protocol: [usize; 6],
    locate_handle_buffer: unsafe extern "efiapi" fn(
        u32,
        *const Guid,
        *mut c_void,
        *mut usize,
        *mut *mut Handle,
    ) -> Status,
    locate_protocol:
        unsafe extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> Status,
}

#[repr(C)]
#[derive(Debug)]
struct BlockIo {
    revision: u64,
    media: *const Media,
    reset: usize,
    read_blocks: unsafe extern "efiapi" fn(*mut Self, u32, u64, usize, *mut c_void) -> Status,
    write_blocks: unsafe extern "efiapi" fn(*mut Self, u32, u64, usize, *const c_void) -> Status,
    flush_blocks: unsafe extern "efiapi" fn(*mut Self) -> Status,
}

#[repr(C)]
#[derive(Debug)]
struct Media {
    id: u32,
    removable: u8,
    present: u8,
    logical_partition: u8,
    read_only: u8,
    write_caching: u8,
    block_size: u32,
    io_align: u32,
    last_block: u64,
}

#[derive(Debug)]
pub struct BlockDisk {
    io: *mut BlockIo,
    media_id: u32,
    last: u64,
    bounce: &'static mut [u8],
}

impl adkos_gpt::Disk for BlockDisk {
    #[expect(
        clippy::indexing_slicing,
        reason = "the bounce buffer holds a page, the largest chunk"
    )]
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        data.chunks_mut(PAGE_SIZE)
            .zip((block..).step_by(PAGE_SIZE / adkos_gpt::BLOCK))
            .all(|(chunk, at)| {
                let len = chunk.len().next_multiple_of(adkos_gpt::BLOCK);
                // SAFETY: `io` is the firmware's block protocol for this disk, and the bounce
                // buffer is page aligned and holds `len` bytes.
                let status = unsafe {
                    ((*self.io).read_blocks)(
                        self.io,
                        self.media_id,
                        at,
                        len,
                        self.bounce.as_mut_ptr().cast(),
                    )
                };
                status.result().is_ok() && {
                    chunk.copy_from_slice(&self.bounce[..chunk.len()]);
                    true
                }
            })
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "the bounce buffer holds a page, checked above"
    )]
    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        if !data.len().is_multiple_of(adkos_gpt::BLOCK) || data.len() > PAGE_SIZE {
            return false;
        }
        self.bounce[..data.len()].copy_from_slice(data);
        // SAFETY: `io` is the firmware's block protocol for this disk, and the bounce buffer
        // is page aligned and holds `data.len()` bytes.
        unsafe {
            ((*self.io).write_blocks)(
                self.io,
                self.media_id,
                block,
                data.len(),
                self.bounce.as_ptr().cast(),
            )
            .result()
            .is_ok()
                && ((*self.io).flush_blocks)(self.io).result().is_ok()
        }
    }

    fn flush(&mut self) -> bool {
        // SAFETY: `io` is the firmware's block protocol for this disk.
        unsafe { ((*self.io).flush_blocks)(self.io).result().is_ok() }
    }

    fn last_block(&self) -> u64 {
        self.last
    }
}

#[repr(C)]
#[derive(Debug)]
struct Edid {
    size: u32,
    edid: *const u8,
}

#[repr(C)]
#[derive(Debug)]
struct GraphicsOutput {
    query_mode: unsafe extern "efiapi" fn(
        *mut Self,
        u32,
        *mut usize,
        *mut *const ModeInformation,
    ) -> Status,
    set_mode: unsafe extern "efiapi" fn(*mut Self, u32) -> Status,
    blt: usize,
    mode: *const GraphicsMode,
}

#[repr(C)]
#[derive(Debug)]
struct GraphicsMode {
    max_mode: u32,
    mode: u32,
    info: *const ModeInformation,
    info_size: usize,
    framebuffer_base: u64,
    framebuffer_size: usize,
}

#[repr(C)]
#[derive(Debug)]
struct ModeInformation {
    version: u32,
    width: u32,
    height: u32,
    pixel_format: u32,
    pixel_masks: [u32; 4],
    pixels_per_scan_line: u32,
}

#[repr(C)]
#[derive(Debug)]
struct LoadedImage {
    revision: u32,
    parent_handle: Handle,
    system_table: *mut SystemTable,
    device_handle: Handle,
}

#[repr(C)]
#[derive(Debug)]
struct SimpleFileSystem {
    revision: u64,
    open_volume: unsafe extern "efiapi" fn(*mut Self, *mut *mut File) -> Status,
}

#[repr(C)]
#[derive(Debug)]
struct File {
    revision: u64,
    open: unsafe extern "efiapi" fn(*mut Self, *mut *mut Self, *const u16, u64, u64) -> Status,
    close: unsafe extern "efiapi" fn(*mut Self) -> Status,
    delete: usize,
    read: unsafe extern "efiapi" fn(*mut Self, *mut usize, *mut u8) -> Status,
    write: unsafe extern "efiapi" fn(*mut Self, *mut usize, *const u8) -> Status,
    get_position: unsafe extern "efiapi" fn(*mut Self, *mut u64) -> Status,
    set_position: unsafe extern "efiapi" fn(*mut Self, u64) -> Status,
    get_info: usize,
    set_info: usize,
    flush: unsafe extern "efiapi" fn(*mut Self) -> Status,
}

/// What the firmware may log when the timer runs out; it keeps the codes up
/// to 0xffff for itself.
const WATCHDOG_CODE: u64 = 0x1_0000;
const FILE_MODE_READ: u64 = 1;
const FILE_MODE_WRITE: u64 = 2;
const END_OF_FILE: u64 = u64::MAX;
const ALLOCATE_ANY_PAGES: u32 = 0;
const ALLOCATE_ADDRESS: u32 = 2;
const LOADER_DATA: u32 = 2;
const RUNTIME_SERVICES_DATA: u32 = 6;
pub const PAGE_SIZE: usize = 4096;
pub const PAGE: u64 = PAGE_SIZE as u64;
const KEPT_PER_PAGE: usize = PAGE_SIZE / size_of::<Kept>();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryType {
    LoaderCode,
    LoaderData,
    BootServicesCode,
    BootServicesData,
    RuntimeServicesCode,
    RuntimeServicesData,
    Conventional,
    Unusable,
    AcpiReclaim,
    AcpiNonVolatile,
    /// Device registers, which some firmware lists for PCI windows; never memory.
    DeviceRegisters,
    /// Space the firmware keeps for itself, where it often lists the ECAM region.
    Reserved,
    /// A type the loader does not name, such as persistent or unaccepted memory.
    Other,
}

impl MemoryType {
    const fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::LoaderCode,
            2 => Self::LoaderData,
            3 => Self::BootServicesCode,
            4 => Self::BootServicesData,
            5 => Self::RuntimeServicesCode,
            6 => Self::RuntimeServicesData,
            7 => Self::Conventional,
            8 => Self::Unusable,
            9 => Self::AcpiReclaim,
            10 => Self::AcpiNonVolatile,
            0 => Self::Reserved,
            11 | 12 => Self::DeviceRegisters,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MemoryDescriptor {
    pub kind: MemoryType,
    pub start: u64,
    pub pages: u64,
}

#[derive(Debug)]
pub struct MemoryMap {
    buffer: &'static mut [u8],
    size: usize,
    descriptor_size: usize,
}

impl MemoryMap {
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "the firmware calls refuse a zero descriptor size"
    )]
    pub fn capacity(&self) -> usize {
        self.buffer.len() / self.descriptor_size
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "read_memory_map keeps the size within the buffer"
    )]
    pub fn descriptors(&self) -> impl Iterator<Item = MemoryDescriptor> + Clone + '_ {
        self.buffer[..self.size]
            .chunks_exact(self.descriptor_size)
            .filter_map(|raw| {
                let raw = Fields::new(raw);
                Some(MemoryDescriptor {
                    kind: MemoryType::from_raw(raw.u32_le(0)?),
                    start: raw.u64_le(8)?,
                    pages: raw.u64_le(24)?,
                })
            })
    }
}

#[derive(Debug)]
pub struct Firmware {
    image: Handle,
    system_table: &'static SystemTable,
    boot_services: &'static BootServicesTable,
    kept: RefCell<KeptList>,
}

/// Pages the kernel keeps for good: its image and the IOMMU tables. They are
/// allocated as loader data, as some firmware hangs in `ExitBootServices` on
/// the memory types the specification leaves to the OS, and the loader marks
/// them as the kernel's in the memory map it hands over.
#[derive(Debug, Clone, Copy, Default)]
pub struct Kept {
    pub start: u64,
    pub pages: u64,
}

/// The first `len` of `ranges` are in use; once taken, the list is closed.
#[derive(Debug, Default)]
struct KeptList {
    ranges: &'static mut [Kept],
    len: usize,
    taken: bool,
}

impl Firmware {
    pub unsafe fn new(image: Handle, system_table: *const SystemTable) -> Option<Self> {
        // SAFETY: the firmware passes a valid system table pointer or null.
        let system_table = unsafe { system_table.as_ref()? };
        // SAFETY: the system table holds a valid boot services pointer or null.
        let boot_services = unsafe { system_table.boot_services.as_ref()? };
        Some(Self {
            image,
            system_table,
            boot_services,
            kept: RefCell::default(),
        })
    }

    /// Waits `microseconds`, keeping whatever the screen shows; returns whether the firmware
    /// says it waited.
    pub fn stall(&self, microseconds: usize) -> bool {
        // SAFETY: boot services are still available, and Stall only waits.
        let status = unsafe { (self.boot_services.stall)(microseconds) };
        status == Status::SUCCESS
    }

    /// Has the firmware restart the machine unless this is called again
    /// within `seconds`, or never for 0. A firmware that refuses keeps its
    /// own limit, five minutes from the start of the loader, and one that
    /// hangs with its own timers stopped does not restart.
    pub fn restart_within(&self, seconds: usize) {
        // SAFETY: boot services are still available, and no data goes with the timer.
        let _ = unsafe {
            (self.boot_services.set_watchdog_timer)(seconds, WATCHDOG_CODE, 0, ptr::null())
        };
    }

    pub fn print(&self, text: &str) {
        let mut units = text
            .encode_utf16()
            .flat_map(|unit| {
                let carriage_return = (unit == u16::from(b'\n')).then_some(u16::from(b'\r'));
                carriage_return.into_iter().chain(Some(unit))
            })
            .peekable();
        while units.peek().is_some() {
            let mut buffer = [0u16; 128];
            let [text @ .., _null] = &mut buffer;
            for (slot, unit) in text.iter_mut().zip(units.by_ref()) {
                *slot = unit;
            }
            self.output(&buffer);
        }
    }

    /// Writes `buffer`, which ends with a null unit, to the console.
    fn output(&self, buffer: &[u16; 128]) {
        let console = self.system_table.console_out;
        if console.is_null() {
            return;
        }
        // SAFETY: the console protocol comes from the system table and the buffer is null terminated UTF-16.
        unsafe { ((*console).output_string)(console, buffer.as_ptr()) };
    }

    /// The firmware's single instance of the protocol `guid`, or `None`.
    fn locate<T>(&self, guid: &Guid) -> Option<*mut T> {
        let mut interface = ptr::null_mut();
        // SAFETY: the GUID is valid, no registration is passed and `interface` is a valid output location.
        let status = unsafe {
            (self.boot_services.locate_protocol)(guid, ptr::null_mut(), &raw mut interface)
        };
        status.result().ok()?;
        present(interface.cast()).ok()
    }

    /// The screen's native resolution, from the EDID the firmware read
    /// from it (the active one, or else the discovered one), when exactly
    /// one output has one: with several screens the EDID may not belong to
    /// the screen the graphics output draws on.
    fn native_resolution(&self) -> Option<(u32, u32)> {
        [EDID_ACTIVE, EDID_DISCOVERED].iter().find_map(|guid| {
            let [handle] = self.handles(guid) else {
                return None;
            };
            let edid = self.protocol::<Edid>(*handle, guid).ok()?;
            // SAFETY: the firmware returned an EDID protocol, and its block of `size` bytes, valid until boot services exit.
            let block = unsafe {
                let edid = &*edid;
                if edid.edid.is_null() {
                    return None;
                }
                core::slice::from_raw_parts(edid.edid, edid.size as usize)
            };
            adkos_bootinfo::edid_native(block)
        })
    }

    /// Switches the screen to its native resolution when the firmware
    /// started in another mode, which a large screen shows small in a
    /// corner. Keeps the current mode without a single EDID, or without a
    /// mode of that size in a format adkos draws whose framebuffer fits the
    /// kernel's boot screen.
    pub fn use_native_mode(&self) {
        let Some(native) = self.native_resolution() else {
            return;
        };
        let Some(graphics) = self.locate::<GraphicsOutput>(&GRAPHICS_OUTPUT) else {
            return;
        };
        // SAFETY: the firmware returned a graphics output protocol whose mode, when present, stays valid until boot services exit.
        let Some(mode) = (unsafe { (*graphics).mode.as_ref() }) else {
            return;
        };
        let (max_mode, current) = (mode.max_mode, mode.mode);
        let fits = |info: &ModeInformation| {
            let bytes = u64::from(info.pixels_per_scan_line)
                .saturating_mul(u64::from(info.height))
                .saturating_mul(4);
            info.pixel_format <= 1
                && (info.width, info.height) == native
                && bytes <= adkos_bootinfo::MAX_FRAMEBUFFER
        };
        let found = (0..max_mode).find(|&number| {
            let (mut size, mut info) = (0, core::ptr::null());
            // SAFETY: `number` is below `max_mode`; the firmware returns the mode's information, which the loader only reads.
            unsafe {
                ((*graphics).query_mode)(graphics, number, &raw mut size, &raw mut info)
                    == Status::SUCCESS
                    && info.as_ref().is_some_and(fits)
            }
        });
        if let Some(number) = found.filter(|&number| number != current) {
            // SAFETY: `number` is a mode the firmware just described; `display` reads the new framebuffer afterwards.
            let _ = unsafe { ((*graphics).set_mode)(graphics, number) };
        }
    }

    pub fn display(&self) -> Display {
        let Some(graphics) = self.locate::<GraphicsOutput>(&GRAPHICS_OUTPUT) else {
            return Display::default();
        };
        // SAFETY: the firmware returned a graphics output protocol whose mode and mode information, when present, stay valid until boot services exit.
        let Some((mode, info)) = (unsafe {
            let mode = (*graphics).mode.as_ref();
            mode.zip(mode.and_then(|mode| mode.info.as_ref()))
        }) else {
            return Display::default();
        };
        let format = match info.pixel_format {
            0 => DisplayFormat::Rgb,
            1 => DisplayFormat::Bgr,
            _ => return Display::default(),
        };
        Display {
            base: mode.framebuffer_base,
            size: mode.framebuffer_size as u64,
            width: info.width,
            height: info.height,
            stride: info.pixels_per_scan_line,
            format: format as u32,
        }
        .trimmed()
    }

    fn runtime(&self) -> Option<&RuntimeServices> {
        // SAFETY: the system table holds a valid runtime services pointer or null.
        unsafe { self.system_table.runtime_services.as_ref() }
    }

    /// The highest key list version recorded for `root`.
    pub fn key_version(&self, root: &RootKey) -> Option<u32> {
        let mut value = [0; 4];
        self.variable(&rollback_variables(root), &KEY_VERSION, &mut value)
            .then(|| le::u32(value))
    }

    /// Records `version` as the highest key list version seen for `root`.
    pub fn set_key_version(&self, root: &RootKey, version: u32) -> bool {
        self.set_variable(
            &rollback_variables(root),
            &KEY_VERSION,
            &version.to_le_bytes(),
        )
    }

    /// The highest security floor recorded for `root`.
    pub fn base_floor(&self, root: &RootKey) -> Option<u64> {
        let mut value = [0; 8];
        self.variable(&rollback_variables(root), &BASE_FLOOR, &mut value)
            .then(|| le::u64(value))
    }

    /// Records `floor` as the highest security floor seen for `root`.
    pub fn set_base_floor(&self, root: &RootKey, floor: u64) -> bool {
        self.set_variable(&rollback_variables(root), &BASE_FLOOR, &floor.to_le_bytes())
    }

    fn variable(&self, vendor: &Guid, name: &[u16], value: &mut [u8]) -> bool {
        let Some(runtime) = self.runtime() else {
            return false;
        };
        let (status, attributes, size) = read_variable(runtime, vendor, name, value);
        let found = status.result().is_ok();
        if found && attributes == NON_VOLATILE_BOOT_ONLY && size == value.len() {
            return true;
        }
        if found || status == Status::BUFFER_TOO_SMALL {
            // SAFETY: the name is null terminated UTF-16 and the GUID is valid; size 0 deletes.
            let _ = unsafe { (runtime.set_variable)(name.as_ptr(), vendor, 0, 0, ptr::null()) };
        }
        false
    }

    fn set_variable(&self, vendor: &Guid, name: &[u16], value: &[u8]) -> bool {
        let Some(runtime) = self.runtime() else {
            return false;
        };
        // SAFETY: the name is null terminated UTF-16, the GUID is valid and `value` lives across the call.
        let status = unsafe {
            (runtime.set_variable)(
                name.as_ptr(),
                vendor,
                NON_VOLATILE_BOOT_ONLY,
                value.len(),
                value.as_ptr().cast(),
            )
        };
        status.result().is_ok()
    }

    /// The firmware's `SecureBoot` and `SetupMode` variables; a missing one
    /// reads as unset, as on firmware without Secure Boot.
    pub fn secure_boot(&self) -> SecureBoot {
        SecureBoot {
            enabled: self.global_flag(&SECURE_BOOT),
            setup_mode: self.global_flag(&SETUP_MODE),
        }
    }

    fn global_flag(&self, name: &[u16]) -> u8 {
        let Some(runtime) = self.runtime() else {
            return 0;
        };
        let mut value = [0];
        let (status, ..) = read_variable(runtime, &GLOBAL_VARIABLES, name, &mut value);
        u8::from(status.result().is_ok() && value == [1])
    }

    /// The TPM event log in the crypto-agile format, as the firmware keeps
    /// it now: events measured later go to its final events table instead.
    /// `None` without TCG2, a log, or one that is truncated, larger than
    /// [`adkos_bootinfo::MAX_EVENT_LOG`] or whose last entry this loader
    /// cannot size.
    pub fn event_log(&self) -> Option<&'static [u8]> {
        let (start, last) = self.event_log_bounds()?;
        let last_entry = |offset: usize, len: usize| {
            let at = last.checked_add(offset)?;
            at.checked_add(len)?;
            let pointer = ptr::with_exposed_provenance::<u8>(at);
            // SAFETY: the firmware keeps the log entry that starts at `last`; `event_size` reads within the sizes it gives, bounded in count and length.
            Some(unsafe { core::slice::from_raw_parts(pointer, len) })
        };
        let size = adkos_bootinfo::event_size(last_entry, last == start)?;
        let len = last.checked_sub(start)?.checked_add(size)?;
        if len > adkos_bootinfo::MAX_EVENT_LOG {
            return None;
        }
        let pointer = ptr::with_exposed_provenance::<u8>(start);
        // SAFETY: the log runs from `start` to the end of its last entry, in memory the firmware keeps until boot services exit.
        Some(unsafe { core::slice::from_raw_parts(pointer, len) })
    }

    /// The addresses of the crypto-agile log and of its last entry, or `None`
    /// without TCG2 or a whole log.
    fn event_log_bounds(&self) -> Option<(usize, usize)> {
        let tcg2 = self.locate::<Tcg2>(&TCG2)?;
        let (mut start, mut last, mut truncated) = (0u64, 0u64, 0u8);
        // SAFETY: the firmware returned a TCG2 protocol that stays valid until boot services exit, and the outputs are valid locations.
        let status = unsafe {
            ((*tcg2).get_event_log)(
                tcg2,
                CRYPTO_AGILE_LOG,
                &raw mut start,
                &raw mut last,
                &raw mut truncated,
            )
        };
        if status.result().is_err() || truncated != 0 || start == 0 || last < start {
            return None;
        }
        Some((usize::try_from(start).ok()?, usize::try_from(last).ok()?))
    }

    /// Random bytes from the firmware's `EFI_RNG_PROTOCOL` and its default
    /// algorithm, or `None` when the firmware has none or it fails.
    pub fn random(&self) -> Option<[u8; 32]> {
        let rng = self.locate::<Rng>(&RNG)?;
        let mut bytes = [0; 32];
        // SAFETY: the firmware returned an RNG protocol that stays valid until boot services exit, and `bytes` holds the length passed.
        let status = unsafe { ((*rng).get_rng)(rng, ptr::null(), bytes.len(), bytes.as_mut_ptr()) };
        status.result().is_ok().then_some(bytes)
    }

    /// Extends `pcr` with the digest of `data` through the firmware's TCG2
    /// protocol, logged under `name`: `Ok(false)` without the protocol, and
    /// an error when the firmware refuses or `name` is longer than
    /// [`MAX_EVENT_NAME`]. A full event log still counts as measured, since
    /// the PCR was extended.
    pub fn measure(&self, pcr: u32, data: &[u8], name: &[u8]) -> Result<bool, Status> {
        let Some(tcg2) = self.locate::<Tcg2>(&TCG2) else {
            return Ok(false);
        };
        let mut event = [0; EVENT_DATA + MAX_EVENT_NAME];
        let len = EVENT_DATA.saturating_add(name.len());
        let (Some(text), Ok(size)) = (event.get_mut(EVENT_DATA..len), u32::try_from(len)) else {
            return Err(Status::INVALID_PARAMETER);
        };
        text.copy_from_slice(name);
        event[0..4].copy_from_slice(&size.to_le_bytes());
        event[4..8].copy_from_slice(&EVENT_HEADER.to_le_bytes());
        event[8..10].copy_from_slice(&1u16.to_le_bytes());
        event[10..14].copy_from_slice(&pcr.to_le_bytes());
        event[14..18].copy_from_slice(&LOADER_EVENT.to_le_bytes());
        // SAFETY: the firmware returned a TCG2 protocol that stays valid until boot services exit, and the data and event buffers live across the call.
        let status = unsafe {
            ((*tcg2).hash_log_extend_event)(
                tcg2,
                0,
                data.as_ptr() as u64,
                data.len() as u64,
                event.as_mut_ptr(),
            )
        };
        match status {
            Status::VOLUME_FULL => Ok(true),
            status => status.result().map(|()| true),
        }
    }

    /// Sends `command` to the TPM through the firmware's TCG2 protocol and
    /// answers its response, written into `response`; `None` without the
    /// protocol or when the firmware refuses.
    pub fn tpm<'r>(&self, command: &[u8], response: &'r mut [u8]) -> Option<&'r [u8]> {
        let tcg2 = self.locate::<Tcg2>(&TCG2)?;
        let command_len = u32::try_from(command.len()).ok()?;
        let response_len = u32::try_from(response.len()).ok()?;
        // SAFETY: the firmware returned a TCG2 protocol that stays valid until boot services exit, and both buffers live across the call with the sizes given.
        let status = unsafe {
            ((*tcg2).submit_command)(
                tcg2,
                command_len,
                command.as_ptr(),
                response_len,
                response.as_mut_ptr(),
            )
        };
        status.result().ok()?;
        let size = Fields::new(response).u32_be(2)?;
        response.get(..usize::try_from(size).ok()?)
    }

    pub fn acpi_rsdp(&self) -> u64 {
        self.configuration_table(&[ACPI_20_TABLE, ACPI_10_TABLE])
    }

    /// The address of the Devicetree blob the firmware lists, or 0.
    pub fn devicetree(&self) -> u64 {
        self.configuration_table(&[DEVICETREE_TABLE])
    }

    /// The address of the first of the tables `guids` the firmware lists, or 0.
    fn configuration_table(&self, guids: &[Guid]) -> u64 {
        let tables = if self.system_table.configuration_table.is_null() {
            &[][..]
        } else {
            // SAFETY: the firmware guarantees `configuration_table_len` entries at a non-null `configuration_table`.
            unsafe {
                core::slice::from_raw_parts(
                    self.system_table.configuration_table,
                    self.system_table.configuration_table_len,
                )
            }
        };
        guids
            .iter()
            .find_map(|guid| tables.iter().find(|table| table.vendor_guid == *guid))
            .map_or(0, |table| table.vendor_table as u64)
    }

    pub fn smbios_entry(&self) -> u64 {
        self.configuration_table(&[SMBIOS_3_TABLE, SMBIOS_TABLE])
    }

    /// The firmware clock, in UTC if it says its zone, or [`Clock::UNKNOWN`] when it cannot be read.
    pub fn clock(&self) -> Clock {
        let Some(runtime) = self.runtime() else {
            return Clock::UNKNOWN;
        };
        let mut time = Time::default();
        // SAFETY: `time` is a valid output location and the capabilities pointer may be null.
        let status = unsafe { (runtime.get_time)(&raw mut time, ptr::null_mut()) };
        if status.result().is_err() {
            return Clock::UNKNOWN;
        }
        Clock {
            year: time.year,
            month: time.month,
            day: time.day,
            hour: time.hour,
            minute: time.minute,
            second: time.second,
        }
        .checked()
        .in_utc(time.zone)
    }

    pub fn allocate_pages(&self, pages: usize) -> Result<&'static mut [u8], Status> {
        self.allocate(ALLOCATE_ANY_PAGES, 0, LOADER_DATA, pages)
    }

    /// Zeroes the page at `address` and keeps the kernel from using it, as
    /// memory of the firmware's runtime services; a page that is not free is
    /// left alone.
    pub fn reserve_page(&self, address: u64) {
        if let Ok(page) = self.allocate(ALLOCATE_ADDRESS, address, RUNTIME_SERVICES_DATA, 1) {
            page.fill(0);
        }
    }

    fn allocate(
        &self,
        place: u32,
        mut address: u64,
        memory: u32,
        pages: usize,
    ) -> Result<&'static mut [u8], Status> {
        let len = pages
            .checked_mul(PAGE_SIZE)
            .ok_or(Status::OUT_OF_RESOURCES)?;
        // SAFETY: boot services are active and `address` is a valid input and output location.
        unsafe { (self.boot_services.allocate_pages)(place, memory, pages, &raw mut address) }
            .result()?;
        let pointer = ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(address).map_err(|_| Status::LOAD_ERROR)?,
        );
        // SAFETY: the firmware just allocated `pages` pages at `pointer` for the loader only.
        Ok(unsafe { core::slice::from_raw_parts_mut(pointer, len) })
    }

    /// Gives back `pages` to the firmware.
    ///
    /// # Safety
    ///
    /// `pages` must be a whole allocation of [`Self::allocate_pages`].
    pub unsafe fn free_pages(&self, pages: &'static mut [u8]) {
        let address = pages.as_mut_ptr().expose_provenance() as u64;
        // SAFETY: the caller passes a whole allocation, taken here, so nothing refers to it after.
        let _ = unsafe { (self.boot_services.free_pages)(address, pages.len() / PAGE_SIZE) };
    }

    /// The handles that carry the protocol `guid`.
    fn handles(&self, guid: &Guid) -> &'static [Handle] {
        let mut count = 0;
        let mut handles = ptr::null_mut();
        // SAFETY: the GUID is valid and both outputs are valid locations.
        let status = unsafe {
            (self.boot_services.locate_handle_buffer)(
                BY_PROTOCOL,
                guid,
                ptr::null_mut(),
                &raw mut count,
                &raw mut handles,
            )
        };
        if status.result().is_ok() && !handles.is_null() {
            // SAFETY: the firmware returned `count` handles at `handles`, kept until exit.
            unsafe { core::slice::from_raw_parts(handles, count) }
        } else {
            &[]
        }
    }

    /// The root buses of PCI segment 0, from each root bridge's own bus
    /// range, or `None` unless each gives a bus of its own and one gives bus 0.
    pub fn root_buses(&self) -> Option<Buses> {
        let mut buses = Buses::EMPTY;
        for &handle in self.handles(&PCI_ROOT_BRIDGE_IO) {
            let bridge: *mut PciRootBridge = self.protocol(handle, &PCI_ROOT_BRIDGE_IO).ok()?;
            let mut list = ptr::null();
            // SAFETY: the firmware returned this protocol for the handle and keeps it until exit, and `list` is a valid output location.
            let (segment, status) = unsafe {
                let configuration = (*bridge).configuration;
                ((*bridge).segment, configuration(bridge, &raw mut list))
            };
            if segment != 0 {
                continue;
            }
            status.result().ok()?;
            let bus = root_bus(list)?;
            if buses.contains(bus) {
                return None;
            }
            buses.insert(bus);
        }
        buses.contains(0).then_some(buses)
    }

    /// The whole disk the loader was started from: the one whose device path
    /// begins the path of the partition holding the loader's image.
    pub fn boot_disk(&self) -> Option<BlockDisk> {
        let partition = self.device_path(self.image_device().ok()?)?;
        let disks = self.handles(&BLOCK_IO).iter().filter_map(|&handle| {
            self.whole_disk_media(handle)?;
            Some((handle, self.device_path(handle)?))
        });
        self.block_disk(device_path::whole_disk(partition, disks)?)
    }

    /// The block protocol and media of `handle`, when it is a whole disk of
    /// 512-byte blocks present in the machine.
    fn whole_disk_media(&self, handle: Handle) -> Option<(*mut BlockIo, &'static Media)> {
        let io: *mut BlockIo = self.protocol(handle, &BLOCK_IO).ok()?;
        // SAFETY: `io` is null or a block protocol returned by the firmware, whose media
        // pointer is null or valid.
        let media = unsafe { io.as_ref()?.media.as_ref()? };
        let whole = media.present != 0
            && media.logical_partition == 0
            && media.block_size as usize == adkos_gpt::BLOCK
            && media.io_align as usize <= PAGE_SIZE;
        whole.then_some((io, media))
    }

    fn block_disk(&self, handle: Handle) -> Option<BlockDisk> {
        let (io, media) = self.whole_disk_media(handle)?;
        let bounce = self.allocate_pages(1).ok()?;
        Some(BlockDisk {
            io,
            media_id: media.id,
            last: media.last_block,
            bounce,
        })
    }

    /// The device path of `handle` without its end node, when the firmware
    /// gives one whose nodes are well formed and span at most
    /// [`device_path::MAX_LEN`] bytes.
    fn device_path(&self, handle: Handle) -> Option<&'static [u8]> {
        let path: *const u8 = self.protocol::<u8>(handle, &DEVICE_PATH).ok()?;
        if path.is_null() {
            return None;
        }
        let len = device_path::len(|at| {
            // SAFETY: a device path is a list of nodes, each giving its length in its
            // four-byte header, closed by an end node; `len` asks only for node starts
            // reached node by node, none past `MAX_LEN`.
            Some(unsafe { path.add(at).cast::<[u8; 4]>().read_unaligned() })
        })?;
        // SAFETY: the nodes before the end node span `len` bytes at `path`, which the
        // firmware keeps until boot services end.
        Some(unsafe { core::slice::from_raw_parts(path, len) })
    }

    /// The bytes of the file at `path` on the loader's partition; none for an empty file, as the
    /// firmware allocates no pages for it.
    pub fn read_file(&self, path: &str) -> Result<&'static [u8], Status> {
        self.with_file(path, FILE_MODE_READ, |file| self.read_all(file))
    }

    /// Writes each of `writes`, an offset and the bytes to put there, to
    /// the file at `path` on the loader's partition, flushing after each.
    pub fn write_file(&self, path: &str, writes: &[(usize, &[u8])]) -> Result<(), Status> {
        self.with_file(path, FILE_MODE_READ | FILE_MODE_WRITE, |file| {
            writes
                .iter()
                .try_for_each(|&(offset, bytes)| Self::write_at(file, offset, bytes))
        })
    }

    /// What `work` does with the file at `path`, open in `mode` meanwhile.
    fn with_file<T>(
        &self,
        path: &str,
        mode: u64,
        work: impl FnOnce(*mut File) -> Result<T, Status>,
    ) -> Result<T, Status> {
        let file = self.open(&file_name(path)?, mode)?;
        let done = work(file);
        // SAFETY: `file` was opened by the firmware and is closed once.
        unsafe { ((*file).close)(file) };
        done
    }

    fn write_at(file: *mut File, offset: usize, bytes: &[u8]) -> Result<(), Status> {
        let offset = u64::try_from(offset).map_err(|_| Status::INVALID_PARAMETER)?;
        let mut size = bytes.len();
        // SAFETY: `file` is an open file and `bytes` holds `size` bytes.
        unsafe {
            ((*file).set_position)(file, offset).result()?;
            ((*file).write)(file, &raw mut size, bytes.as_ptr()).result()?;
            ((*file).flush)(file).result()?;
        }
        if size == bytes.len() {
            Ok(())
        } else {
            Err(Status::DEVICE_ERROR)
        }
    }

    /// Whether the variable `name` of `vendor`, a GUID in its byte order,
    /// holds exactly `value`.
    pub fn variable_holds(&self, name: &str, vendor: [u8; 16], value: &[u8]) -> bool {
        let (Some(runtime), Some(name)) = (self.runtime(), variable_name(name)) else {
            return false;
        };
        let Ok(held) = self.allocate_pages(value.len().saturating_add(1).div_ceil(PAGE_SIZE))
        else {
            return false;
        };
        let (status, _, size) = read_variable(runtime, &Guid::from_bytes(vendor), &name, held);
        status.result().is_ok() && held.get(..size) == Some(value)
    }

    /// Passes `write`, an authenticated write the firmware checks, to the
    /// variable `name` of `vendor`, a GUID in its byte order.
    pub fn set_authenticated(
        &self,
        name: &str,
        vendor: [u8; 16],
        write: &[u8],
    ) -> Result<(), Status> {
        let runtime = self.runtime().ok_or(Status::UNSUPPORTED)?;
        let name = variable_name(name).ok_or(Status::INVALID_PARAMETER)?;
        // SAFETY: the name is null terminated UTF-16, the GUID is valid and `write` lives
        // across the call.
        unsafe {
            (runtime.set_variable)(
                name.as_ptr(),
                &Guid::from_bytes(vendor),
                adkos_secure_boot::ATTRIBUTES,
                write.len(),
                write.as_ptr().cast(),
            )
        }
        .result()
    }

    /// The device holding the loader's image: the partition it was read from.
    fn image_device(&self) -> Result<Handle, Status> {
        let image: *mut LoadedImage = self.protocol(self.image, &LOADED_IMAGE)?;
        // SAFETY: `image` is the loaded image protocol returned by the firmware.
        Ok(unsafe { (*image).device_handle })
    }

    fn open(&self, name: &[u16], mode: u64) -> Result<*mut File, Status> {
        let device = self.image_device()?;
        let file_system: *mut SimpleFileSystem = self.protocol(device, &SIMPLE_FILE_SYSTEM)?;
        let mut root = ptr::null_mut();
        // SAFETY: `file_system` is a protocol interface returned by the firmware for this device.
        unsafe { ((*file_system).open_volume)(file_system, &raw mut root) }.result()?;
        let root = present(root)?;
        let mut file = ptr::null_mut();
        let status =
            // SAFETY: `root` is an open directory and `name` is null terminated UTF-16.
            unsafe { ((*root).open)(root, &raw mut file, name.as_ptr(), mode, 0) };
        // SAFETY: `root` was opened above and is closed once.
        unsafe { ((*root).close)(root) };
        status.result()?;
        present(file)
    }

    fn read_all(&self, file: *mut File) -> Result<&'static [u8], Status> {
        let mut size = 0;
        // SAFETY: `file` is an open file and the outputs are valid locations.
        unsafe {
            ((*file).set_position)(file, END_OF_FILE).result()?;
            ((*file).get_position)(file, &raw mut size).result()?;
            ((*file).set_position)(file, 0).result()?;
        }
        let size = usize::try_from(size).map_err(|_| Status::LOAD_ERROR)?;
        if size == 0 {
            return Ok(&[]);
        }
        let buffer = self.allocate_pages(size.div_ceil(PAGE_SIZE))?;
        let mut read = size;
        // SAFETY: the buffer has room for `read` bytes, which the firmware never exceeds.
        unsafe { ((*file).read)(file, &raw mut read, buffer.as_mut_ptr()) }.result()?;
        let buffer: &'static [u8] = buffer;
        buffer
            .get(..size)
            .filter(|_| read == size)
            .ok_or(Status::LOAD_ERROR)
    }

    fn protocol<T>(&self, handle: Handle, guid: &Guid) -> Result<*mut T, Status> {
        let mut interface = ptr::null_mut();
        // SAFETY: `handle` and `guid` are valid and `interface` is a valid output location.
        unsafe { (self.boot_services.handle_protocol)(handle, guid, &raw mut interface) }
            .result()?;
        present(interface.cast())
    }

    pub fn memory_map_buffer(&self) -> Result<MemoryMap, Status> {
        let (mut size, mut key, mut descriptor_size, mut version) = (0, 0, 0, 0);
        // SAFETY: a null buffer with size zero asks the firmware for the required size only.
        let status = unsafe {
            (self.boot_services.get_memory_map)(
                &raw mut size,
                ptr::null_mut(),
                &raw mut key,
                &raw mut descriptor_size,
                &raw mut version,
            )
        };
        if status != Status::BUFFER_TOO_SMALL || descriptor_size == 0 {
            return Err(status);
        }
        let pages = descriptor_size
            .checked_mul(32)
            .and_then(|slack| size.checked_add(slack))
            .ok_or(Status::OUT_OF_RESOURCES)?
            .div_ceil(PAGE_SIZE);
        let buffer = self.allocate_pages(pages)?;
        Ok(MemoryMap {
            buffer,
            size: 0,
            descriptor_size,
        })
    }

    pub fn read_memory_map(&self, map: &mut MemoryMap) -> Result<usize, Status> {
        let (mut size, mut key, mut version) = (map.buffer.len(), 0, 0);
        // SAFETY: the buffer is writable and `size` holds its length in bytes.
        unsafe {
            (self.boot_services.get_memory_map)(
                &raw mut size,
                map.buffer.as_mut_ptr(),
                &raw mut key,
                &raw mut map.descriptor_size,
                &raw mut version,
            )
        }
        .result()?;
        if size > map.buffer.len() || map.descriptor_size == 0 {
            return Err(Status::LOAD_ERROR);
        }
        map.size = size;
        Ok(key)
    }

    pub fn exit_boot_services(self, mut map: MemoryMap) -> Result<MemoryMap, Status> {
        let mut last = Status::INVALID_PARAMETER;
        for _ in 0..3 {
            let key = self.read_memory_map(&mut map)?;
            // SAFETY: `key` comes from the latest memory map read, as the specification requires.
            last = unsafe { (self.boot_services.exit_boot_services)(self.image, key) };
            if last == Status::SUCCESS {
                return Ok(map);
            }
        }
        Err(last)
    }
}

impl Firmware {
    /// Allocates `pages` pages that the kernel keeps, see [`Kept`]. Fails
    /// once [`Firmware::take_kept`] has handed the list over.
    pub fn allocate_kept(&self, pages: usize) -> Result<&'static mut [u8], Status> {
        let mut kept = self.kept.borrow_mut();
        if kept.taken {
            return Err(Status::UNSUPPORTED);
        }
        if kept.len == kept.ranges.len() {
            let grown = self.allocate_array(
                kept.len.saturating_mul(2).max(KEPT_PER_PAGE),
                Kept::default(),
            )?;
            for (new, old) in grown.iter_mut().zip(kept.ranges.iter()) {
                *new = *old;
            }
            kept.ranges = grown;
        }
        let memory = self.allocate_pages(pages)?;
        let index = kept.len;
        let slot = kept.ranges.get_mut(index).ok_or(Status::OUT_OF_RESOURCES)?;
        *slot = Kept {
            start: memory.as_ptr().addr() as u64,
            pages: pages as u64,
        };
        kept.len = index.saturating_add(1);
        Ok(memory)
    }

    /// Every range allocated with [`Firmware::allocate_kept`], once all are
    /// allocated: the list closes, and an empty one is all a second call gets.
    pub fn take_kept(&self) -> &'static [Kept] {
        let mut kept = self.kept.borrow_mut();
        kept.taken = true;
        let len = kept.len;
        let ranges: &'static mut [Kept] = core::mem::take(&mut kept.ranges);
        let ranges: &'static [Kept] = ranges;
        ranges.get(..len).unwrap_or_default()
    }

    pub fn allocate_array<T: Copy>(
        &self,
        len: usize,
        value: T,
    ) -> Result<&'static mut [T], Status> {
        Self::fill_array(len, value, |pages| self.allocate_pages(pages))
    }

    /// [`Self::allocate_array`] in pages the kernel keeps, see [`Kept`].
    pub fn allocate_kept_array<T: Copy>(
        &self,
        len: usize,
        value: T,
    ) -> Result<&'static mut [T], Status> {
        Self::fill_array(len, value, |pages| self.allocate_kept(pages))
    }

    fn fill_array<T: Copy>(
        len: usize,
        value: T,
        allocate: impl FnOnce(usize) -> Result<&'static mut [u8], Status>,
    ) -> Result<&'static mut [T], Status> {
        const { assert!(align_of::<T>() <= PAGE_SIZE) };
        let bytes = len
            .checked_mul(size_of::<T>())
            .ok_or(Status::INVALID_PARAMETER)?;
        let memory = allocate(bytes.div_ceil(PAGE_SIZE).max(1))?;
        let base = memory.as_mut_ptr().cast::<T>();
        for index in 0..len {
            // SAFETY: the allocation holds at least `len` values of `T`, aligned to a page.
            unsafe { base.add(index).write(value) };
        }
        // SAFETY: every one of the `len` values was initialized above.
        Ok(unsafe { core::slice::from_raw_parts_mut(base, len) })
    }
}

/// The root bus in the resource descriptors at `list`, which the firmware
/// keeps at its own address and closes with an end tag.
fn root_bus(list: *const u8) -> Option<u8> {
    let list = list.expose_provenance() as u64;
    resources::root_bus(|at| {
        let at = list.checked_add(at as u64)?;
        let tag = Tables.read(at, 1)?;
        if tag == [resources::END_TAG] {
            return None;
        }
        Tables
            .read(at, resources::DESCRIPTOR)?
            .first_chunk()
            .copied()
    })
}

/// Reads the variable `name`, null terminated, of `vendor` into `value`: the
/// firmware's answer, the variable's attributes and its size.
fn read_variable(
    runtime: &RuntimeServices,
    vendor: &Guid,
    name: &[u16],
    value: &mut [u8],
) -> (Status, u32, usize) {
    let (mut attributes, mut size) = (0, value.len());
    // SAFETY: the name is null terminated UTF-16, the GUID is valid, `attributes` is a valid
    // output location and `value` holds `size` bytes.
    let status = unsafe {
        (runtime.get_variable)(
            name.as_ptr(),
            vendor,
            &raw mut attributes,
            &raw mut size,
            value.as_mut_ptr().cast(),
        )
    };
    (status, attributes, size)
}

/// `pointer`, or an error when the firmware reported success but handed
/// back a null pointer, so the loader never dereferences one.
fn present<T>(pointer: *mut T) -> Result<*mut T, Status> {
    if pointer.is_null() {
        Err(Status::LOAD_ERROR)
    } else {
        Ok(pointer)
    }
}
