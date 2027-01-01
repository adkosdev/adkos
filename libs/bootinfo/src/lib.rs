//! Attack: `libs/bootinfo/src/proofs.rs::covered_bytes_lie_inside_a_range`

#![no_std]
#![forbid(unsafe_code)]

pub mod rate;

use core::fmt;
use core::ops::Range;
use core::time::Duration;

use adkos_bytes::{Fields, be, le};
use der::DateTime;

pub const MAGIC: u64 = le::u64(*b"adkosBI\0");
pub const VERSION: u32 = 17;
/// From this version on fields are only appended, so a kernel accepts any
/// later version and reads the fields it knows; a loader on the ESP can then
/// boot every slot built since.
pub const MINIMUM_VERSION: u32 = 6;
pub const PAGE_SIZE: u64 = 4096;
/// The first version with the SMBIOS entry point and the firmware clock.
const MACHINE_VERSION: u32 = 7;
/// The first version with the key list version and security floor in force.
const RELEASE_VERSION: u32 = 8;
/// The first version with the Secure Boot state and the TPM event log.
const SECURE_BOOT_VERSION: u32 = 9;
/// The first version with the loader the release was signed with.
const LOADER_VERSION: u32 = 10;
/// The first version that says whether the loader booted an install image.
const INSTALL_VERSION: u32 = 11;
/// The first version with [`BootInfo::mode`].
const MODE_VERSION: u32 = 12;
/// The first version with [`BootInfo::counter_hz`].
const COUNTER_VERSION: u32 = 13;
/// The first version with [`BootInfo::root_buses`].
const ROOT_BUSES_VERSION: u32 = 14;
/// The first version with [`BootInfo::random`].
const RANDOM_VERSION: u32 = 15;
/// The first version with [`BootInfo::devicetree`].
const DEVICETREE_VERSION: u32 = 16;
/// The first version with [`BootInfo::loader_started`].
const STARTED_VERSION: u32 = 17;
/// [`BootInfo::mode`] of a machine installed with every device behind an
/// IOMMU.
pub const STRICT: u32 = 0;
/// [`BootInfo::mode`] of a machine installed without an IOMMU.
pub const NO_IOMMU: u32 = 1;
/// [`BootInfo::mode`] of a machine installed with an IOMMU and a TPM that
/// may be a chip of its own and cannot prove it is genuine.
pub const UNPROVEN_TPM: u32 = 2;
/// The largest TPM event log the loader copies and the kernel accepts:
/// firmware usually reserves 64 KiB for it.
pub const MAX_EVENT_LOG: usize = 1 << 20;
/// The largest loader the kernel accepts: a staged payload's limit
/// (`adkos_secure_boot::staging`).
pub const MAX_LOADER: usize = 2 << 20;
/// The largest Devicetree blob the loader copies and the kernel accepts;
/// a machine's blob is usually well under 256 KiB.
pub const MAX_DEVICETREE: usize = 2 << 20;
/// The magic number a flattened Devicetree blob starts with, big-endian.
const DEVICETREE_MAGIC: u32 = 0xd00d_feed;
/// The size of a flattened Devicetree header, version 17.
const DEVICETREE_HEADER: usize = 40;

/// The size a flattened Devicetree blob gives in the first 8 bytes of its
/// header, or `None` when they do not start one, or the size is below a
/// header's or above [`MAX_DEVICETREE`].
#[must_use]
pub fn devicetree_size(header: [u8; 8]) -> Option<usize> {
    let [m0, m1, m2, m3, s0, s1, s2, s3] = header;
    let size = usize::try_from(be::u32([s0, s1, s2, s3])).ok()?;
    (be::u32([m0, m1, m2, m3]) == DEVICETREE_MAGIC
        && (DEVICETREE_HEADER..=MAX_DEVICETREE).contains(&size))
    .then_some(size)
}
/// The most digests one event log entry carries: one for each algorithm
/// [`digest_size`] knows.
const MAX_DIGESTS: usize = 5;
pub const PHYSICAL_OFFSET: u64 = 0xffff_8000_0000_0000;
pub const MINIMUM_PHYSICAL_WINDOW: u64 = 1 << 32;
pub const PHYSICAL_WINDOW_AREA: u64 = 1 << 46;

/// Where the firmware describes the machine's hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Description {
    /// The ACPI root system description pointer.
    Acpi(u64),
    /// The loader's copy of a flattened Devicetree blob, by its virtual
    /// address in the physical memory window.
    Devicetree(Span),
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub memory_map: Span,
    pub command_line: Span,
    pub initrd: Span,
    pub keys: Span,
    pub display: Display,
    pub physical_offset: u64,
    pub acpi_rsdp: u64,
    /// Token of the base slot booted (`adkos_gpt::Partition::token`), 0 for the ESP files.
    pub base_slot: u64,
    /// Physical address of the SMBIOS entry point, or 0; see [`Self::smbios`].
    pub smbios: u64,
    /// The firmware clock when the loader ran; see [`Self::clock`].
    pub clock: Clock,
    /// The key list version and security floor the loader enforced; see
    /// [`Self::release`].
    pub release: Release,
    /// The firmware's Secure Boot state; see [`Self::secure_boot`].
    pub secure_boot: SecureBoot,
    /// A copy of the TPM event log in the TCG2 crypto-agile format, as the
    /// firmware kept it when the loader finished measuring; empty without
    /// one. See [`Self::event_log`].
    pub event_log: Span,
    /// The loader the release signature covers: the copy in the base slot,
    /// or the file at the removable-media path on the ESP. See [`Self::loader`].
    pub loader: Span,
    /// 1 when the loader booted an install image: a disk with base slots but
    /// no data partition. See [`Self::install_image`].
    pub install_image: u32,
    /// [`NO_IOMMU`] when the disk booted was installed in the `no-iommu`
    /// mode, [`UNPROVEN_TPM`] in the `unproven-tpm` one, [`STRICT`] in the
    /// `strict` one. See [`Self::mode`].
    pub mode: u32,
    /// Ticks per second of the CPU's free-running counter (the TSC on
    /// `x86_64`), as the loader measured it across the firmware's `Stall`
    /// service, or 0. See [`Self::counter_hz`].
    pub counter_hz: u64,
    /// The root buses of PCI segment 0, or [`Buses::EMPTY`] when the
    /// firmware did not list them all. See [`Self::root_buses`].
    pub root_buses: Buses,
    /// Random bytes of the TPM and the firmware, hashed together, or zeros
    /// when neither gave any; the kernel erases them once used. See
    /// [`Self::random`].
    pub random: [u8; 32],
    /// A copy of the flattened Devicetree blob the firmware lists; empty
    /// without one. See [`Self::description`].
    pub devicetree: Span,
    /// The CPU's free-running counter when the loader started. See
    /// [`Self::loader_started`].
    pub loader_started: u64,
}

impl BootInfo {
    #[must_use]
    pub const fn new(
        memory_map: Span,
        command_line: Span,
        initrd: Span,
        keys: Span,
        display: Display,
        acpi_rsdp: u64,
        base_slot: u64,
    ) -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            memory_map,
            command_line,
            initrd,
            keys,
            display,
            physical_offset: PHYSICAL_OFFSET,
            acpi_rsdp,
            base_slot,
            smbios: 0,
            clock: Clock::UNKNOWN,
            release: Release::UNKNOWN,
            secure_boot: SecureBoot::UNKNOWN,
            event_log: Span { address: 0, len: 0 },
            loader: Span { address: 0, len: 0 },
            install_image: 0,
            mode: STRICT,
            counter_hz: 0,
            root_buses: Buses::EMPTY,
            random: [0; 32],
            devicetree: Span { address: 0, len: 0 },
            loader_started: 0,
        }
    }

    /// The SMBIOS entry point, or 0 when the firmware lists none or the
    /// loader predates the field.
    #[must_use]
    pub fn smbios(&self) -> u64 {
        if self.version >= MACHINE_VERSION {
            self.smbios
        } else {
            0
        }
    }

    /// The firmware clock when the loader ran, if it gave one.
    #[must_use]
    pub fn clock(&self) -> Option<Clock> {
        (self.version >= MACHINE_VERSION && self.clock != Clock::UNKNOWN).then_some(self.clock)
    }

    /// The key list version and security floor the loader enforced, if it
    /// gave them.
    #[must_use]
    pub fn release(&self) -> Option<Release> {
        (self.version >= RELEASE_VERSION && self.release != Release::UNKNOWN)
            .then_some(self.release)
    }

    /// The firmware's Secure Boot state, if the loader read it.
    #[must_use]
    pub fn secure_boot(&self) -> Option<SecureBoot> {
        (self.version >= SECURE_BOOT_VERSION && self.secure_boot != SecureBoot::UNKNOWN)
            .then_some(self.secure_boot)
    }

    /// The copy of the TPM event log, if the loader made one.
    #[must_use]
    pub fn event_log(&self) -> Option<Span> {
        let len = self.event_log.len;
        (self.version >= SECURE_BOOT_VERSION && len != 0 && len <= MAX_EVENT_LOG as u64)
            .then_some(self.event_log)
    }

    /// The loader the release signature covers, if the loader passed it.
    #[must_use]
    pub fn loader(&self) -> Option<Span> {
        let len = self.loader.len;
        (self.version >= LOADER_VERSION && len != 0 && len <= MAX_LOADER as u64)
            .then_some(self.loader)
    }

    /// Whether the loader booted an install image; never from a loader that
    /// predates the field.
    #[must_use]
    pub const fn install_image(&self) -> bool {
        self.version >= INSTALL_VERSION && self.install_image == 1
    }

    /// The mode the disk booted was installed in: [`STRICT`] from a loader
    /// that predates the field, `None` for a value this kernel does not
    /// know, with which it starts neither `files` nor `users`.
    #[must_use]
    pub const fn mode(&self) -> Option<u32> {
        if self.version < MODE_VERSION {
            return Some(STRICT);
        }
        match self.mode {
            STRICT | NO_IOMMU | UNPROVEN_TPM => Some(self.mode),
            _ => None,
        }
    }

    /// The counter frequency the loader measured, or `None` from a loader
    /// that predates the field or could not measure it.
    #[must_use]
    pub const fn counter_hz(&self) -> Option<u64> {
        if self.version < COUNTER_VERSION || self.counter_hz == 0 {
            None
        } else {
            Some(self.counter_hz)
        }
    }

    /// What the CPU's free-running counter read when the loader started, or
    /// `None` from a loader that predates the field.
    #[must_use]
    pub fn loader_started(&self) -> Option<u64> {
        (self.version >= STARTED_VERSION).then_some(self.loader_started)
    }

    /// The root buses of PCI segment 0, or `None` from a loader that
    /// predates the field or could not learn them all.
    #[must_use]
    pub fn root_buses(&self) -> Option<Buses> {
        (self.version >= ROOT_BUSES_VERSION && self.root_buses != Buses::EMPTY)
            .then_some(self.root_buses)
    }

    /// The random bytes of the TPM and the firmware, or `None` from a loader
    /// that predates the field or got none.
    #[must_use]
    pub fn random(&self) -> Option<&[u8; 32]> {
        (self.version >= RANDOM_VERSION && self.random != [0; 32]).then_some(&self.random)
    }

    /// Where the firmware describes the machine: its ACPI tables when it
    /// lists them, which take precedence, else its Devicetree blob. adkos
    /// keeps no description of its own for any machine.
    #[must_use]
    pub fn description(&self) -> Option<Description> {
        if self.acpi_rsdp != 0 {
            Some(Description::Acpi(self.acpi_rsdp))
        } else if self.version >= DEVICETREE_VERSION
            && self.devicetree.len != 0
            && self.devicetree.len <= MAX_DEVICETREE as u64
        {
            Some(Description::Devicetree(self.devicetree))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn is_compatible(&self) -> bool {
        self.magic == MAGIC && self.version >= MINIMUM_VERSION
    }
}

/// The size of the TPM event log entry that `read` gives, by offset and
/// length from the entry's start: a `TCG_PCR_EVENT2` of the crypto-agile
/// format, or, when `first`, the `TCG_PCClientPCREvent` that starts the log
/// (TCG PC Client Platform Firmware Profile, 10.2). `None` for a digest
/// algorithm it does not know, more than five digests, an entry
/// larger than [`MAX_EVENT_LOG`] or one `read` cannot give.
#[must_use]
pub fn event_size<'a>(
    read: impl Fn(usize, usize) -> Option<&'a [u8]>,
    first: bool,
) -> Option<usize> {
    let number = |at: usize| usize::try_from(Fields::new(read(at, 4)?).u32_le(0)?).ok();
    let digests_end = if first {
        8 + 20
    } else {
        let count = number(8).filter(|count| *count <= MAX_DIGESTS)?;
        (0..count).try_fold(12usize, |at, _| {
            let size = digest_size(Fields::new(read(at, 2)?).u16_le(0)?)?;
            at.checked_add(2)?.checked_add(size)
        })?
    };
    let data = number(digests_end)?;
    let size = digests_end.checked_add(4)?.checked_add(data)?;
    if size > MAX_EVENT_LOG {
        return None;
    }
    read(0, size).map(|_| size)
}

/// The digest size of the TPM algorithm `id`: SHA-1, SHA-256, SHA-384,
/// SHA-512 or SM3-256.
#[must_use]
pub const fn digest_size(id: u16) -> Option<usize> {
    match id {
        0x0004 => Some(20),
        0x000b | 0x0012 => Some(32),
        0x000c => Some(48),
        0x000d => Some(64),
        _ => None,
    }
}

/// The firmware's `SecureBoot` and `SetupMode` variables, 1 when set.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecureBoot {
    pub enabled: u8,
    pub setup_mode: u8,
}

impl SecureBoot {
    pub const UNKNOWN: Self = Self {
        enabled: u8::MAX,
        setup_mode: u8::MAX,
    };
}

/// A set of the buses of one PCI segment: bit `n % 64` of word `n / 64` is
/// bus `n`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buses([u64; 4]);

impl Buses {
    pub const EMPTY: Self = Self([0; 4]);

    pub fn insert(&mut self, bus: u8) {
        if let Some(word) = self.0.get_mut(usize::from(bus / 64)) {
            *word |= 1 << (bus % 64);
        }
    }

    #[must_use]
    pub fn contains(&self, bus: u8) -> bool {
        self.0
            .get(usize::from(bus / 64))
            .is_some_and(|word| word >> (bus % 64) & 1 != 0)
    }
}

impl fmt::Display for Buses {
    /// As `00,40`, or `unknown` when empty.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == Self::EMPTY {
            return formatter.write_str("unknown");
        }
        let mut separator = "";
        for bus in (0..=u8::MAX).filter(|&bus| self.contains(bus)) {
            write!(formatter, "{separator}{bus:02x}")?;
            separator = ",";
        }
        Ok(())
    }
}

/// The key list version and the security floor in force on this boot: the
/// lowest the loader would have accepted, which `users` keeps in the TPM.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    pub keys: u64,
    pub floor: u64,
}

impl Release {
    pub const UNKNOWN: Self = Self {
        keys: u64::MAX,
        floor: u64::MAX,
    };

    /// `TPM2_NV_Read` of the 16 bytes of the TPM's release index,
    /// `0x0180ad01`, with the owner hierarchy's empty password: the read the
    /// loader sends through TCG2.
    pub const TPM_READ: [u8; 35] = [
        0x80, 0x02, 0, 0, 0, 35, 0, 0, 0x01, 0x4e, 0x40, 0, 0, 0x01, 0x01, 0x80, 0xad, 0x01, 0, 0,
        0, 9, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 16, 0, 0,
    ];

    /// The values in the TPM's answer to [`Self::TPM_READ`]: `None` unless
    /// it is a successful read of 16 bytes.
    #[must_use]
    pub fn from_tpm(answer: &[u8]) -> Option<Self> {
        let (header, rest) = answer.split_first_chunk::<10>()?;
        let (_, rest) = rest.split_first_chunk::<4>()?;
        let (size, values) = rest.split_first_chunk::<2>()?;
        let tag = header.first_chunk::<2>();
        let code = header.last_chunk::<4>();
        if tag != Some(&[0x80, 0x02]) || code != Some(&[0; 4]) || *size != 16u16.to_be_bytes() {
            return None;
        }
        let (keys, rest) = values.split_first_chunk::<8>()?;
        let floor = rest.first_chunk::<8>()?;
        Some(Self {
            keys: be::u64(*keys),
            floor: be::u64(*floor),
        })
    }

    /// The index's contents for these values: the key list version, then
    /// the floor, each big-endian.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        let (keys, floor) = bytes.split_at_mut(8);
        keys.copy_from_slice(&self.keys.to_be_bytes());
        floor.copy_from_slice(&self.floor.to_be_bytes());
        bytes
    }
}

/// `TPM2_GetRandom` for 32 bytes, a SHA-256 digest, which every TPM returns
/// at once: the command the loader sends through TCG2.
pub const TPM_RANDOM: [u8; 12] = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x7b, 0, 32];

/// The random bytes in the TPM's answer to [`TPM_RANDOM`]: `None` unless it
/// is a success with exactly 32 of them.
#[must_use]
pub fn tpm_random(answer: &[u8]) -> Option<[u8; 32]> {
    const HEADER: [u8; 12] = [0x80, 0x01, 0, 0, 0, 44, 0, 0, 0, 0, 0, 32];
    answer.strip_prefix(&HEADER)?.try_into().ok()
}

/// The minutes of a day, the largest time zone of an `EFI_TIME`.
const DAY_MINUTES: i16 = 24 * 60;

/// A date and time as the firmware clock reads it, in UTC if the firmware says
/// its time zone; most PCs do not, and some keep local time.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl Clock {
    pub const UNKNOWN: Self = Self {
        year: 0,
        month: 0,
        day: 0,
        hour: 0,
        minute: 0,
        second: 0,
    };

    /// The clock if every field is in range, otherwise [`Self::UNKNOWN`].
    #[must_use]
    pub fn checked(self) -> Self {
        let valid = (1900..=9999).contains(&self.year)
            && (1..=12).contains(&self.month)
            && (1..=31).contains(&self.day)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60;
        if valid { self } else { Self::UNKNOWN }
    }

    /// A clock that reads the time of `zone` in UTC, which is `zone` minutes
    /// later, as the `TimeZone` of an `EFI_TIME` counts them. It is left as it
    /// is when that is more than a day, as a zone the firmware does not know
    /// is, and when either date is not a real one since 1970.
    #[must_use]
    pub fn in_utc(self, zone: i16) -> Self {
        if !(-DAY_MINUTES..=DAY_MINUTES).contains(&zone) {
            return self;
        }
        self.later(i64::from(zone).saturating_mul(60))
            .unwrap_or(self)
    }

    fn later(self, seconds: i64) -> Option<Self> {
        let since_1970 = self.since_1970()?.as_secs();
        let moved = Duration::from_secs(since_1970.checked_add_signed(seconds)?);
        let date = DateTime::from_unix_duration(moved).ok()?;
        Some(Self {
            year: date.year(),
            month: date.month(),
            day: date.day(),
            hour: date.hour(),
            minute: date.minutes(),
            second: date.seconds(),
        })
    }

    fn since_1970(self) -> Option<Duration> {
        let date = DateTime::new(
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
        );
        Some(date.ok()?.unix_duration())
    }

    /// The nanoseconds since 1970 when the clock reads UTC, or `None` for a
    /// date that is not a real one since then, or that they do not reach
    /// (past 2554).
    #[must_use]
    pub fn nanoseconds(self) -> Option<u64> {
        u64::try_from(self.since_1970()?.as_nanos()).ok()
    }

    /// The clock with these [`Self::digits`], if every field is in range.
    #[must_use]
    pub fn from_digits(digits: u64) -> Option<Self> {
        let field = |unit| {
            let field = digits.checked_div(unit).unwrap_or(0) % 100;
            u8::try_from(field).unwrap_or(u8::MAX)
        };
        let clock = Self {
            year: u16::try_from(digits / 10_000_000_000).ok()?,
            month: field(100_000_000),
            day: field(1_000_000),
            hour: field(10_000),
            minute: field(100),
            second: field(1),
        };
        (clock.checked() != Self::UNKNOWN).then_some(clock)
    }

    /// The clock as one decimal number, `20261206140209` for
    /// 2026-12-06 14:02:09.
    #[must_use]
    pub fn digits(self) -> u64 {
        [self.month, self.day, self.hour, self.minute, self.second]
            .into_iter()
            .fold(u64::from(self.year), |digits, field| {
                digits.saturating_mul(100).saturating_add(field.into())
            })
    }
}

impl fmt::Display for Clock {
    /// As `2026-12-06 14:02:09`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Span {
    pub address: u64,
    pub len: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Display {
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
}

impl Display {
    pub const NONE: Self = Self {
        base: 0,
        size: 0,
        width: 0,
        height: 0,
        stride: 0,
        format: DisplayFormat::None as u32,
    };

    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.format != DisplayFormat::None as u32
            && self.width > 0
            && self.height > 0
            && self.stride >= self.width
            && self.shown().is_some_and(|bytes| bytes <= self.size)
            && self.base.is_multiple_of(PAGE_SIZE)
    }

    /// This display without the memory past the pages its picture takes: a
    /// firmware's size may reach other devices' registers.
    #[must_use]
    pub fn trimmed(self) -> Self {
        let pages = self
            .shown()
            .and_then(|bytes| bytes.checked_next_multiple_of(PAGE_SIZE));
        Self {
            size: pages.map_or(self.size, |pages| self.size.min(pages)),
            ..self
        }
    }

    /// The bytes the picture takes, at 4 per pixel.
    fn shown(&self) -> Option<u64> {
        u64::from(self.stride)
            .checked_mul(u64::from(self.height))?
            .checked_mul(4)
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayFormat {
    None = 0,
    Rgb = 1,
    Bgr = 2,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryKind {
    Usable = 1,
    Kernel = 2,
    Bootloader = 3,
    AcpiReclaimable = 4,
    AcpiNonVolatile = 5,
    FirmwareRuntime = 6,
    Reserved = 7,
    Defective = 8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: u64,
    pub pages: u64,
    pub kind: MemoryKind,
}

impl MemoryRegion {
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.pages.saturating_mul(PAGE_SIZE)
    }

    #[must_use]
    pub const fn end(&self) -> u64 {
        self.start.saturating_add(self.bytes())
    }

    const fn continues_with(&self, next: &Self) -> bool {
        self.kind as u32 == next.kind as u32 && self.end() == next.start
    }

    /// Grows to cover `next` when it continues this region; false otherwise.
    fn absorb(&mut self, next: &Self) -> bool {
        match self.pages.checked_add(next.pages) {
            Some(pages) if self.continues_with(next) => {
                self.pages = pages;
                true
            }
            _ => false,
        }
    }
}

/// Marks the loader's memory among `regions[..len]` that lies in `pages`
/// pages at `start` as the kernel's and returns the new length. A region it
/// splits puts the loader's pieces left over in the slots after `len`; when
/// they run out, the whole region becomes the kernel's, which wastes memory
/// but never lets the kernel reuse its own pages.
fn claim(regions: &mut [MemoryRegion], len: usize, start: u64, pages: u64) -> usize {
    let end = start.saturating_add(pages.saturating_mul(PAGE_SIZE));
    let (room, mut grown) = (regions.len(), len);
    for index in 0..len {
        let Some(region) = regions.get_mut(index) else {
            break;
        };
        let whole = *region;
        let (from, to) = (whole.start.max(start), whole.end().min(end));
        if whole.kind != MemoryKind::Bootloader || from >= to {
            continue;
        }
        let left = [(whole.start, from), (to, whole.end())]
            .map(|(low, high)| (low < high).then_some((low, high)));
        let needed = left.iter().flatten().count();
        if grown.saturating_add(needed) > room {
            region.kind = MemoryKind::Kernel;
            continue;
        }
        *region = piece(from, to, MemoryKind::Kernel);
        for (left_start, left_end) in left.into_iter().flatten() {
            if let Some(slot) = regions.get_mut(grown) {
                *slot = piece(left_start, left_end, MemoryKind::Bootloader);
                grown = grown.saturating_add(1);
            }
        }
    }
    grown
}

const fn piece(start: u64, end: u64, kind: MemoryKind) -> MemoryRegion {
    MemoryRegion {
        start,
        pages: end.saturating_sub(start) / PAGE_SIZE,
        kind,
    }
}

/// The memory map the kernel gets from the firmware's `regions[..len]`:
/// on whole pages, sorted, merged and without overlaps, where the shared
/// pages of two regions take the kind that is not free, with the loader's
/// memory in each page-aligned `(start, pages)` of `kept` marked as the
/// kernel's. `regions` needs `len` free slots after `len` for the pieces
/// overlaps split off, and two more for each kept range, for the loader's
/// pieces it splits off. Returns the new length.
pub fn kernel_map(
    regions: &mut [MemoryRegion],
    len: usize,
    kept: impl IntoIterator<Item = (u64, u64)>,
) -> usize {
    let firmware = regions.get_mut(..len).unwrap_or_default();
    for region in firmware.iter_mut() {
        *region = whole_pages(*region);
    }
    let len = normalize(firmware);
    let len = separate(regions, len);
    let len = kept
        .into_iter()
        .fold(len, |len, (start, pages)| claim(regions, len, start, pages));
    normalize(regions.get_mut(..len).unwrap_or_default())
}

/// The start of the last page: no region reaches past it, since that page's
/// end does not fit in a `u64`.
const LAST_PAGE: u64 = u64::MAX - (PAGE_SIZE - 1);

/// `region` on whole pages below [`LAST_PAGE`]. Usable memory shrinks to the
/// pages it covers whole; any other grows to every page it touches, so that
/// rounding never frees a byte a descriptor keeps.
fn whole_pages(region: MemoryRegion) -> MemoryRegion {
    let end = region.end().min(LAST_PAGE);
    let (start, end) = if region.kind == MemoryKind::Usable {
        (
            region
                .start
                .checked_next_multiple_of(PAGE_SIZE)
                .unwrap_or(LAST_PAGE),
            end.saturating_sub(end % PAGE_SIZE),
        )
    } else {
        (
            region.start.saturating_sub(region.start % PAGE_SIZE),
            end.checked_next_multiple_of(PAGE_SIZE).unwrap_or(LAST_PAGE),
        )
    };
    piece(start, end, region.kind)
}

/// How much a region of `kind` keeps others out where two overlap: memory
/// is free only where every descriptor says so, the loader's memory holds
/// the kernel's pages, and ACPI's is freed once its tables are read. Reserved
/// space beats all, so no overlap makes memory of it and the kernel never
/// takes the [`physical_window`] for larger than the loader made it. Ties go by
/// the kind's number, so the order of the descriptors does not matter.
const fn rank(kind: MemoryKind) -> (u8, u32) {
    let rank = match kind {
        MemoryKind::Usable => 0,
        MemoryKind::AcpiReclaimable => 1,
        MemoryKind::Bootloader => 2,
        MemoryKind::Reserved => 4,
        _ => 3,
    };
    (rank, kind as u32)
}

/// The most descriptors that overlap one another, directly or through
/// others, that are split exactly; real firmware overlaps two or three.
const MOST_OVERLAPPING: usize = 8;

/// Splits overlapping regions among the sorted and merged `regions[..len]`,
/// on whole pages, until none overlap: where two do, the shared pages take
/// the kind that is not free (reserved over loader memory over ACPI
/// reclaimable over usable). A firmware map should have no overlaps, but one
/// that does must never make memory it reserves look free. A group of more
/// than [`MOST_OVERLAPPING`] becomes one region first (see [`collapse`]), so
/// each group takes a bounded number of splits and the work grows at most
/// with the square of the descriptors, not their cube. Each split may need a free slot
/// after `len`; without one, the higher rank keeps the rest of the two
/// regions too, which wastes memory but frees nothing reserved. Returns the
/// new length, sorted and merged.
fn separate(regions: &mut [MemoryRegion], len: usize) -> usize {
    let mut len = collapse(regions, len);
    let mut index = 0;
    while let Some(&[first, second]) = regions.get(index..len).and_then(<[_]>::first_chunk) {
        if first.end() <= second.start {
            index = index.saturating_add(1);
            continue;
        }
        let [before, mut shared, after] = split(first, second);
        if after.pages > 0 {
            if len < regions.len() {
                insert_sorted(regions, len, after);
                len = len.saturating_add(1);
            } else {
                shared = piece(shared.start, after.end(), shared.kind);
            }
        }
        if let Some(pair) = regions.get_mut(index..index.saturating_add(2)) {
            pair.copy_from_slice(&[before, shared]);
        }
    }
    normalize(regions.get_mut(..len).unwrap_or_default())
}

/// Puts `region` among the sorted `regions[..len]`, after every region that
/// starts no later, using the slot at `len`.
fn insert_sorted(regions: &mut [MemoryRegion], len: usize, region: MemoryRegion) {
    let sorted = regions.get(..len).unwrap_or_default();
    let at = sorted.partition_point(|other| other.start <= region.start);
    if let Some(moved) = regions.get_mut(at..=len) {
        moved.rotate_right(1);
        if let Some(slot) = moved.first_mut() {
            *slot = region;
        }
    }
}

/// Turns each group of more than [`MOST_OVERLAPPING`] regions among the
/// sorted `regions[..len]` that overlap one another into one region of the
/// highest [`rank`] among them, which wastes memory but frees nothing
/// reserved. Returns the new length, sorted and merged.
fn collapse(regions: &mut [MemoryRegion], len: usize) -> usize {
    let mut first = 0;
    while let Some(&head) = regions.get(first).filter(|_| first < len) {
        let (mut end, mut kind, mut last) = (head.end(), head.kind, first);
        while let Some(next) = regions
            .get(last.saturating_add(1))
            .filter(|next| last.saturating_add(1) < len && next.start < end)
        {
            end = end.max(next.end());
            kind = if rank(next.kind) > rank(kind) {
                next.kind
            } else {
                kind
            };
            last = last.saturating_add(1);
        }
        if last.saturating_sub(first) >= MOST_OVERLAPPING
            && let Some(group) = regions.get_mut(first..=last)
        {
            group.fill(piece(0, 0, kind));
            if let Some(slot) = group.first_mut() {
                *slot = piece(head.start, end, kind);
            }
        }
        first = last.saturating_add(1);
    }
    normalize(regions.get_mut(..len).unwrap_or_default())
}

/// The pages of `first` before `second`, the pages they share, which the
/// higher [`rank`] keeps, and the pages of the longer one after the shorter
/// ends; any may be empty.
fn split(first: MemoryRegion, second: MemoryRegion) -> [MemoryRegion; 3] {
    let winner = if rank(second.kind) > rank(first.kind) {
        second.kind
    } else {
        first.kind
    };
    let shared_end = first.end().min(second.end());
    let longer = if first.end() > second.end() {
        first
    } else {
        second
    };
    [
        piece(first.start, second.start, first.kind),
        piece(second.start, shared_end, winner),
        piece(shared_end, longer.end(), longer.kind),
    ]
}

fn normalize(regions: &mut [MemoryRegion]) -> usize {
    regions.sort_unstable_by_key(|region| region.start);
    let mut len: usize = 0;
    for index in 0..regions.len() {
        let Some(&region) = regions.get(index).filter(|region| region.pages > 0) else {
            continue;
        };
        let merged = len
            .checked_sub(1)
            .and_then(|last| regions.get_mut(last))
            .is_some_and(|last| last.absorb(&region));
        if !merged && let Some(slot) = regions.get_mut(len) {
            *slot = region;
            len = len.saturating_add(1);
        }
    }
    len
}

/// Whether `wanted` lies entirely inside the union of `ranges`, which may be unsorted, touch or overlap.
pub fn covers(ranges: &(impl Iterator<Item = Range<u64>> + Clone), wanted: &Range<u64>) -> bool {
    let mut cursor = wanted.start;
    while cursor < wanted.end {
        let reach = ranges
            .clone()
            .filter(|range| range.start <= cursor && cursor < range.end)
            .map(|range| range.end)
            .max();
        match reach {
            Some(end) => cursor = end,
            None => return false,
        }
    }
    true
}

/// The size of the physical window: whole gibibytes up to the end of the last of the `memory`
/// ranges, and at least [`MINIMUM_PHYSICAL_WINDOW`], or `None` past the address space. The caller
/// leaves out the space the firmware only reserves: PCs with an AMD CPU list a range just below
/// 1 TiB that holds no memory, and its page tables would take 4 MiB.
#[must_use]
pub fn physical_window(memory: impl Iterator<Item = Range<u64>>) -> Option<u64> {
    memory
        .map(|range| range.end)
        .fold(MINIMUM_PHYSICAL_WINDOW, u64::max)
        .checked_next_multiple_of(1 << 30)
}

/// Whether any of `ranges` shares a byte with `wanted`; an empty range inside
/// the other counts as one that does.
pub fn overlaps(mut ranges: impl Iterator<Item = Range<u64>>, wanted: &Range<u64>) -> bool {
    ranges.any(|range| range.start < wanted.end && wanted.start < range.end)
}

/// The address of the 4-byte device register at `offset` from `base`,
/// unless it reaches `limit` or shares a byte with any of `listed`.
pub fn unlisted_register(
    base: u64,
    offset: u64,
    mut listed: impl Iterator<Item = Range<u64>>,
    limit: u64,
) -> Option<u64> {
    let address = base.checked_add(offset)?;
    let end = address.checked_add(4).filter(|&end| end <= limit)?;
    let shared = |range: Range<u64>| range.start.max(address) < range.end.min(end);
    (!listed.any(shared)).then_some(address)
}

#[must_use]
pub const fn slide(random: Option<u64>, room: u64, align: u64) -> u64 {
    let (Some(value), Some(steps)) = (random, room.checked_div(align)) else {
        return 0;
    };
    let Some(slots) = steps.checked_add(1) else {
        return value;
    };
    match value.checked_rem(slots) {
        Some(slot) => slot.saturating_mul(align),
        None => 0,
    }
}

/// The start of the slot holding `address`, for slots of `slot` bytes laid
/// out from `first`: count from where a slid area really starts, never from
/// its unslid base. `None` below `first` or for empty slots.
#[must_use]
pub const fn slot_start(first: u64, slot: u64, address: u64) -> Option<u64> {
    let Some(offset) = address.checked_sub(first) else {
        return None;
    };
    match offset.checked_div(slot) {
        Some(index) => first.checked_add(index.saturating_mul(slot)),
        None => None,
    }
}

/// The largest framebuffer the kernel's boot screen maps, so the loader
/// never picks a mode with a larger one.
pub const MAX_FRAMEBUFFER: u64 = 64 << 20;

/// The preferred resolution an EDID block names in its first detailed
/// timing descriptor, which is the screen's native one, or `None` when the
/// block is too short, lacks the EDID header or starts with no timing there.
#[must_use]
pub fn edid_native(edid: &[u8]) -> Option<(u32, u32)> {
    const HEADER: [u8; 8] = [0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0];
    let timing = edid.get(54..72)?;
    let [
        clock_low,
        clock_high,
        width_low,
        _,
        width_high,
        height_low,
        _,
        height_high,
        ..,
    ] = *timing
    else {
        return None;
    };
    if edid.get(..8)? != HEADER || (clock_low, clock_high) == (0, 0) {
        return None;
    }
    let width = u32::from(width_low) | u32::from(width_high >> 4) << 8;
    let height = u32::from(height_low) | u32::from(height_high >> 4) << 8;
    (width > 0 && height > 0).then_some((width, height))
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod limits_tests;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn the_physical_window_ends_with_the_gibibyte_of_the_last_memory() {
        const GIB: u64 = 1 << 30;
        let window = |ends: &[u64]| physical_window(ends.iter().map(|&end| 0..end));
        assert_eq!(window(&[]), Some(4 * GIB));
        assert_eq!(window(&[GIB, 4 * GIB]), Some(4 * GIB));
        assert_eq!(window(&[4 * GIB + 1, GIB]), Some(5 * GIB));
        assert_eq!(window(&[u64::MAX]), None);
    }

    #[test]
    fn the_kernel_never_takes_the_window_for_larger_than_the_loader_made_it() {
        let window = |regions: &[MemoryRegion]| {
            let memory = regions
                .iter()
                .filter(|region| region.kind != MemoryKind::Reserved);
            physical_window(memory.map(|region| region.start..region.end()))
        };
        for kind in [MemoryKind::Defective, MemoryKind::FirmwareRuntime] {
            let mut regions = [region(0, 0, MemoryKind::Reserved); 20];
            regions[0] = region(0, 1 << 28, MemoryKind::Reserved);
            for (slot, start) in regions[1..9].iter_mut().zip((1 << 20..).step_by(1 << 20)) {
                *slot = region(start, 16, MemoryKind::Usable);
            }
            regions[9] = region(10 << 20, 16, kind);
            let loader = window(&regions[..10]);
            let len = kernel_map(&mut regions, 10, []);
            assert!(window(&regions[..len]) <= loader, "{kind:?}");
        }
    }

    const fn region(start: u64, pages: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, pages, kind }
    }

    #[test]
    fn a_trimmed_display_ends_with_its_picture_and_stays_as_usable() {
        let shown = Display {
            base: 0xc000_0000,
            size: 1280 * 800 * 4,
            width: 1280,
            height: 800,
            stride: 1280,
            format: DisplayFormat::Bgr as u32,
        };
        for (size, trimmed, usable) in [
            (1280 * 800 * 4, 0x3e_8000, true),
            (1 << 30, 0x3e_8000, true),
            (u64::MAX, 0x3e_8000, true),
            (4096, 4096, false),
        ] {
            let display = Display { size, ..shown };
            assert_eq!(display.trimmed().size, trimmed);
            assert_eq!(display.is_usable(), usable);
            assert_eq!(display.trimmed().is_usable(), usable);
        }
        let (width, height) = (1366, 3);
        let uneven = Display {
            size: 1 << 30,
            width,
            height,
            stride: 1366,
            ..shown
        };
        assert_eq!(uneven.trimmed().size, 5 * PAGE_SIZE);
        assert_eq!(Display::NONE.trimmed(), Display::NONE);
        let absurd = Display {
            stride: u32::MAX,
            height: u32::MAX,
            ..shown
        };
        assert_eq!(absurd.trimmed(), absurd);
        assert!(!absurd.is_usable());
        for (width, height, stride) in [(1280, 800, 1279), (0, 800, 1280), (1280, 0, 1280)] {
            let broken = Display {
                width,
                height,
                stride,
                ..shown
            };
            assert!(!broken.is_usable(), "{width}x{height} {stride}");
        }
    }

    #[test]
    fn claim_splits_the_loader_memory_around_the_kernel_pages() {
        let mut regions = [
            region(0x0000, 8, MemoryKind::Bootloader),
            region(0x8000, 2, MemoryKind::Usable),
            region(0, 0, MemoryKind::Reserved),
            region(0, 0, MemoryKind::Reserved),
        ];
        let len = claim(&mut regions, 2, 0x2000, 8);
        let len = normalize(&mut regions[..len]);
        assert_eq!(
            regions[..len],
            [
                region(0x0000, 2, MemoryKind::Bootloader),
                region(0x2000, 6, MemoryKind::Kernel),
                region(0x8000, 2, MemoryKind::Usable),
            ]
        );
    }

    #[test]
    fn claim_without_room_gives_the_kernel_the_whole_region() {
        let mut regions = [
            region(0x0000, 8, MemoryKind::Bootloader),
            region(0, 0, MemoryKind::Reserved),
        ];
        assert_eq!(claim(&mut regions, 1, 0x2000, 2), 1);
        assert_eq!(regions[0], region(0x0000, 8, MemoryKind::Kernel));
        let mut regions = [region(0x0000, 8, MemoryKind::Bootloader)];
        assert_eq!(claim(&mut regions, 1, 0x0000, 8), 1);
        assert_eq!(regions, [region(0x0000, 8, MemoryKind::Kernel)]);
    }

    #[test]
    fn claim_leaves_other_kinds_and_ranges_alone() {
        let mut regions = [
            region(0x0000, 2, MemoryKind::Usable),
            region(0x2000, 2, MemoryKind::Bootloader),
        ];
        assert_eq!(claim(&mut regions, 2, 0x0000, 2), 2);
        assert_eq!(claim(&mut regions, 2, 0x2000, 0), 2);
        assert_eq!(
            regions,
            [
                region(0x0000, 2, MemoryKind::Usable),
                region(0x2000, 2, MemoryKind::Bootloader),
            ]
        );
    }

    #[test]
    fn overlapping_regions_give_the_shared_pages_to_the_one_that_is_not_free() {
        let mut regions = [
            region(0x0000, 8, MemoryKind::Usable),
            region(0x2000, 2, MemoryKind::Reserved),
            region(0, 0, MemoryKind::Reserved),
        ];
        let len = separate(&mut regions, 2);
        assert_eq!(
            regions[..len],
            [
                region(0x0000, 2, MemoryKind::Usable),
                region(0x2000, 2, MemoryKind::Reserved),
                region(0x4000, 4, MemoryKind::Usable),
            ]
        );
    }

    #[test]
    fn overlaps_without_room_give_the_rest_to_the_one_that_is_not_free() {
        let mut regions = [
            region(0x0000, 8, MemoryKind::Usable),
            region(0x2000, 2, MemoryKind::Bootloader),
        ];
        let len = separate(&mut regions, 2);
        assert_eq!(
            regions[..len],
            [
                region(0x0000, 2, MemoryKind::Usable),
                region(0x2000, 6, MemoryKind::Bootloader),
            ]
        );
    }

    #[test]
    fn the_kernels_pages_outrank_the_loaders_where_they_overlap() {
        let mut regions = [
            region(0x0000, 2, MemoryKind::Kernel),
            region(0x1000, 2, MemoryKind::Bootloader),
            region(0, 0, MemoryKind::Reserved),
        ];
        let len = separate(&mut regions, 2);
        assert_eq!(
            regions[..len],
            [
                region(0x0000, 2, MemoryKind::Kernel),
                region(0x2000, 1, MemoryKind::Bootloader),
            ]
        );
    }

    #[test]
    fn an_overlap_with_nothing_after_it_keeps_the_free_slot_for_the_next() {
        let mut regions = [
            region(0x0000, 4, MemoryKind::Usable),
            region(0x2000, 2, MemoryKind::Reserved),
            region(0x6000, 4, MemoryKind::Usable),
            region(0x7000, 1, MemoryKind::Reserved),
            region(0, 0, MemoryKind::Reserved),
        ];
        let len = separate(&mut regions, 4);
        assert_eq!(
            regions[..len],
            [
                region(0x0000, 2, MemoryKind::Usable),
                region(0x2000, 2, MemoryKind::Reserved),
                region(0x6000, 1, MemoryKind::Usable),
                region(0x7000, 1, MemoryKind::Reserved),
                region(0x8000, 2, MemoryKind::Usable),
            ]
        );
    }

    #[test]
    fn regions_that_only_touch_are_never_collapsed() {
        let mut regions = [region(0, 0, MemoryKind::Reserved); 18];
        for (index, slot) in regions.iter_mut().take(9).enumerate() {
            let kind = if index % 2 == 0 {
                MemoryKind::Usable
            } else {
                MemoryKind::Reserved
            };
            *slot = region(0x1000 * index as u64, 1, kind);
        }
        let firmware = regions;
        let len = separate(&mut regions, 9);
        assert_eq!(regions[..len], firmware[..9]);
    }

    #[test]
    fn the_kernel_map_has_no_overlaps_and_keeps_the_kernel_pages() {
        let mut regions = [region(0, 0, MemoryKind::Reserved); 8];
        regions[..3].copy_from_slice(&[
            region(0x0000, 16, MemoryKind::Usable),
            region(0x4000, 4, MemoryKind::Bootloader),
            region(0x0000, 1, MemoryKind::AcpiNonVolatile),
        ]);
        let len = kernel_map(&mut regions, 3, [(0x5000, 2)]);
        assert_eq!(
            regions[..len],
            [
                region(0x0000, 1, MemoryKind::AcpiNonVolatile),
                region(0x1000, 3, MemoryKind::Usable),
                region(0x4000, 1, MemoryKind::Bootloader),
                region(0x5000, 2, MemoryKind::Kernel),
                region(0x7000, 1, MemoryKind::Bootloader),
                region(0x8000, 8, MemoryKind::Usable),
            ]
        );
    }

    #[test]
    fn kernel_pages_the_firmware_also_calls_acpi_reclaimable_stay_the_kernels() {
        let mut regions = [region(0, 0, MemoryKind::Reserved); 6];
        regions[..2].copy_from_slice(&[
            region(0x0000, 4, MemoryKind::AcpiReclaimable),
            region(0x1000, 2, MemoryKind::Bootloader),
        ]);
        let len = kernel_map(&mut regions, 2, [(0x1000, 2)]);
        assert_eq!(
            regions[..len],
            [
                region(0x0000, 1, MemoryKind::AcpiReclaimable),
                region(0x1000, 2, MemoryKind::Kernel),
                region(0x3000, 1, MemoryKind::AcpiReclaimable),
            ]
        );
    }

    #[test]
    fn unaligned_regions_round_so_that_usable_memory_never_grows() {
        let mut regions = [region(0, 0, MemoryKind::Reserved); 4];
        regions[..2].copy_from_slice(&[
            region(0x0800, 8, MemoryKind::Usable),
            region(0x2800, 1, MemoryKind::Reserved),
        ]);
        let len = kernel_map(&mut regions, 2, []);
        assert_eq!(
            regions[..len],
            [
                region(0x1000, 1, MemoryKind::Usable),
                region(0x2000, 2, MemoryKind::Reserved),
                region(0x4000, 4, MemoryKind::Usable),
            ]
        );
    }

    #[test]
    fn regions_that_run_past_the_end_of_the_address_space_stop_before_the_last_page() {
        let mut regions = [region(0, 0, MemoryKind::Reserved); 4];
        regions[..2].copy_from_slice(&[
            region(LAST_PAGE - 0x2000, 5, MemoryKind::Usable),
            region(LAST_PAGE - 0x1000, 4, MemoryKind::Reserved),
        ]);
        let len = kernel_map(&mut regions, 2, []);
        assert_eq!(
            regions[..len],
            [
                region(LAST_PAGE - 0x2000, 1, MemoryKind::Usable),
                region(LAST_PAGE - 0x1000, 1, MemoryKind::Reserved),
            ]
        );
    }

    #[test]
    fn a_large_group_of_overlaps_becomes_one_region_of_the_least_free_kind() {
        let mut regions = [region(0, 0, MemoryKind::Reserved); 400];
        for (index, slot) in regions.iter_mut().take(200).enumerate() {
            let kind = if index % 2 == 0 {
                MemoryKind::Usable
            } else {
                MemoryKind::AcpiReclaimable
            };
            *slot = region(0x10_0000 + index as u64 * 0x1000, 200, kind);
        }
        regions[200] = region(0x1000, 1, MemoryKind::Usable);
        let len = kernel_map(&mut regions, 201, []);
        assert_eq!(
            regions[..len],
            [
                region(0x1000, 1, MemoryKind::Usable),
                region(0x10_0000, 399, MemoryKind::AcpiReclaimable),
            ]
        );
    }

    #[test]
    fn normalize_sorts_and_merges_contiguous_regions_of_the_same_kind() {
        let mut regions = [
            region(0x3000, 1, MemoryKind::Usable),
            region(0x0000, 2, MemoryKind::Usable),
            region(0x2000, 1, MemoryKind::Usable),
            region(0x5000, 1, MemoryKind::Usable),
        ];
        let len = normalize(&mut regions);
        assert_eq!(
            regions[..len],
            [
                region(0x0000, 4, MemoryKind::Usable),
                region(0x5000, 1, MemoryKind::Usable)
            ]
        );
    }

    #[test]
    fn normalize_keeps_adjacent_regions_of_different_kinds_apart() {
        let mut regions = [
            region(0x0000, 1, MemoryKind::Usable),
            region(0x1000, 1, MemoryKind::Kernel),
        ];
        assert_eq!(normalize(&mut regions), 2);
    }

    #[test]
    fn normalize_drops_empty_regions() {
        let mut regions = [
            region(0x0000, 0, MemoryKind::Reserved),
            region(0x1000, 1, MemoryKind::Usable),
            region(0x2000, 0, MemoryKind::Usable),
        ];
        let len = normalize(&mut regions);
        assert_eq!(regions[..len], [region(0x1000, 1, MemoryKind::Usable)]);
    }

    #[test]
    fn normalize_keeps_regions_apart_when_their_page_count_would_overflow() {
        let mut regions = [
            region(0, u64::MAX, MemoryKind::Usable),
            region(u64::MAX, u64::MAX, MemoryKind::Usable),
        ];
        assert_eq!(normalize(&mut regions), 2);
    }

    #[test]
    fn region_end_saturates_instead_of_overflowing() {
        assert_eq!(
            region(u64::MAX - 0xfff, 2, MemoryKind::Reserved).end(),
            u64::MAX
        );
    }

    #[test]
    fn boot_info_reports_compatibility() {
        let info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert!(info.is_compatible());
        assert!(
            BootInfo {
                version: VERSION + 1,
                ..info
            }
            .is_compatible()
        );
        assert!(
            !BootInfo {
                version: MINIMUM_VERSION - 1,
                ..info
            }
            .is_compatible()
        );
    }

    #[test]
    fn smbios_and_clock_are_read_only_from_a_loader_that_writes_them() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert_eq!((info.smbios(), info.clock()), (0, None));
        info.smbios = 0xf_0000;
        info.clock = Clock {
            year: 2026,
            month: 12,
            day: 6,
            hour: 9,
            minute: 5,
            second: 7,
        };
        assert_eq!(info.smbios(), 0xf_0000);
        assert_eq!(
            info.clock().map(|clock| std::format!("{clock}")).as_deref(),
            Some("2026-12-06 09:05:07")
        );
        info.version = MACHINE_VERSION - 1;
        assert_eq!((info.smbios(), info.clock()), (0, None));
    }

    #[test]
    fn the_release_is_read_only_from_a_loader_that_writes_it() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert_eq!(info.release(), None);
        let release = Release { keys: 3, floor: 5 };
        info.release = release;
        assert_eq!(info.release(), Some(release));
        info.version = RELEASE_VERSION - 1;
        assert_eq!(info.release(), None);
    }

    #[test]
    fn the_secure_boot_state_and_event_log_are_read_only_from_a_loader_that_writes_them() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert_eq!((info.secure_boot(), info.event_log()), (None, None));
        let state = SecureBoot {
            enabled: 1,
            setup_mode: 0,
        };
        let log = Span {
            address: 0x1000,
            len: 64,
        };
        (info.secure_boot, info.event_log) = (state, log);
        assert_eq!(
            (info.secure_boot(), info.event_log()),
            (Some(state), Some(log))
        );
        info.version = SECURE_BOOT_VERSION - 1;
        assert_eq!((info.secure_boot(), info.event_log()), (None, None));
    }

    #[test]
    fn the_loader_is_read_only_from_a_loader_that_writes_it_and_within_the_limit() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert_eq!(info.loader(), None);
        info.loader = Span {
            address: 0x1000,
            len: MAX_LOADER as u64,
        };
        assert_eq!(info.loader(), Some(info.loader));
        info.loader.len += 1;
        assert_eq!(info.loader(), None);
        info.loader.len = 64;
        info.version = LOADER_VERSION - 1;
        assert_eq!(info.loader(), None);
    }

    #[test]
    fn an_install_image_is_read_only_from_a_loader_that_writes_it() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert!(!info.install_image());
        info.install_image = 1;
        assert!(info.install_image());
        info.install_image = 2;
        assert!(!info.install_image());
        info.install_image = 1;
        info.version = INSTALL_VERSION - 1;
        assert!(!info.install_image());
    }

    #[test]
    fn the_mode_is_strict_from_an_older_loader_and_unknown_values_are_refused() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert_eq!(info.mode(), Some(STRICT));
        info.mode = NO_IOMMU;
        assert_eq!(info.mode(), Some(NO_IOMMU));
        info.mode = UNPROVEN_TPM;
        assert_eq!(info.mode(), Some(UNPROVEN_TPM));
        info.mode = 3;
        assert_eq!(info.mode(), None);
        info.version = MODE_VERSION - 1;
        assert_eq!(info.mode(), Some(STRICT));
    }

    #[test]
    fn the_counter_frequency_is_unknown_from_an_older_loader_or_when_zero() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert_eq!(info.counter_hz(), None);
        info.counter_hz = 2_400_000_000;
        assert_eq!(info.counter_hz(), Some(2_400_000_000));
        info.version = COUNTER_VERSION - 1;
        assert_eq!(info.counter_hz(), None);
    }

    #[test]
    fn an_older_loader_does_not_say_when_it_started() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        info.loader_started = 7;
        assert_eq!(info.loader_started(), Some(7));
        info.version = STARTED_VERSION - 1;
        assert_eq!(info.loader_started(), None);
    }

    #[test]
    fn root_buses_are_unknown_from_an_older_loader_or_when_empty() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert_eq!(info.root_buses(), None);
        info.root_buses.insert(0);
        assert_eq!(info.root_buses(), Some(info.root_buses));
        info.version = ROOT_BUSES_VERSION - 1;
        assert_eq!(info.root_buses(), None);
    }

    #[test]
    fn a_set_of_buses_holds_exactly_those_put_in_it() {
        let mut buses = Buses::EMPTY;
        let chosen = [0, 1, 63, 64, 127, 128, 200, 255];
        for bus in chosen.into_iter().chain([0]) {
            buses.insert(bus);
        }
        for bus in 0..=u8::MAX {
            assert_eq!(buses.contains(bus), chosen.contains(&bus), "{bus}");
        }
        assert_eq!(std::format!("{buses}"), "00,01,3f,40,7f,80,c8,ff");
        assert_eq!(std::format!("{}", Buses::EMPTY), "unknown");
    }

    #[test]
    fn event_log_entries_are_sized_by_their_digests_and_data() {
        let read =
            |entry: &'static [u8]| move |at: usize, len: usize| entry.get(at..at.checked_add(len)?);
        let header: &'static [u8] = &[
            0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
            0, 0, 0, 7, 7,
        ];
        assert_eq!(event_size(read(header), true), Some(34));
        assert_eq!(event_size(read(&header[..33]), true), None);
        let both = entry(2, &[(0x000b, 32), (0x0004, 20)], 1);
        assert_eq!(size_of_entry(&both), Some(73));
        let unknown = entry(2, &[(0x0099, 32), (0x0004, 20)], 1);
        assert_eq!(size_of_entry(&unknown), None);
    }

    /// A `TCG_PCR_EVENT2` that says it has `count` digests and `data` bytes
    /// of event data, with the `(algorithm, size)` digests given and at most
    /// 64 bytes of that data.
    fn entry(count: u32, algorithms: &[(u16, usize)], data: u32) -> std::vec::Vec<u8> {
        let mut entry = std::vec![0, 0, 0, 0, 1, 0, 0, 0];
        entry.extend_from_slice(&count.to_le_bytes());
        for (id, digest) in algorithms {
            entry.extend_from_slice(&id.to_le_bytes());
            entry.extend(core::iter::repeat_n(0xaa, *digest));
        }
        entry.extend_from_slice(&data.to_le_bytes());
        entry.extend(core::iter::repeat_n(0x55, data.min(64) as usize));
        entry
    }

    fn size_of_entry(entry: &[u8]) -> Option<usize> {
        event_size(|at, len| entry.get(at..at.checked_add(len)?), false)
    }

    #[test]
    fn event_log_entries_without_digests_or_data_are_sized() {
        assert_eq!(size_of_entry(&entry(0, &[], 0)), Some(16));
        assert_eq!(size_of_entry(&entry(1, &[(0x000c, 48)], 3)), Some(69));
        assert_eq!(size_of_entry(&entry(1, &[(0x000d, 64)], 0)), Some(82));
    }

    #[test]
    fn short_event_log_entries_are_refused() {
        let whole = entry(2, &[(0x000b, 32), (0x0004, 20)], 9);
        assert_eq!(size_of_entry(&whole), Some(whole.len()));
        for len in 0..whole.len() {
            assert_eq!(size_of_entry(&whole[..len]), None, "cut at {len}");
        }
    }

    #[test]
    fn event_log_entries_with_too_many_digests_or_too_much_data_are_refused() {
        let digests = [(0x000b, 32); MAX_DIGESTS + 1];
        assert_eq!(size_of_entry(&entry(6, &digests, 0)), None);
        assert_eq!(size_of_entry(&entry(u32::MAX, &digests, 0)), None);
        assert_eq!(size_of_entry(&entry(0, &[], u32::MAX)), None);
        let mut largest = std::vec![0u8; MAX_EVENT_LOG + 1];
        let data = u32::try_from(MAX_EVENT_LOG - 16).unwrap();
        largest[12..16].copy_from_slice(&data.to_le_bytes());
        assert_eq!(size_of_entry(&largest), Some(MAX_EVENT_LOG));
        largest[12..16].copy_from_slice(&(data + 1).to_le_bytes());
        assert_eq!(size_of_entry(&largest), None);
    }

    #[test]
    fn event_logs_beyond_the_largest_are_not_handed_over() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        info.event_log = Span {
            address: 0x1000,
            len: MAX_EVENT_LOG as u64,
        };
        assert_eq!(info.event_log(), Some(info.event_log));
        info.event_log.len = u64::MAX;
        assert_eq!(info.event_log(), None);
    }

    #[test]
    fn acpi_tables_take_precedence_over_a_devicetree_from_a_loader_that_lists_one() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert_eq!(info.description(), None);
        let blob = Span {
            address: 0x4000_0000,
            len: MAX_DEVICETREE as u64,
        };
        info.devicetree = blob;
        info.version = DEVICETREE_VERSION;
        assert_eq!(info.description(), Some(Description::Devicetree(blob)));
        info.devicetree.len += 1;
        assert_eq!(info.description(), None);
        info.devicetree = blob;
        info.version = DEVICETREE_VERSION - 1;
        assert_eq!(info.description(), None);
        info.acpi_rsdp = 0xe_0000;
        assert_eq!(info.description(), Some(Description::Acpi(0xe_0000)));
        info.version = DEVICETREE_VERSION;
        assert_eq!(info.description(), Some(Description::Acpi(0xe_0000)));
    }

    #[test]
    fn only_a_devicetree_header_with_a_size_in_bounds_gives_its_size() {
        let header = |magic: u32, size: u32| {
            let [m0, m1, m2, m3] = magic.to_be_bytes();
            let [s0, s1, s2, s3] = size.to_be_bytes();
            [m0, m1, m2, m3, s0, s1, s2, s3]
        };
        let max = u32::try_from(MAX_DEVICETREE).unwrap();
        assert_eq!(devicetree_size(header(0xd00d_feed, 40)), Some(40));
        assert_eq!(
            devicetree_size(header(0xd00d_feed, max)),
            Some(MAX_DEVICETREE)
        );
        for (magic, size) in [
            (0xd00d_feed, 39),
            (0xd00d_feed, max + 1),
            (0xd00d_feed, u32::MAX),
            (0xedfe_0dd0, 40),
            (0, 0),
        ] {
            assert_eq!(devicetree_size(header(magic, size)), None);
        }
    }

    #[test]
    fn random_bytes_come_only_from_a_loader_that_got_some() {
        let mut info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert_eq!(info.random(), None);
        info.random = [7; 32];
        assert_eq!(info.random(), Some(&[7; 32]));
        info.version = RANDOM_VERSION - 1;
        assert_eq!(info.random(), None);
    }

    #[test]
    fn tpm_random_takes_only_a_whole_successful_answer() {
        let answer = |tag: u8, code: u8, count: u8, bytes: usize| {
            let mut answer = std::vec![0x80, tag, 0, 0, 0, 12 + count, 0, 0, 0, code, 0, count];
            answer.resize(12 + bytes, 9);
            answer
        };
        assert_eq!(tpm_random(&answer(1, 0, 32, 32)), Some([9; 32]));
        for refused in [
            answer(2, 0, 32, 32),
            answer(1, 1, 32, 32),
            answer(1, 0, 16, 16),
            answer(1, 0, 32, 31),
            answer(1, 0, 32, 33),
            std::vec::Vec::new(),
        ] {
            assert_eq!(tpm_random(&refused), None);
        }
    }

    #[test]
    fn the_release_is_read_only_from_a_successful_tpm_answer() {
        let release = Release { keys: 3, floor: 5 };
        let header = [0x80, 0x02, 0, 0, 0, 37, 0, 0, 0, 0, 0, 0, 0, 18, 0, 16];
        let answer = [&header[..], &release.to_bytes(), &[0, 0, 1, 0, 0]].concat();
        assert_eq!(Release::from_tpm(&answer), Some(release));
        let mut failed = answer.clone();
        failed[9] = 0x8b;
        let mut other_tag = answer.clone();
        other_tag[1] = 0x01;
        let mut eight = answer.clone();
        eight[15] = 8;
        for refused in [failed, other_tag, eight, answer[..20].to_vec()] {
            assert_eq!(Release::from_tpm(&refused), None);
        }
    }

    #[test]
    fn a_clock_out_of_range_is_unknown() {
        let clock = Clock {
            year: 2026,
            month: 1,
            day: 31,
            hour: 23,
            minute: 59,
            second: 59,
        };
        assert_eq!(clock.checked(), clock);
        for wrong in [
            Clock {
                year: 1899,
                ..clock
            },
            Clock { month: 13, ..clock },
            Clock { day: 0, ..clock },
            Clock { hour: 24, ..clock },
            Clock {
                minute: 60,
                ..clock
            },
            Clock {
                second: 60,
                ..clock
            },
        ] {
            assert_eq!(wrong.checked(), Clock::UNKNOWN);
        }
        assert_eq!(clock.digits(), 20_260_131_235_959);
    }

    fn clock(digits: u64) -> Clock {
        Clock::from_digits(digits).unwrap()
    }

    #[test]
    fn a_clock_comes_back_from_its_digits() {
        let read = clock(20_261_206_140_209);
        let fields = (read.year, read.month, read.day);
        assert_eq!(fields, (2026, 12, 6));
        assert_eq!((read.hour, read.minute, read.second), (14, 2, 9));
        assert_eq!(read.digits(), 20_261_206_140_209);
        for wrong in [0, 20_261_306_140_209, 20_261_206_240_209, u64::MAX] {
            assert_eq!(Clock::from_digits(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_clock_counts_nanoseconds_since_1970() {
        for (digits, seconds) in [
            (19_700_101_000_000, Some(0)),
            (20_240_229_235_959, Some(1_709_251_199)),
            (20_261_206_140_209, Some(1_796_565_729)),
            (19_691_231_235_959, None),
            (20_260_231_000_000, None),
            (99_991_231_235_959, None),
        ] {
            let nanoseconds = seconds.map(|seconds: u64| seconds * 1_000_000_000);
            assert_eq!(clock(digits).nanoseconds(), nanoseconds, "{digits}");
        }
    }

    #[test]
    fn a_clock_with_a_time_zone_is_told_in_utc() {
        for (read, zone, utc) in [
            (20_261_231_120_000, 0, 20_261_231_120_000),
            (20_261_231_120_000, 480, 20_261_231_200_000),
            (20_261_231_120_000, -60, 20_261_231_110_000),
            (20_261_231_233_015, 60, 20_270_101_003_015),
            (20_240_301_000_000, -1, 20_240_229_235_900),
            (20_260_301_001_500, -330, 20_260_228_184_500),
            (20_261_231_120_000, 1440, 20_270_101_120_000),
            (20_261_231_120_000, -1440, 20_261_230_120_000),
        ] {
            assert_eq!(clock(read).in_utc(zone), clock(utc), "{read} {zone}");
        }
    }

    #[test]
    fn a_clock_is_left_as_read_without_a_zone_or_a_real_date() {
        let read = clock(20_261_231_120_000);
        for zone in [2047, 1441, -1441, i16::MIN, i16::MAX] {
            assert_eq!(read.in_utc(zone), read);
        }
        for unreal in [
            Clock::UNKNOWN,
            clock(20_260_231_120_000),
            clock(19_691_231_235_959),
        ] {
            assert_eq!(unreal.in_utc(60), unreal);
        }
        let (first, last) = (clock(19_700_101_000_000), clock(99_991_231_235_959));
        assert_eq!((first.in_utc(-1), last.in_utc(1)), (first, last));
    }

    #[test]
    fn covers_needs_every_byte_inside_some_range() {
        let ranges = [0x3000..0x5000, 0..0x1000, 0x1000..0x2000, 0x4000..0x8000];
        let covers = |wanted: core::ops::Range<u64>| covers(&ranges.iter().cloned(), &wanted);
        assert!(covers(0..0x2000));
        assert!(covers(0x3000..0x8000));
        assert!(covers(0x4800..0x4801));
        assert!(covers(0x9000..0x9000));
        assert!(!covers(0..0x2001));
        assert!(!covers(0x1fff..0x3001));
        assert!(!covers(0x7fff..0x8001));
        assert!(!covers(0x8000..0x8001));
        assert!(!super::covers(&core::iter::empty(), &(0..1)));
    }

    #[test]
    fn overlaps_needs_one_byte_in_common() {
        let ranges = [0x3000..0x5000, 0..0x1000];
        let overlaps = |wanted: core::ops::Range<u64>| overlaps(ranges.iter().cloned(), &wanted);
        assert!(overlaps(0xfff..0x3000));
        assert!(overlaps(0x4fff..0x9000));
        assert!(overlaps(0..0x9000));
        assert!(!overlaps(0x1000..0x3000));
        assert!(!overlaps(0x5000..0x9000));
        assert!(!super::overlaps(core::iter::empty(), &(0..1)));
    }

    #[test]
    fn an_unlisted_register_shares_no_byte_with_the_list_and_stays_below_the_limit() {
        let listed = [0x1000..0x2000, 0x4000..0x5000];
        let limit = 1 << 46;
        let register =
            |base: u64, offset| unlisted_register(base, offset, listed.iter().cloned(), limit);
        assert_eq!(register(0xffc, 0), Some(0xffc));
        assert_eq!(register(0x2000, 0x10), Some(0x2010));
        assert_eq!(register(0x3ffc, 0), Some(0x3ffc));
        assert_eq!(register(0xffe, 0), None, "straddles the start of a region");
        assert_eq!(register(0x1ffc, 0), None, "the last register of a region");
        assert_eq!(register(0x3000, 0x1000), None, "an offset into a region");
        assert_eq!(register(limit - 4, 0), Some(limit - 4));
        assert_eq!(register(limit - 2, 0), None, "reaches the limit");
        assert_eq!(register(0xffff_0000_0000_0000, 0x10), None, "non-canonical");
        assert_eq!(register(u64::MAX - 3, 0), None);
        assert_eq!(register(u64::MAX - 0xf, 0x10), None);
    }

    #[test]
    fn reads_the_native_resolution_from_edid() {
        let mut edid = [0u8; 128];
        edid[..8].copy_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0]);
        edid[54..62].copy_from_slice(&[0x02, 0x3a, 0x80, 0x18, 0x71, 0x38, 0x2d, 0x40]);
        assert_eq!(edid_native(&edid), Some((1920, 1080)));
        assert_eq!(edid_native(&edid[..60]), None);
        let mut no_header = edid;
        no_header[0] = 1;
        assert_eq!(edid_native(&no_header), None);
        let mut no_height = edid;
        no_height[59] = 0;
        no_height[61] = 0;
        assert_eq!(edid_native(&no_height), None);
        edid[54] = 0;
        edid[55] = 0;
        assert_eq!(edid_native(&edid), None);
    }

    #[test]
    fn a_slot_is_found_from_where_the_slid_area_starts() {
        let slot = 97 * 4096;
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..10_000 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let first = (1 << 47) + slide(Some(seed), 1 << 43, 1 << 21);
            let index = seed >> 50;
            let offset = (seed >> 20) % slot;
            let start = first + index * slot;
            assert_eq!(slot_start(first, slot, start + offset), Some(start));
        }
        assert_eq!(slot_start(1 << 21, slot, (1 << 21) - 1), None);
        assert_eq!(slot_start(0, 0, 5), None);
    }

    #[test]
    fn a_slot_starts_at_or_below_its_address_and_holds_it() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..100_000 {
            let (first, slot, address) = (next(), next() >> (next() % 64), next());
            if let Some(start) = slot_start(first, slot, address) {
                assert!(first <= start && start <= address);
                assert!(address - start < slot);
                assert_eq!((start - first) % slot, 0);
            }
        }
    }

    #[test]
    fn slides_are_aligned_and_stay_inside_the_room() {
        assert_eq!(slide(None, 1 << 30, 1 << 21), 0);
        assert_eq!(slide(Some(7), 1 << 30, 0), 0);
        assert_eq!(slide(Some(3), 1 << 30, 1 << 21), 3 << 21);
        assert_eq!(slide(Some(512), 1 << 30, 1 << 21), 1 << 30);
        assert_eq!(slide(Some(513), 1 << 30, 1 << 21), 0);
        assert_eq!(slide(Some(u64::MAX), 0, 1 << 30), 0);
        assert_eq!(slide(Some(u64::MAX), u64::MAX, 1), u64::MAX);
    }
}
