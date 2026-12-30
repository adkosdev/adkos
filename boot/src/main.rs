//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri
//!
//! Clocks: unpaired, the counter only marks the start and `Stall` only holds an error on the screen

#![no_std]
#![no_main]

extern crate alloc;

/// `writeln!` to the firmware console, which never fails.
macro_rules! say {
    ($firmware:expr, $($line:tt)*) => {
        $crate::console_line($firmware, format_args!($($line)*))
    };
}

#[cfg(target_arch = "aarch64")]
mod aarch64;
mod arena;
mod clock;
mod enrol;
mod handoff;
mod iommu;
mod paging;
mod pci;
mod release;
mod slots;
mod uefi;
mod usb;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
use aarch64 as arch;
/// The architecture's own layer: page tables, randomness and the loader's
/// path, for the architecture the loader is built for.
#[cfg(target_arch = "x86_64")]
use x86_64 as arch;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("the loader has no layer for this architecture");

use core::fmt::{self, Write};

use adkos_bootinfo::Release;
use adkos_bytes::le;
use adkos_elf::Executable;
use adkos_keys::{List, Verdict};
use uefi::{Firmware, Handle, PAGE, PAGE_SIZE, Status, SystemTable};

const _: () = assert!(arch::MACHINE.page_size().get() == PAGE);

/// How long each step of the loader may take before the firmware restarts the machine: the
/// enrolment of keys, what comes before the first base slot, each slot it tries, and from the
/// verified images to `ExitBootServices`. It is ample for images of a few tens of megabytes, read
/// 4 KiB at a time.
const STEP_SECONDS: usize = 60;
/// How long a boot error stays on the screen before the loader returns to
/// the firmware, which often clears the screen at once with its own message.
const ERROR_SECONDS: usize = 60;
const ERROR_MICROSECONDS: usize = ERROR_SECONDS * 1_000_000;
const KERNEL_PATH: &str = "\\adkos\\kernel";
const COMMAND_LINE_PATH: &str = "\\adkos\\cmdline";
const INITRD_PATH: &str = "\\adkos\\initrd";
const SIGNATURE_PATH: &str = "\\adkos\\signature";
const KEYS_PATH: &str = "\\adkos\\keys";
const RELEASE_PATH: &str = "\\adkos\\release";
/// The checks a boot depends on, each hardened against a glitch
/// ([`adkos_keys::Verdict`]) and tallied once it passed, so the end of the
/// checks can tell that none was skipped: the key list's signature and
/// version, and the signature and release of the image it admits. An image
/// refused after its checks passed adds nothing.
static CHECKS: adkos_keys::Tally = adkos_keys::Tally::new();
const BOOT_CHECKS: u64 = 4;
const BOOT_DOMAIN: &[u8] = b"adkos-boot-3\0";
const RELEASE: usize = 16;
/// The parts of a release whose SHA-512 the signature covers: the kernel,
/// the initrd and the loader.
const SIGNED_PARTS: usize = 3;
const HASH: usize = 64;
const MEASURED_PCR: u32 = 12;
const OPTIONS_PCR: u32 = 13;
const PUBLIC_KEY: &adkos_keys::RootKey = include_bytes!(env!("ADKOS_PUBLIC_KEY"));
const KERNEL_BASE: u64 = 0xffff_ffff_8000_0000;
const KASLR_SPAN: u64 = 1 << 30;
const KASLR_ALIGN: u64 = PAGE;

#[derive(Debug)]
enum BootError {
    KernelUnreadable(Status),
    LoaderUnreadable(Status),
    KernelInvalid(adkos_elf::Error),
    CommandLineUnreadable(Status),
    OptionsUnmeasured(Status),
    MarkUnmeasured(&'static str, Status),
    ModeUnknown,
    ReleaseUnmeasured(Status),
    InitrdUnreadable(Status),
    SignatureUnreadable(Status),
    SignatureInvalid,
    KeysUnreadable(Status),
    KeysInvalid,
    KeysRolledBack(u32, u64),
    KeysUnrecorded,
    ReleaseUnreadable(Status),
    ReleaseInvalid,
    BelowFloor(u64, u64),
    FloorUnrecorded,
    SlotTable,
    SlotImage,
    SlotUnrecorded,
    NoBootableSlot,
    /// The architecture's layer cannot hand over on this CPU, for the reason it gives.
    CpuUnsupported(&'static str),
    Firmware(Status),
}

impl fmt::Display for BootError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KernelUnreadable(status) => {
                write!(formatter, "cannot read {KERNEL_PATH} ({status})")
            }
            Self::LoaderUnreadable(status) => {
                write!(formatter, "cannot read {} ({status})", arch::LOADER_PATH)
            }
            Self::KernelInvalid(error) => write!(formatter, "invalid kernel image ({error:?})"),
            Self::CommandLineUnreadable(status) => {
                write!(formatter, "cannot read {COMMAND_LINE_PATH} ({status})")
            }
            Self::OptionsUnmeasured(status) => {
                write!(formatter, "cannot measure {COMMAND_LINE_PATH} ({status})")
            }
            Self::MarkUnmeasured(what, status) => {
                write!(formatter, "cannot measure the {what} ({status})")
            }
            Self::ModeUnknown => write!(formatter, "the data partition names no known mode"),
            Self::ReleaseUnmeasured(status) => {
                write!(formatter, "cannot measure the release index ({status})")
            }
            Self::InitrdUnreadable(status) => {
                write!(formatter, "cannot read {INITRD_PATH} ({status})")
            }
            Self::SignatureUnreadable(status) => {
                write!(formatter, "cannot read {SIGNATURE_PATH} ({status})")
            }
            Self::SignatureInvalid => write!(formatter, "release signature is invalid"),
            Self::KeysUnreadable(status) => write!(formatter, "cannot read {KEYS_PATH} ({status})"),
            Self::KeysInvalid => write!(formatter, "key list is not signed by the root key"),
            Self::KeysRolledBack(version, seen) => write!(
                formatter,
                "key list version {version} is older than version {seen} seen before"
            ),
            Self::KeysUnrecorded => write!(formatter, "cannot record the key list version"),
            Self::ReleaseUnreadable(status) => {
                write!(formatter, "cannot read {RELEASE_PATH} ({status})")
            }
            Self::ReleaseInvalid => write!(formatter, "release record is invalid"),
            Self::BelowFloor(version, floor) => write!(
                formatter,
                "base version {version} is below the security floor {floor}"
            ),
            Self::FloorUnrecorded => write!(formatter, "cannot record the security floor"),
            Self::SlotTable => write!(formatter, "the partition table of the slots is invalid"),
            Self::SlotImage => write!(formatter, "slot image is invalid"),
            Self::SlotUnrecorded => write!(formatter, "cannot record the boot try"),
            Self::NoBootableSlot => write!(formatter, "no bootable base slot"),
            Self::CpuUnsupported(reason) => formatter.write_str(reason),
            Self::Firmware(status) => write!(formatter, "firmware call failed ({status})"),
        }
    }
}

impl BootError {
    const fn status(&self) -> Status {
        match self {
            Self::KernelUnreadable(status)
            | Self::LoaderUnreadable(status)
            | Self::CommandLineUnreadable(status)
            | Self::OptionsUnmeasured(status)
            | Self::MarkUnmeasured(_, status)
            | Self::ReleaseUnmeasured(status)
            | Self::InitrdUnreadable(status)
            | Self::SignatureUnreadable(status)
            | Self::KeysUnreadable(status)
            | Self::ReleaseUnreadable(status)
            | Self::Firmware(status) => *status,
            Self::KernelInvalid(_)
            | Self::SlotTable
            | Self::ModeUnknown
            | Self::SlotUnrecorded
            | Self::NoBootableSlot => Status::LOAD_ERROR,
            Self::CpuUnsupported(_) => Status::UNSUPPORTED,
            Self::SignatureInvalid
            | Self::KeysInvalid
            | Self::KeysRolledBack(..)
            | Self::KeysUnrecorded
            | Self::ReleaseInvalid
            | Self::BelowFloor(..)
            | Self::FloorUnrecorded
            | Self::SlotImage => Status::SECURITY_VIOLATION,
        }
    }
}

impl From<Status> for BootError {
    fn from(status: Status) -> Self {
        Self::Firmware(status)
    }
}

struct Console<'a>(&'a Firmware);

impl Write for Console<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0.print(text);
        Ok(())
    }
}

/// Writes `line` and a newline to the firmware console; `say!` calls it.
fn console_line(firmware: &Firmware, line: fmt::Arguments<'_>) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "`Console` never returns an error"
    )]
    let _ = writeln!(Console(firmware), "{line}");
}

#[derive(Debug)]
struct Kernel {
    executable: Executable<'static>,
    base: u64,
    physical: u64,
    slide: u64,
}

#[unsafe(export_name = "efi_main")]
extern "efiapi" fn efi_main(image: Handle, system_table: *const SystemTable) -> Status {
    let started = arch::counter();
    // SAFETY: the firmware passes a valid image handle and system table to the entry point.
    let Some(firmware) = (unsafe { Firmware::new(image, system_table) }) else {
        return Status::LOAD_ERROR;
    };
    for page in arch::FIRMWARE_PARAMETERS {
        firmware.reserve_page(page);
    }
    firmware.restart_within(STEP_SECONDS);
    firmware.use_native_mode();
    enrol::apply(&firmware);
    firmware.restart_within(STEP_SECONDS);
    say!(&firmware, "adkos-boot: loading {KERNEL_PATH}");
    let supported = arch::prepare_cpu().map_err(BootError::CpuUnsupported);
    let prepared = supported
        .and_then(|()| verified(&firmware))
        .and_then(|verified| {
            firmware.restart_within(STEP_SECONDS);
            let kernel = load_kernel(&firmware, verified.kernel)?;
            let command_line = read_optional(&firmware, COMMAND_LINE_PATH)
                .map_err(BootError::CommandLineUnreadable)?;
            measure_options(&firmware, command_line)?;
            if verified.install_image {
                measure_mark(&firmware, b"adkos install image", "install image")?;
            }
            if let Some(mark) = verified.mode.mark() {
                measure_mark(&firmware, mark, mark_label(verified.mode))?;
            }
            handoff::prepare(&firmware, &kernel, command_line, &verified)
        });
    match prepared {
        Ok(handoff) => handoff.start(firmware, started),
        Err(error) => {
            firmware.restart_within(0);
            say!(&firmware, "adkos-boot: error: {error}");
            say!(
                &firmware,
                "adkos-boot: stopped; returning to the firmware in {ERROR_SECONDS} seconds"
            );
            let _ = firmware.stall(ERROR_MICROSECONDS);
            error.status()
        }
    }
}

/// The kernel, initrd and key list once verified, the base slot's token,
/// and the key list version and security floor in force.
struct Verified {
    kernel: &'static [u8],
    initrd: &'static [u8],
    keys: &'static [u8],
    loader: &'static [u8],
    base_slot: u64,
    /// Whether the disk booted has base slots but no data partition.
    install_image: bool,
    mode: adkos_gpt::installed::Mode,
    release: Release,
}

fn verified(firmware: &Firmware) -> Result<Verified, BootError> {
    let index = release::read(firmware);
    if release::measure(firmware, index).map_err(BootError::ReleaseUnmeasured)? {
        say!(
            firmware,
            "adkos-boot: release index measured into pcr {}",
            release::PCR
        );
    }
    let index = index.unwrap_or(Release { keys: 0, floor: 0 });
    let keys = firmware
        .read_file(KEYS_PATH)
        .map_err(BootError::KeysUnreadable)?;
    let (list, verdict) = List::verified(PUBLIC_KEY, keys).ok_or(BootError::KeysInvalid)?;
    CHECKS.add(verdict);
    let recorded = firmware.key_version(PUBLIC_KEY).unwrap_or(0);
    let lowest = u64::from(recorded).max(index.keys);
    let fresh = Verdict::of(u64::from(list.version) >= lowest);
    if !fresh.accepted() {
        return Err(BootError::KeysRolledBack(list.version, lowest));
    }
    CHECKS.add(fresh);
    adkos_keys::raise(recorded.into(), list.version.into(), || {
        firmware.set_key_version(PUBLIC_KEY, list.version)
    })
    .map_err(|_| BootError::KeysUnrecorded)?;
    say!(
        firmware,
        "adkos-boot: key list version={} boot keys={} program keys={}",
        list.version,
        list.keys(adkos_keys::BOOT).count(),
        list.keys(adkos_keys::PROGRAMS).count()
    );
    let (image, floor) = if let Some(chosen) = slots::boot(firmware, &list, index.floor)? {
        chosen
    } else {
        let image = esp_image(firmware)?;
        let floor = check(firmware, &list, &image, index.floor)?;
        (image, floor)
    };
    if !CHECKS.all_accepted(BOOT_CHECKS) {
        return Err(BootError::SignatureInvalid);
    }
    say!(
        firmware,
        "adkos-boot: kernel and initrd signatures verified (ed25519 + ml-dsa-65)"
    );
    if firmware.measure(MEASURED_PCR, PUBLIC_KEY, b"adkos signing key") == Ok(true) {
        say!(
            firmware,
            "adkos-boot: signing key measured into pcr {MEASURED_PCR}"
        );
    }
    let release = Release {
        keys: list.version.into(),
        floor,
    };
    Ok(Verified {
        kernel: image.kernel,
        initrd: image.initrd,
        keys,
        loader: image.loader,
        base_slot: image.token,
        install_image: image.without_data,
        mode: image.mode,
        release,
    })
}

/// Extends PCR 13 with the SHA-512 of the boot options, when there are any
/// besides ASCII whitespace, so the TPM keeps the machine secret from a boot
/// with options, which it is sealed without. Measuring their digest rather
/// than the options keeps them from ever extending the PCR as a mark of
/// [`measure_mark`] does, whose bytes are shorter. Options the firmware
/// refuses to measure stop the boot rather than run unmeasured.
fn measure_options(firmware: &Firmware, command_line: &[u8]) -> Result<(), BootError> {
    if command_line.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    let measured = firmware
        .measure(
            OPTIONS_PCR,
            &adkos_sign::sha512(command_line),
            b"adkos boot options",
        )
        .map_err(BootError::OptionsUnmeasured)?;
    if measured {
        say!(
            firmware,
            "adkos-boot: boot options measured into pcr {OPTIONS_PCR}"
        );
    }
    Ok(())
}

/// How the boot messages name the mark of `mode`; `strict` has none.
const fn mark_label(mode: adkos_gpt::installed::Mode) -> &'static str {
    use adkos_gpt::installed::Mode;
    match mode {
        Mode::Strict => "mode strict",
        Mode::NoIommu => "mode no-iommu",
        Mode::UnprovenTpm => "mode unproven-tpm",
    }
}

/// Extends PCR 13 with `event`, which marks a boot the TPM keeps the
/// machine secret of a `strict` installed disk from, as from a boot with
/// options: an install image, also an installed disk whose data partition
/// was removed, or any mode but `strict`. A refused measurement stops the
/// boot.
fn measure_mark(firmware: &Firmware, event: &[u8], what: &'static str) -> Result<(), BootError> {
    let measured = firmware
        .measure(OPTIONS_PCR, event, event)
        .map_err(|status| BootError::MarkUnmeasured(what, status))?;
    if measured {
        say!(
            firmware,
            "adkos-boot: {what} measured into pcr {OPTIONS_PCR}"
        );
    }
    Ok(())
}

struct Image<'a> {
    kernel: &'a [u8],
    initrd: &'a [u8],
    /// The loader the release was signed with: in a slot, the copy it holds;
    /// on the ESP, the file at the removable-media path.
    loader: &'a [u8],
    release: &'a [u8; RELEASE],
    signature: &'a [u8; adkos_sign::SIGNATURE],
    confirmed: bool,
    token: u64,
    /// Whether the slot lies on an install image: a disk without a data
    /// partition.
    without_data: bool,
    /// The mode the data partition names, `strict` without one.
    mode: adkos_gpt::installed::Mode,
}

fn esp_image(firmware: &Firmware) -> Result<Image<'static>, BootError> {
    let kernel = firmware
        .read_file(KERNEL_PATH)
        .map_err(BootError::KernelUnreadable)?;
    let initrd = read_optional(firmware, INITRD_PATH).map_err(BootError::InitrdUnreadable)?;
    let loader = firmware
        .read_file(arch::LOADER_PATH)
        .map_err(BootError::LoaderUnreadable)?;
    let signature = firmware
        .read_file(SIGNATURE_PATH)
        .map_err(BootError::SignatureUnreadable)?
        .try_into()
        .map_err(|_| BootError::SignatureInvalid)?;
    let release = firmware
        .read_file(RELEASE_PATH)
        .map_err(BootError::ReleaseUnreadable)?
        .try_into()
        .map_err(|_| BootError::ReleaseInvalid)?;
    Ok(Image {
        kernel,
        initrd,
        loader,
        release,
        signature,
        confirmed: true,
        token: 0,
        without_data: false,
        mode: adkos_gpt::installed::Mode::Strict,
    })
}

/// Checks `image`'s signature and release record against `list`, the
/// floor recorded in UEFI variables and `kept`, the floor the TPM keeps;
/// answers the floor in force, raised to the image's own when it is
/// confirmed.
fn check(
    firmware: &Firmware,
    list: &List<'_>,
    image: &Image<'_>,
    kept: u64,
) -> Result<u64, BootError> {
    let mut message = [0; BOOT_DOMAIN.len() + RELEASE + SIGNED_PARTS * HASH];
    let (domain, rest) = message.split_at_mut(BOOT_DOMAIN.len());
    let (record, hashes) = rest.split_at_mut(RELEASE);
    domain.copy_from_slice(BOOT_DOMAIN);
    record.copy_from_slice(image.release);
    for (hash, part) in
        hashes
            .as_chunks_mut::<HASH>()
            .0
            .iter_mut()
            .zip([image.kernel, image.initrd, image.loader])
    {
        hash.copy_from_slice(&adkos_sign::sha512(part));
    }
    let verdict = list.confirms(adkos_keys::BOOT, &message, image.signature);
    if !verdict.accepted() {
        return Err(BootError::SignatureInvalid);
    }
    let (version, floor) = image.release.split_at(8);
    let version = le::u64(version.try_into().map_err(|_| BootError::ReleaseInvalid)?);
    let floor = le::u64(floor.try_into().map_err(|_| BootError::ReleaseInvalid)?);
    if floor > version {
        return Err(BootError::ReleaseInvalid);
    }
    let recorded = firmware.base_floor(PUBLIC_KEY).unwrap_or(0);
    let lowest = recorded.max(kept);
    let current = Verdict::of(floor <= version && version >= lowest);
    if version < lowest {
        return Err(BootError::BelowFloor(version, lowest));
    }
    if !current.accepted() {
        return Err(BootError::ReleaseInvalid);
    }
    layout(image.kernel)?;
    let wanted = if image.confirmed { floor } else { recorded };
    let in_force = adkos_keys::raise(recorded, wanted, || {
        firmware.set_base_floor(PUBLIC_KEY, wanted)
    })
    .map_err(|_| BootError::FloorUnrecorded)?
    .max(kept);
    say!(
        firmware,
        "adkos-boot: base version={version} floor={in_force}"
    );
    CHECKS.add(verdict);
    CHECKS.add(current);
    Ok(in_force)
}

struct Layout<'a> {
    executable: Executable<'a>,
    base: u64,
    pages: usize,
    room: u64,
}

fn layout(file: &[u8]) -> Result<Layout<'_>, BootError> {
    let executable = Executable::parse(file, arch::MACHINE)
        .and_then(|executable| {
            if executable.relocatable() {
                Ok(executable)
            } else {
                Err(adkos_elf::Error::NotExecutable)
            }
        })
        .map_err(BootError::KernelInvalid)?;
    let (start, end) = executable.span();
    let base = start & !(PAGE - 1);
    let size = end.checked_sub(base).ok_or(OVERFLOW)?;
    let pages = to_usize(size)?.div_ceil(PAGE_SIZE);
    let room = size
        .checked_next_multiple_of(KASLR_ALIGN)
        .and_then(|size| KASLR_SPAN.checked_sub(size))
        .filter(|_| base == KERNEL_BASE)
        .ok_or(OVERFLOW)?;
    Ok(Layout {
        executable,
        base,
        pages,
        room,
    })
}

/// A kernel with a relocation outside the data it gets read only afterwards.
const UNPROTECTED: BootError = BootError::KernelInvalid(adkos_elf::Error::UnsupportedRelocation);
const OVERFLOW: BootError = BootError::KernelInvalid(adkos_elf::Error::SegmentOverflow);

/// The `len` bytes of `image` at virtual `address`, where `image` starts at
/// `base`.
fn place(image: &mut [u8], base: u64, address: u64, len: usize) -> Result<&mut [u8], BootError> {
    let offset = to_usize(address.checked_sub(base).ok_or(OVERFLOW)?)?;
    image
        .get_mut(offset..)
        .and_then(|rest| rest.get_mut(..len))
        .ok_or(OVERFLOW)
}

fn load_kernel(firmware: &Firmware, file: &'static [u8]) -> Result<Kernel, BootError> {
    let Layout {
        executable,
        base,
        pages,
        room,
    } = layout(file)?;
    let random = arch::random(firmware.random());
    let slide = adkos_bootinfo::slide(random, room, KASLR_ALIGN);
    let image = firmware.allocate_kept(pages)?;
    image.fill(0);
    for segment in executable.segments() {
        place(image, base, segment.address, segment.data.len())?.copy_from_slice(segment.data);
    }
    let (protected_start, protected_end) =
        executable.read_only_after_relocation().ok_or(UNPROTECTED)?;
    for (target, addend) in executable.relocations() {
        if target < protected_start || target.saturating_add(8) > protected_end {
            return Err(UNPROTECTED);
        }
        place(image, base, target, 8)?.copy_from_slice(&addend.wrapping_add(slide).to_le_bytes());
    }
    arch::make_executable(image);
    let physical = image.as_ptr().addr() as u64;
    say!(
        firmware,
        "adkos-boot: kernel at {physical:#x}, kaslr={}",
        if random.is_some() { "yes" } else { "no" }
    );
    Ok(Kernel {
        executable,
        base,
        physical,
        slide,
    })
}

fn read_optional(firmware: &Firmware, path: &str) -> Result<&'static [u8], Status> {
    match firmware.read_file(path) {
        Err(Status::NOT_FOUND) => Ok(&[]),
        result => result,
    }
}

fn to_usize(value: u64) -> Result<usize, BootError> {
    usize::try_from(value).map_err(|_| OVERFLOW)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
