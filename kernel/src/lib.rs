//! Attack: pending AUD-4, the boot split from the self-test, then host tests

#![no_std]
#![forbid(unsafe_code)]

#[macro_use]
extern crate alloc;

mod boots;
pub mod clock;
pub mod cores;
pub mod cpu_time;
pub mod devicetree;
mod late_dma;
pub mod lock;
mod lock_times;
mod log;
mod memory;
mod options;
pub mod pci;
pub mod process;
pub mod random;
mod shares;
mod soak;
pub mod speculation;
mod stage;
mod stress;
mod supervisor;
mod terminal;
pub mod topology;
pub mod tpm;
mod wakes;
mod warnings;
mod zones;

use warnings::{NO_IOMMU_WARNING, TEST_MODE_WARNING, UNKNOWN_MODE_WARNING, UNPROVEN_TPM_WARNING};

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use adkos_bootinfo::{MemoryRegion, PAGE_SIZE};
pub use adkos_protocols::process::Cause;
use adkos_report::records;
use lock::Locks;
pub use lock_times::{LockCycles, LockTimes};
pub use log::logged;
pub use memory::{FRAME_SIZE, Frame, FrameAllocator, LARGE_FRAMES, MemorySummary, wipe_stack};
pub use options::{Mode, mode, one_cpu, selftest};
use options::{checks_under_load, serves_echo, testing};
use stage::{Stage, log_since_loader};
use terminal::KEYBOARD_LINE;
pub use zones::{FreeFrames, Plan, Use, ZONE_MAPS, Zones};

/// QEMU's `edu` device, which the DMA probe drives.
const DMA_PROBE: (u16, u16) = (0x1234, 0x11e8);
/// The BAR of the `edu` device's registers.
const DMA_PROBE_BAR: u8 = 0x10;
/// The bytes of one MSI-X table entry: address, data and vector control.
const MSIX_ENTRY: u64 = 16;
const CHECKED_FRAMES: usize = 8;
/// Fewer under Miri, which runs the heap check on every simulated boot.
const HEAP_CHECK_ITEMS: u64 = if cfg!(miri) { 4_096 } else { 65_536 };
const IMPOSSIBLE_ALLOCATION: usize = 1 << 43;
const THREADS: usize = 16;
const THREAD_CHECK_SECONDS: u64 = 10;
/// How long a boot with the `stress` option or in test mode sleeps, which the
/// boot scenarios time against the host's clock.
const SLEEP_MS: u64 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    NullDereference,
    CodeWrite,
    DataExecute,
    StackOverflow,
    NmiInEntry,
}

impl Fault {
    const ALL: &[(&'static str, Self)] = &[
        ("null-deref", Self::NullDereference),
        ("code-write", Self::CodeWrite),
        ("data-execute", Self::DataExecute),
        ("stack-overflow", Self::StackOverflow),
        ("nmi-in-entry", Self::NmiInEntry),
    ];

    fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(known, _)| *known == name)
            .map(|&(_, fault)| fault)
    }
}

pub type Work = Box<dyn FnOnce(usize) + Send>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserOutcome {
    Exited(u64),
    Killed(Killed),
}

/// How a program failed, as the architecture layer tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Killed {
    pub cause: Cause,
    pub fault: &'static str,
    pub code: u64,
    /// The address of the instruction it was at.
    pub at: Option<u64>,
    /// The address it touched.
    pub address: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserRun {
    pub code: u64,
    pub size: u64,
    pub stack: u64,
    pub outcome: Option<UserOutcome>,
    pub frames: u64,
    pub released: u64,
}

impl UserRun {
    /// Writes the line that tells how process `id` ended. Outside test mode
    /// it names the event alone: not the exit code or the faulting address,
    /// which the program chooses, nor the stack, which shows its layout.
    pub fn report(&self, id: u32, testing: bool, out: &mut impl Write) -> fmt::Result {
        write!(out, "adkos: process {id} ")?;
        match self.outcome {
            Some(UserOutcome::Exited(code)) if testing => writeln!(out, "exited code={code}"),
            Some(UserOutcome::Exited(_)) => writeln!(out, "exited"),
            Some(UserOutcome::Killed(Killed { fault, address, .. })) if testing => {
                let address = address.unwrap_or(0);
                let stack = self.stack;
                writeln!(out, "killed {fault} address={address:#x} stack={stack:#x}")
            }
            Some(UserOutcome::Killed(Killed { fault, .. })) => writeln!(out, "killed {fault}"),
            None => writeln!(out, "not started"),
        }
    }
}

/// The longest line the kernel writes. A platform keeps a line this long
/// until its end and writes it whole, so that no other CPU's cuts it.
pub const MAX_LINE: usize = 1024;

const KERNEL_ADDRESS: u64 = 0xffff_8000_0000_0000;
const PAGE_FAULT_USER_READ: u64 = 0x5;
const PAGE_FAULT_USER_WRITE: u64 = 0x7;

pub trait Platform: Write + pci::Config {
    fn spawn(&mut self, work: Work) -> bool;
    fn yield_now(&mut self);
    fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE];
    fn allocate_frame(&mut self) -> Option<Frame>;
    fn free_frame(&mut self, frame: Frame);
    fn free_frames(&self) -> FreeFrames;
    fn heap_mapped(&self) -> usize;
    /// Whether the boot log keeps what is written from now on; the console
    /// and the screen always show it.
    fn keep_log(&mut self, keep: bool);
    fn inject(&mut self, fault: Fault) -> !;
    /// Refuses the allocation of this number from now on, from 1, once: a page
    /// or a page table of a program, or the stack of its thread. Only a build
    /// for the boot scenarios does.
    fn refuse_frame(&mut self, _number: u64) {}
    fn ticks(&self) -> u64;
    /// Milliseconds of the kernel's clock.
    fn milliseconds(&self) -> u64;
    /// Milliseconds since the loader started, where the platform can tell.
    fn since_loader(&self) -> Option<u64>;
    /// What the CPUs saw of the protections against speculation at their
    /// switches between programs, in a boot that counts them.
    fn switches(&self) -> Option<adkos_report::records::Switches> {
        None
    }
    /// How many times system calls took the lock on the process table since
    /// the last call (a call that blocks takes it again when it wakes) and
    /// how the cycles they spent waiting for and holding it spread, when
    /// this boot times them; `None` otherwise.
    fn take_lock_cycles(&mut self) -> Option<LockCycles> {
        None
    }
    fn wait_for_interrupt(&mut self);
    fn start_process(&mut self, id: u32, image: &'static [u8], argument: u64) -> bool;
    /// The lock each process's records sit behind.
    type Locks: lock::Locks;
    fn system(&mut self, work: &mut dyn FnMut(&mut process::System<Self::Locks>));
    /// Writes the first MSI-X entry at `table`, which the kernel checked is
    /// 16-byte aligned and lies on registers of `pci` that no memory, kernel
    /// register or other device holds, for an interrupt that `owner` waits on.
    fn interrupt(&mut self, table: u64, pci: &process::Pci, owner: u32) -> Option<u32>;
    fn message(&mut self, pci: &process::Pci, owner: u32) -> Option<Message>;
    fn legacy_interrupt(&mut self, line: u8, owner: u32) -> Option<u32>;
    fn isolate(&mut self, pci: &process::Pci) -> bool;
    fn allows_dma(&mut self, pci: &process::Pci) -> bool;
    /// Test mode only: DMA also without an IOMMU or interrupt remapping,
    /// and for every device of a group the hardware cannot split.
    fn relax_dma(&mut self);
    /// Whether `pci` gets DMA only because test mode relaxed the rules.
    fn only_relaxed(&mut self, pci: &process::Pci) -> bool;
    /// The `no-iommu` install mode: DMA for every device on a machine
    /// without an IOMMU, while a machine with one keeps every rule.
    fn allow_dma_without_iommu(&mut self);
    /// Whether the firmware lists an IOMMU, and whether every unit remaps
    /// interrupts.
    fn iommu(&mut self) -> (bool, bool);
    /// Runs the DMA probe on `pci`, whose registers the kernel claimed at
    /// `registers`: whether a mapped DMA went through, and whether a stray
    /// one was blocked; `None` when it cannot run. The probe gives its domain
    /// back once done, so the devices of its group can still be isolated.
    fn probe_isolation(&mut self, pci: &process::Pci, registers: u64) -> Option<(bool, bool)>;
    /// A probe saw the IOMMU let a stray DMA through: from now on a device
    /// gets DMA only in test mode, as on a machine without an IOMMU.
    fn distrust_iommu(&mut self);
    /// The physical ranges of the registers the kernel itself drives.
    fn kernel_registers(&mut self) -> Vec<(u64, u64)>;
    /// Writes `index` to the device register at physical address `select`
    /// and reads the register after it, as a device's select and window
    /// registers work. The kernel checked that both lie in one page of the
    /// device's claimed registers. `None` when the registers cannot be
    /// mapped.
    fn read_indexed_register(&mut self, select: u64, index: u32) -> Option<u32>;
    /// Records that `pci`'s DMA goes around the IOMMU, so that it is never
    /// isolated and gets DMA only where a device the IOMMU cannot isolate
    /// would: in test mode, or without an IOMMU in an install or `no-iommu`
    /// boot.
    fn bypass_iommu(&mut self, pci: &process::Pci);
    fn bypasses_iommu(&mut self, pci: &process::Pci) -> bool;
    /// The space the chipset keeps for its own registers, some of them not
    /// known one by one; a TPM may lie there.
    fn chipset_space(&mut self) -> Vec<(u64, u64)>;
    /// Whether the firmware says the machine has a PS/2 keyboard controller;
    /// never on an architecture without one.
    fn keyboard_controller(&mut self) -> bool;
    /// Pages that `image` spans once loaded, its zeroed data included; 0 if
    /// it is not a program this machine runs.
    fn image_pages(&self, image: &[u8]) -> u64;
    /// Stops this CPU for good, once the kernel has said why; the others
    /// idle with nothing to run. Returns only on a test platform.
    fn stop(&mut self);
    /// Restarts the machine. Returns only on a test platform.
    fn restart(&mut self);
}

/// A message interrupt: the device writes `data` to `address`, and the kernel
/// then reports interrupt `interrupt` to its driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    pub address: u64,
    /// What the device writes; plain MSI keeps only the low 16 bits.
    pub data: u32,
    /// The number the driver's interrupt handle waits on.
    pub interrupt: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hardware {
    pub processors: u32,
    pub online: u32,
    pub io_apics: u32,
    pub apic: &'static str,
    pub clock: &'static str,
    pub timer_hz: u32,
    pub timer_input_hz: u32,
    pub tpm: Result<tpm::Tpm, tpm::Missing>,
}

#[derive(Debug, Clone, Copy)]
pub struct Boot<'a> {
    pub memory: &'a [MemoryRegion],
    pub command_line: &'a str,
    pub initrd: &'static [u8],
    pub display: Option<process::Display>,
    pub hardware: Option<Hardware>,
    pub program_keys: &'static [u8],
    /// Token of the base slot booted, 0 for the ESP files: handed to `files`,
    /// which confirms only a trying slot with it, or to `install`, which finds
    /// its own disk by it.
    pub base_slot: u64,
    /// The machine's name from the firmware, printable ASCII; empty if unknown.
    pub machine: &'a [u8],
    /// The firmware clock when the loader ran, if it gave one.
    pub clock: Option<adkos_bootinfo::Clock>,
    /// The key list version and security floor the loader enforced.
    pub release: Option<adkos_bootinfo::Release>,
    /// The firmware's Secure Boot state, if the loader read it.
    pub secure_boot: Option<adkos_bootinfo::SecureBoot>,
    /// The loader's copy of the TPM event log; empty without one.
    pub event_log: &'static [u8],
    /// The loader the release signature covers; empty if the loader did
    /// not pass it.
    pub loader: &'static [u8],
    /// Whether the loader booted an install image, which starts `install`.
    pub install_image: bool,
    /// The mode the disk was installed in, as
    /// [`adkos_bootinfo::BootInfo::mode`] gives it: `None` if unknown.
    pub install_mode: Option<u32>,
    /// The console UART, when it sits behind I/O ports and raises a PC-AT
    /// line, which `input` reads keys from when this boot is for testing.
    pub serial: Option<SerialPort>,
}

/// A 16550-compatible UART behind I/O ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerialPort {
    /// Its first port, the data register.
    pub base: u16,
    /// The PC-AT interrupt line it raises.
    pub line: u8,
}

pub fn start(platform: &mut impl Platform, boot: Boot<'_>) -> fmt::Result {
    writeln!(platform, "adkos: hello from the kernel")?;
    log_origin(platform, &boot)?;
    let options = boot.command_line.split_whitespace();
    let mode = mode(boot.command_line, boot.install_image, boot.install_mode);
    let selftest = mode == Mode::SelfTest;
    apply_mode(platform, mode, boot.install_mode)?;
    let summary = MemorySummary::of(boot.memory);
    writeln!(
        platform,
        "adkos: memory usable={} KiB above-4g={} KiB reclaimable={} KiB regions={}",
        summary.usable / 1024,
        summary.above_4g / 1024,
        summary.reclaimable / 1024,
        summary.regions
    )?;
    writeln!(
        platform,
        "adkos: frames free={}",
        platform.free_frames().total()
    )?;
    let frames = check_frames(platform).map(|()| format!("frames={CHECKED_FRAMES}"));
    report(platform, "memory", frames)?;
    let heap = check_heap(platform).map(|mapped| format!("mapped={} KiB", mapped / 1024));
    report(platform, "heap", heap)?;
    let mut looping = false;
    match boot.hardware {
        Some(hardware) => {
            log_since_loader(platform, "hardware")?;
            writeln!(
                platform,
                "adkos: cpus={} online={} io-apics={} apic={} clock={} timer={} Hz input={} Hz",
                hardware.processors,
                hardware.online,
                hardware.io_apics,
                hardware.apic,
                hardware.clock,
                hardware.timer_hz,
                hardware.timer_input_hz
            )?;
            let stressed = checks_under_load(mode, boot.command_line);
            if stressed {
                writeln!(platform, "adkos: sleeping {SLEEP_MS} ms")?;
                let elapsed = sleep(platform, SLEEP_MS);
                writeln!(platform, "adkos: woke after {elapsed} ms")?;
            }
            let deadline = check_deadline(hardware.timer_hz);
            let mut stage = Stage::start(platform);
            let threads = check_threads(platform, hardware.online, deadline)
                .map(|cpus| format!("count={THREADS} cpus={cpus}"));
            report(platform, "threads", threads)?;
            stage.done(platform, "threads")?;
            let timed = if selftest { TIMED_ROUND_TRIPS } else { 0 };
            let user = check_user(platform, boot.initrd, deadline, timed)
                .map(|count| format!("processes={count} aslr=yes"));
            report(platform, "user-mode", user)?;
            stage.done(platform, "user-mode")?;
            lock_times::log(platform, "user-mode")?;
            if stressed {
                let stress = stress::check(platform, boot.initrd, deadline, false)
                    .map(|count| format!("processes={count}"));
                report(platform, "stress", stress)?;
                stage.done(platform, "stress")?;
                lock_times::log(platform, "stress")?;
                log_switches(platform)?;
            }
            let long = options.clone().find_map(soak::minutes);
            if selftest {
                let wakes =
                    wakes::check(platform, boot.initrd, &hardware, deadline, long.is_some());
                report(platform, "wakes", wakes)?;
                stage.done(platform, "wakes")?;
            }
            if selftest && let Some(minutes) = long {
                writeln!(platform, "adkos: long test minutes={minutes}")?;
                let long = soak::check(platform, boot.initrd, deadline, minutes);
                report(platform, "long", long)?;
                stage.done(platform, "long")?;
                log_switches(platform)?;
            }
            looping = boots::watch(platform, boot.command_line, mode)?;
            if !drivers(platform, &boot, mode)? {
                return Ok(());
            }
            stage.done(platform, "drivers")?;
            log_since_loader(platform, "drivers")?;
        }
        None => writeln!(platform, "adkos: no timer")?,
    }
    options::take_the_rest(platform, boot.command_line, mode)?;
    writeln!(platform, "adkos: idle")?;
    if looping {
        boots::restart(platform)?;
    }
    Ok(())
}

/// Starts the drivers and services and says how it went: `false` once the
/// machine stopped because their memory could not start them.
fn drivers(platform: &mut impl Platform, boot: &Boot<'_>, mode: Mode) -> Result<bool, fmt::Error> {
    match start_drivers(platform, boot, mode) {
        Ok(started) => writeln!(platform, "adkos: drivers started {started}")?,
        Err(UserCheckError::NoMemory(shortfall)) => {
            writeln!(platform, "adkos: stopped: {shortfall}")?;
            platform.stop();
            return Ok(false);
        }
        Err(error) => writeln!(platform, "adkos: drivers failed: {error:?}")?,
    }
    Ok(true)
}

/// Names the machine and the firmware clock, so a boot log says where and
/// when it was taken.
fn log_origin(platform: &mut impl Platform, boot: &Boot<'_>) -> fmt::Result {
    match core::str::from_utf8(boot.machine) {
        Ok(name) if !name.is_empty() => writeln!(platform, "adkos: machine {name}")?,
        _ => writeln!(platform, "adkos: machine unknown")?,
    }
    match boot.clock {
        Some(clock) => writeln!(platform, "adkos: firmware clock {clock}")?,
        None => writeln!(platform, "adkos: firmware clock unknown")?,
    }
    let secure_boot = match boot.secure_boot.map(|state| state.enabled) {
        Some(1) => "on",
        Some(0) => "off",
        _ => "unknown",
    };
    writeln!(platform, "adkos: secure-boot {secure_boot}")
}

/// Warns that a boot in test mode, of a disk installed in an unknown mode,
/// or with DMA without an IOMMU is not a normal one. A disk installed in
/// `no-iommu` mode and an install image get DMA without an IOMMU, on a
/// machine that has none. A disk installed in `unproven-tpm` mode keeps
/// every DMA rule of `strict` and is warned about its TPM.
fn apply_mode(platform: &mut impl Platform, mode: Mode, install_mode: Option<u32>) -> fmt::Result {
    if mode == Mode::SelfTest {
        writeln!(platform, "{TEST_MODE_WARNING}")?;
    }
    if install_mode.is_none() {
        writeln!(platform, "{UNKNOWN_MODE_WARNING}")?;
    }
    if install_mode == Some(adkos_bootinfo::UNPROVEN_TPM) {
        writeln!(platform, "{UNPROVEN_TPM_WARNING}")?;
    }
    let no_iommu = install_mode == Some(adkos_bootinfo::NO_IOMMU);
    let install_without_iommu = mode == Mode::Install && !platform.iommu().0;
    if no_iommu || install_without_iommu {
        writeln!(platform, "{NO_IOMMU_WARNING}")?;
    }
    if no_iommu || mode == Mode::Install {
        platform.allow_dma_without_iommu();
    }
    Ok(())
}

/// Up to `len` bytes of `log` from `offset`; none past its end.
#[must_use]
pub fn window(log: &[u8], offset: u64, len: usize) -> &[u8] {
    let rest = usize::try_from(offset)
        .ok()
        .and_then(|offset| log.get(offset..))
        .unwrap_or_default();
    rest.get(..len).unwrap_or(rest)
}

/// Writes the outcome of the check `name` in the line that `selftest` shows:
/// `adkos: check <name> ok <details>` or `adkos: check <name> failed: <error>`.
fn report(
    platform: &mut impl Platform,
    name: &str,
    outcome: Result<String, impl fmt::Debug>,
) -> fmt::Result {
    match outcome {
        Ok(details) => writeln!(platform, "adkos: check {name} ok {details}"),
        Err(error) => writeln!(platform, "adkos: check {name} failed: {error:?}"),
    }
}

/// The timer ticks the boot's checks of threads and programs may take: a
/// count of the ticks the CPU got, not of the clock, so a host that does not
/// run the machine does not fail them.
fn check_deadline(timer_hz: u32) -> u64 {
    u64::from(timer_hz).saturating_mul(THREAD_CHECK_SECONDS)
}

/// Waits `ms` milliseconds of the clock and returns how many passed, at least `ms`.
fn sleep(platform: &mut impl Platform, ms: u64) -> u64 {
    let start = platform.milliseconds();
    let passed = |platform: &mut _| Platform::milliseconds(platform).saturating_sub(start);
    while passed(platform) < ms {
        platform.wait_for_interrupt();
    }
    passed(platform)
}

/// Ticks since `start`, which an earlier `ticks()` returned.
fn elapsed(platform: &impl Platform, start: u64) -> u64 {
    platform.ticks().saturating_sub(start)
}

#[derive(Debug, PartialEq, Eq)]
enum FrameCheckError {
    OutOfFrames,
    Corrupted(u64),
    Leaked,
}

fn check_frames(platform: &mut impl Platform) -> Result<(), FrameCheckError> {
    let before = platform.free_frames();
    let frames: [Option<Frame>; CHECKED_FRAMES] =
        core::array::from_fn(|_| platform.allocate_frame());
    for frame in frames.iter().flatten() {
        fill(platform.frame(frame), frame.address());
    }
    let mut result = Ok(());
    for frame in frames {
        let Some(frame) = frame else {
            result = result.and(Err(FrameCheckError::OutOfFrames));
            continue;
        };
        let mut expected = [0; FRAME_SIZE];
        fill(&mut expected, frame.address());
        if *platform.frame(&frame) != expected {
            result = result.and(Err(FrameCheckError::Corrupted(frame.address())));
        }
        platform.free_frame(frame);
    }
    result.and(if platform.free_frames() == before {
        Ok(())
    } else {
        Err(FrameCheckError::Leaked)
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ThreadCheckError {
    SpawnFailed(usize),
    TimedOut { finished: usize },
}

#[derive(Default)]
struct Rendezvous {
    started: AtomicUsize,
    finished: AtomicUsize,
    cpus: AtomicU64,
}

fn check_threads(
    platform: &mut impl Platform,
    online: u32,
    timeout: u64,
) -> Result<u32, ThreadCheckError> {
    let start = platform.ticks();
    let mut cpus = 0_u64;
    while cpus.count_ones() < online {
        let shared = Arc::new(Rendezvous::default());
        for index in 0..THREADS {
            let shared = Arc::clone(&shared);
            let work = Box::new(move |cpu: usize| {
                shared.cpus.fetch_or(1 << (cpu % 64), Ordering::Relaxed);
                shared.started.fetch_add(1, Ordering::AcqRel);
                while shared.started.load(Ordering::Acquire) < THREADS {
                    core::hint::spin_loop();
                }
                shared.finished.fetch_add(1, Ordering::AcqRel);
            });
            if !platform.spawn(work) {
                return Err(ThreadCheckError::SpawnFailed(index));
            }
        }
        loop {
            let finished = shared.finished.load(Ordering::Acquire);
            if finished == THREADS {
                break;
            }
            if elapsed(platform, start) > timeout {
                return Err(ThreadCheckError::TimedOut { finished });
            }
            platform.yield_now();
        }
        cpus |= shared.cpus.load(Ordering::Relaxed);
        if elapsed(platform, start) > timeout {
            break;
        }
    }
    Ok(cpus.count_ones())
}

#[derive(Debug, PartialEq, Eq)]
enum HeapCheckError {
    Corrupted,
    Grew { before: usize, after: usize },
    FailedAllocationKeptFrames,
}

#[derive(Debug)]
#[expect(dead_code, reason = "the fields are only shown through Debug")]
enum UserCheckError {
    Initrd(adkos_initrd::Error),
    MissingProgram(&'static str),
    NotStarted(u32),
    TimedOut(u32),
    Unexpected(u32, Option<UserOutcome>),
    LeakedFrames(u32, u64),
    Leftovers(usize, usize),
    SameLayout,
    NoMemory(shares::Shortfall),
}

/// Logs what the CPUs saw at their switches so far, when the platform counts
/// them.
fn log_switches(platform: &mut impl Platform) -> fmt::Result {
    match platform.switches() {
        Some(switches) => writeln!(platform, "{switches}"),
        None => Ok(()),
    }
}

#[derive(Debug, Clone, Copy)]
enum Expected {
    Exit,
    Fault(&'static str, u64, Option<u64>),
    CodeWrite,
}

const PROCESSES: &[(u32, &str, u64, Expected)] = &[
    (shares::HELLO, "hello", 0, Expected::Exit),
    (
        2,
        "fault",
        1,
        Expected::Fault("page-fault", PAGE_FAULT_USER_READ, Some(KERNEL_ADDRESS)),
    ),
    (
        3,
        "fault",
        2,
        Expected::Fault("general-protection", 0, None),
    ),
    (4, "fault", 3, Expected::CodeWrite),
    (PING, "ping", 0, Expected::Exit),
    (PONG, "pong", 0, Expected::Exit),
    (
        7,
        "fault",
        4,
        Expected::Fault("general-protection", 0, None),
    ),
];
const FAULT_RESTARTED: u32 = 4;
const FAULT_RESTARTS: u8 = 2;
const SERVICE: process::Quota = process::Quota {
    pages: 0,
    handles: adkos_abi::SERVICE_HANDLES as u64,
    messages: adkos_abi::SERVICE_MESSAGES as u64,
    programs: 64,
};
const PING: u32 = 5;
/// How many round trips `ping` times after its checked ones in a `selftest`
/// boot, for the report's `ipc-rtt-ns`.
const TIMED_ROUND_TRIPS: u64 = 1_000;
const PONG: u32 = 6;

impl Expected {
    fn matches(self, run: &UserRun) -> bool {
        match (self, run.outcome) {
            (Self::Exit, Some(UserOutcome::Exited(0))) => true,
            (
                Self::Fault(name, expected, at),
                Some(UserOutcome::Killed(Killed {
                    fault,
                    code,
                    address,
                    ..
                })),
            ) => fault == name && code == expected && address == at,
            (
                Self::CodeWrite,
                Some(UserOutcome::Killed(Killed {
                    fault,
                    code,
                    address,
                    ..
                })),
            ) => {
                fault == "page-fault"
                    && code == PAGE_FAULT_USER_WRITE
                    && address.is_some_and(|address| {
                        (run.code..run.code.saturating_add(run.size)).contains(&address)
                    })
            }
            _ => false,
        }
    }
}

const DISPLAY: u32 = 7;
const INPUT: u32 = 8;
const SHELL: u32 = 9;
const BLOCK: u32 = 10;
const FILES: u32 = 14;
const NET: u32 = 15;
const ECHO: u32 = 16;
const USB: u32 = 17;
/// The driver of the network card that [`NET`] uses.
const CARD: u32 = 21;
/// The process ids of the `xhci` drivers past the first, [`USB`]: one per
/// further USB controller, up to the first id the shell's programs take.
const MORE_USB: core::ops::Range<u32> = 26..process::FIRST_LAUNCHED;
const USERS: u32 = 18;
const SELFTEST: u32 = 19;
/// The time service, whose argument is the firmware clock
/// ([`adkos_bootinfo::Clock::digits`]), or 0 without one.
const TIME: u32 = 20;
/// The service `selftest` crashes to time how long it takes to answer again:
/// `fault`, as the check's process that is restarted, which ended before, and
/// the argument with which it answers.
const ANSWERS: u32 = FAULT_RESTARTED;
const ANSWERS_ARGUMENT: u64 = 10;
/// `selftest`'s argument holds the shell's process id below this bit, the
/// number of its reports channels from it, and from [`SELFTEST_TPM`] the
/// TPM's [`tpm::Tpm::argument`], zero without one.
const REPORTS_COUNT: u32 = 16;
const SELFTEST_TPM: u32 = 32;
const TPM_SIZE: u64 = 0x1000;
const XHCI_BAR: u8 = 0x10;
/// Set in the argument of `xhci`, `virtio-net`, `net`, `display`, `nvme`, `ahci` and
/// `block`, above their interrupt count, in test mode: `xhci` is then handed
/// a channel to serve the reports zone of a USB stick on, `net` asks for an
/// address at once, to check the network, `display` times its drawing, and
/// the disk drivers only show the IOMMU blocking their DMA.
const TEST_MODE: u64 = 1 << 8;
const MAX_BLOCKS: usize = 4;
const VIRTIO: u16 = 0x1af4;
/// The transitional and the modern device ids of a virtio disk and network
/// card; either is driven through the modern transport.
const VIRTIO_BLOCK: [u16; 2] = [0x1001, 0x1042];
const VIRTIO_NET: [u16; 2] = [0x1000, 0x1041];
/// The bytes of a virtio device's common configuration the drivers use,
/// up to and including `queue_device`.
const VIRTIO_COMMON_SIZE: u64 = 0x38;
/// `VIRTIO_F_ACCESS_PLATFORM`, feature bit 33, in the second feature word.
const ACCESS_PLATFORM: u32 = 1 << 1;
const NVME_CLASS: u16 = 0x0108;
const NVME_BAR: u8 = 0x10;
const AHCI_CLASS: u16 = 0x0106;
const AHCI_BAR: u8 = 0x24;

/// The devices to drive, the number of disks and whether there is a network
/// card. Test mode relaxes the DMA rules; it and a closed boot serve no
/// disk, and turn the decoding and bus mastering of each one off, but for
/// the disks whose driver in test mode only shows the IOMMU blocking its
/// DMA and never reads the disk ([`proves_its_dma_blocked`]), unless their
/// DMA goes around the IOMMU, so that the proof could not be made.
fn drivable(
    platform: &mut impl Platform,
    functions: &[process::Pci],
    claims: &mut pci::Claims,
    mode: Mode,
) -> (Vec<Driven>, usize, bool) {
    if mode == Mode::SelfTest {
        platform.relax_dma();
    }
    let (hardware, blocks, net) = hardware(platform, functions, claims);
    if !matches!(mode, Mode::SelfTest | Mode::Closed) {
        return (hardware, blocks, net);
    }
    let (off, kept): (Vec<Driven>, Vec<Driven>) = hardware.into_iter().partition(|entry| {
        is_disk(entry.0)
            && !(mode == Mode::SelfTest
                && proves_its_dma_blocked(&entry.2)
                && !platform.bypasses_iommu(&entry.2))
    });
    for (id, _, pci) in &off {
        pci::refuse_dma(platform, pci);
        let (name, address) = (driver(*id, pci), Address(pci));
        say!(platform, "adkos: driver {name} for {address} off");
    }
    (kept, 0, net)
}

/// Whether the driver of disk `pci` knows test mode's flag: `nvme`, `ahci`
/// and the virtio `block` driver.
fn proves_its_dma_blocked(pci: &process::Pci) -> bool {
    [NVME_CLASS, AHCI_CLASS].contains(&pci.class)
        || pci.vendor == VIRTIO && VIRTIO_BLOCK.contains(&pci.id)
}

/// The process ids of the `xhci` drivers, one per USB controller.
fn usb_ids() -> impl Iterator<Item = u32> {
    core::iter::once(USB).chain(MORE_USB)
}

/// Whether `id` is one of the [`usb_ids`].
fn is_usb(id: u32) -> bool {
    id == USB || MORE_USB.contains(&id)
}

/// Whether `id` is one of the disk drivers, none of which serves a disk in
/// test mode.
fn is_disk(id: u32) -> bool {
    (BLOCK..FILES).contains(&id)
}

fn driver(id: u32, pci: &process::Pci) -> &'static str {
    match pci.class {
        _ if id == late_dma::PROCESS => "fault",
        NVME_CLASS => "nvme",
        AHCI_CLASS => "ahci",
        _ if id == CARD => "virtio-net",
        _ if is_usb(id) => "xhci",
        _ => "block",
    }
}

fn program(initrd: &'static [u8], name: &'static str) -> Result<&'static [u8], UserCheckError> {
    adkos_initrd::files(initrd)
        .find_map(|file| match file {
            Ok(file) if file.name == name => Some(Ok(file.data)),
            Ok(_) => None,
            Err(error) => Some(Err(UserCheckError::Initrd(error))),
        })
        .unwrap_or(Err(UserCheckError::MissingProgram(name)))
}

/// Claims, for the first `limit` virtio devices of one kind, the registers
/// that hold their common configuration (Virtio 1.2, 4.1.4.3), which must
/// fit in them; a device refused still counts, so each kind reads at most
/// `limit` feature words through pages of the register window. A device that does not offer `VIRTIO_F_ACCESS_PLATFORM` is
/// recorded as bypassing the IOMMU, since a hypervisor such as QEMU then
/// sends its DMA around it.
fn claim_virtio(
    platform: &mut impl Platform,
    claims: &mut pci::Claims,
    functions: &[process::Pci],
    (ids, limit): ([u16; 2], usize),
) -> Vec<(process::Object, process::Pci)> {
    functions
        .iter()
        .filter(|pci| pci.vendor == VIRTIO && ids.contains(&pci.id))
        .take(limit)
        .filter_map(|pci| Some((claim_common(platform, claims, pci)?, *pci)))
        .collect()
}

fn claim_common(
    platform: &mut impl Platform,
    claims: &mut pci::Claims,
    pci: &process::Pci,
) -> Option<process::Object> {
    let Some((bar, offset, length)) = pci::virtio_common(platform, pci) else {
        pci::refuse_dma(platform, pci);
        return None;
    };
    let registers = claim_registers(platform, claims, pci, bar)?;
    let process::Object::Registers { base, size } = registers else {
        return None;
    };
    let select = base.saturating_add(offset);
    let fits = length >= VIRTIO_COMMON_SIZE
        && offset.is_multiple_of(4)
        && offset
            .checked_add(VIRTIO_COMMON_SIZE)
            .is_some_and(|end| end <= size)
        && select % PAGE_SIZE <= PAGE_SIZE - 8;
    if !fits {
        pci::refuse_dma(platform, pci);
        return None;
    }
    match platform.read_indexed_register(select, 1) {
        Some(u32::MAX) | None => {
            pci::refuse_dma(platform, pci);
            return None;
        }
        Some(features) if features & ACCESS_PLATFORM == 0 => platform.bypass_iommu(pci),
        Some(_) => {}
    }
    Some(registers)
}

/// Keeps what the boot archive, the loader and the machine tell programs:
/// the programs and their keys, the release, the Secure Boot state, the
/// event log, the loader and `machine`.
fn keep_boot<L: Locks>(
    system: &mut process::System<L>,
    boot: &Boot<'_>,
    machine: process::Machine,
) {
    let program_keys = adkos_keys::List::parse(boot.program_keys).map(|(keys, _)| keys);
    system.programs(boot.initrd, program_keys);
    system.keep_boot(boot.release, boot.clock);
    system.keep_secure_boot(boot.secure_boot, boot.event_log, boot.loader);
    system.keep_machine(machine);
}

fn start_drivers(
    platform: &mut impl Platform,
    boot: &Boot<'_>,
    mode: Mode,
) -> Result<String, UserCheckError> {
    use process::{Object, Rights};
    let Boot {
        memory,
        initrd,
        base_slot,
        ..
    } = *boot;
    let display = terminal::clear_display(platform, boot.display);
    let present = pci::enumerate(platform, true);
    log_functions(platform, &present);
    let functions = pci::enumerate(platform, false);
    let (mut claims, tpm) = claims(platform, memory, display, boot.hardware);
    let trusted = claim_probe(platform, &mut claims, &functions)
        .is_none_or(|(pci, base)| probe_isolation(platform, pci, base));
    let late = cfg!(feature = "scenarios")
        .then(|| late_dma::claim(platform, &mut claims, &functions, mode));
    let (mut hardware, blocks, net) = drivable(platform, &functions, &mut claims, mode);
    hardware.extend(late.flatten());
    let echo = serves_echo(cfg!(feature = "scenarios"), net, boot.command_line);
    let drivers = services(&hardware, display.is_some(), echo, mode);
    let images = drivers
        .iter()
        .map(|&(_, name)| program(initrd, name))
        .collect::<Result<Vec<_>, _>>()?;
    let keyboard = terminal::keyboard_controller(platform);
    let serial = boot.serial.filter(|_| testing(mode));
    let legacy = (keyboard, serial.map(|port| port.line));
    let (isolated, interrupts) = protect(platform, &mut claims, &hardware, trusted, legacy);
    let usb: Vec<u32> = hardware
        .iter()
        .map(|entry| entry.0)
        .filter(|&id| is_usb(id))
        .collect();
    let machine = process::Machine::new(tpm.is_ok(), platform.iommu(), boot.install_mode);
    let free = shares::room(platform, &drivers, &images)?;
    platform.system(&mut |system| {
        let [keys, reader] = system.channel();
        let both = Rights::READ.with(Rights::WRITE);
        let ids = drivers.iter().map(|&(id, _)| id).collect::<Vec<_>>();
        for &id in &ids {
            shares::create(system, free, &ids, id);
        }
        system.set_testing(testing(mode));
        terminal::grant(system, keys, reader, keyboard, serial);
        keep_boot(system, boot, machine);
        let [service, client] = system.channel();
        system.grant(FILES, Object::Console, Rights::WRITE);
        system.grant(FILES, service, both);
        system.grant(SHELL, client, both);
        grant_net(system, echo);
        system.keep_tpm(tpm);
        let files_ends = users(system, tpm.ok(), mode);
        let done = terminal::shell_waits(system);
        let text = display.map(|display| terminal::screen(system, display));
        let zones = if mode == Mode::SelfTest {
            grant_selftest(system, done, tpm.ok(), text, usb.len())
        } else {
            Vec::new()
        };
        for &function in &functions {
            system.register("pci", Object::Pci(function));
        }
        grant_hardware(system, &hardware, keys, mode);
        grant_ends(system, files_ends);
        for &(id, interrupt) in &interrupts {
            system.grant(id, Object::Interrupt { number: interrupt }, Rights::READ);
        }
        for (&id, &zone) in usb.iter().zip(&zones) {
            system.grant(id, zone, both);
        }
        supervisor::supervise(system, &drivers, &hardware, mode);
    });
    let driver = |id| driver_argument(interrupts.iter().filter(|e| e.0 == id).count(), mode);
    let mut arguments = Vec::from([
        (FILES, files_argument(blocks, base_slot)),
        (USERS, tpm.map_or(0, |tpm| tpm.argument())),
        (TIME, boot.clock.map_or(0, adkos_bootinfo::Clock::digits)),
        (DISPLAY, driver(DISPLAY)),
        (SHELL, mode as u64),
        (NET, driver(NET)),
        (late_dma::PROCESS, late_dma::ARGUMENT),
        (ANSWERS, ANSWERS_ARGUMENT),
    ]);
    arguments.extend(hardware.iter().map(|entry| (entry.0, driver(entry.0))));
    arguments.push((SELFTEST, selftest_argument(usb.len(), tpm.ok())));
    options::count_the_memory(platform, boot.command_line);
    launch(platform, &drivers, images, &arguments, &interrupts)?;
    if display.is_some() {
        say!(platform, "adkos: driver display process={DISPLAY}");
    }
    Ok(summary(
        display.is_some(),
        blocks,
        net,
        [functions.len(), isolated, interrupts.len()],
    ))
}

/// Grants `net` the console and a channel to each of `echo`, which gets the
/// console too if it starts, and the shell; its channel to the driver of the
/// card follows.
fn grant_net<L: Locks>(system: &mut process::System<L>, echo: bool) {
    use process::{Object, Rights};
    let both = Rights::READ.with(Rights::WRITE);
    system.grant(NET, Object::Console, Rights::WRITE);
    if echo {
        system.grant(ECHO, Object::Console, Rights::WRITE);
    }
    for client in [ECHO, SHELL] {
        let [own, peer] = system.channel();
        system.grant(NET, own, both);
        system.grant(client, peer, both);
    }
}

/// The service that the driver `id` of a card or a disk serves.
const fn served_by(id: u32) -> u32 {
    if id == CARD { NET } else { FILES }
}

/// Grants each driver its device, DMA and the console, and a channel to the
/// service it serves: `xhci` sends keys, `virtio-net` serves `net`, and the
/// disk drivers serve `files`. A virtio driver also reads its device's
/// configuration space, to find its registers.
fn grant_hardware<L: Locks>(
    system: &mut process::System<L>,
    hardware: &[Driven],
    keys: process::Object,
    mode: Mode,
) {
    use process::{Object, Rights};
    let both = Rights::READ.with(Rights::WRITE);
    for &(id, object, pci) in hardware {
        let rights = if let Object::Registers { .. } = object {
            Rights::MAP
        } else {
            both
        };
        system.grant(id, object, rights);
        system.grant(id, Object::Dma, supervisor::dma_rights(mode));
        system.grant(id, Object::Console, Rights::WRITE);
        if is_usb(id) {
            system.grant(id, keys, Rights::WRITE);
            continue;
        }
        let [own, peer] = system.channel();
        system.grant(id, own, both);
        system.grant(served_by(id), peer, both);
        if is_virtio(&pci) {
            system.grant(id, Object::Record(process::Record::Config), Rights::READ);
        }
    }
}

/// One line per PCI function, with its address, vendor and device ids and
/// class with its programming interface, so a boot log says which devices the machine has: those past a gap
/// in a device's functions too, though no disk or network driver is offered
/// them yet.
fn log_functions(platform: &mut impl Platform, functions: &[process::Pci]) {
    for pci in functions {
        let (at, vendor, id, class) = (Address(pci), pci.vendor, pci.id, pci::class(platform, pci));
        say!(
            platform,
            "adkos: pci {at} {vendor:04x}:{id:04x} class={class:06x}"
        );
    }
}

/// A PCI function's address as a log line gives it: `bus:device.function`.
struct Address<'a>(&'a process::Pci);

impl fmt::Display for Address<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (bus, device, function) = (self.0.bus, self.0.device, self.0.function);
        write!(formatter, "{bus:02x}:{device:02x}.{function}")
    }
}

const fn yes(answer: bool) -> &'static str {
    if answer { "yes" } else { "no" }
}

/// The services to start, with their process ids. `install` runs as
/// [`FILES`], with the grants `files` gets: the console, the disks and the
/// shell's channel.
fn services(
    hardware: &[Driven],
    display: bool,
    echo: bool,
    mode: Mode,
) -> Vec<(u32, &'static str)> {
    let mut services = Vec::from([(INPUT, "input"), (SHELL, "shell")]);
    match mode {
        Mode::Normal => {
            services.extend([(FILES, "files"), (USERS, "users"), (TIME, "time")]);
        }
        Mode::SelfTest => services.extend([(SELFTEST, "selftest"), (ANSWERS, "fault")]),
        Mode::Install => services.push((FILES, "install")),
        Mode::Closed => {}
    }
    if display {
        services.push((DISPLAY, "display"));
    }
    services.extend(hardware.iter().map(|&(id, _, pci)| (id, driver(id, &pci))));
    if hardware.iter().any(|&(id, ..)| id == CARD) {
        services.push((NET, "net"));
    }
    if echo {
        services.push((ECHO, "echo"));
    }
    services
}

/// The console, the boot log, the channel on which it tells the shell it is
/// done, one to the service it crashes ([`ANSWERS`]), one channel to the reports zone of each of the `controllers` USB
/// controllers, the TPM's register page and the pages of a CRB's command and
/// response buffers, the TPM event log (empty without one), and, when
/// there is a display, the shell's text channel
/// to it, in that order. Returns the zones' ends of the channels, one for each
/// `xhci` to serve, so that no two drivers answer on one channel.
fn grant_selftest<L: Locks>(
    system: &mut process::System<L>,
    done: process::Object,
    tpm: Option<tpm::Tpm>,
    text: Option<process::Object>,
    controllers: usize,
) -> Vec<process::Object> {
    use process::{Object, Record, Rights};
    system.grant(SELFTEST, Object::Console, Rights::WRITE);
    system.grant(SELFTEST, Object::Record(Record::BootLog), Rights::READ);
    system.grant(SELFTEST, done, Rights::WRITE);
    let [asks, answers] = system.channel();
    system.grant(SELFTEST, asks, Rights::READ.with(Rights::WRITE));
    system.grant(ANSWERS, answers, Rights::READ.with(Rights::WRITE));
    let zones = (0..controllers)
        .map(|_| {
            let [reports, zone] = system.channel();
            system.grant(SELFTEST, reports, Rights::READ.with(Rights::WRITE));
            zone
        })
        .collect();
    for pages in tpm.iter().flat_map(tpm::Tpm::registers) {
        system.grant(SELFTEST, pages, Rights::MAP);
    }
    system.grant(SELFTEST, Object::Record(Record::EventLog), Rights::READ);
    if let Some(text) = text {
        system.grant(SELFTEST, text, Rights::WRITE);
    }
    zones
}

/// Grants `users` its handles and the shell its channels to `users` and to the
/// time service, which does not run outside a normal boot, and
/// answers the ends of its channels that `files` serves: the file system,
/// and the staging partition, which only a machine with a TPM uses. Outside
/// a normal boot it answers none, so `install`, which runs as [`FILES`],
/// gets no channel to `users`.
fn users<L: Locks>(
    system: &mut process::System<L>,
    tpm: Option<tpm::Tpm>,
    mode: Mode,
) -> Option<[process::Object; 2]> {
    use process::{Object, Record, Rights};
    let both = Rights::READ.with(Rights::WRITE);
    let [accounts, shell_accounts] = system.channel();
    system.grant(SHELL, shell_accounts, both);
    let shell_time = system.channel_to(TIME);
    system.grant(SHELL, shell_time, both);
    let users_time = system.channel_to(TIME);
    let [vault, storage] = system.channel();
    let [stager, staging] = system.channel();
    system.grant(USERS, Object::Console, Rights::WRITE);
    system.grant(USERS, accounts, both);
    system.grant(USERS, vault, both);
    system.grant(USERS, users_time, both);
    if let Some(tpm) = tpm.filter(|_| mode == Mode::Normal) {
        let mut pages = tpm.registers().into_iter();
        if let Some(registers) = pages.next() {
            system.grant(USERS, registers, Rights::MAP);
        }
        system.grant(USERS, Object::Namespace, Rights::READ);
        system.grant(USERS, Object::Record(Record::EventLog), Rights::READ);
        system.grant(USERS, Object::Record(Record::Loader), Rights::READ);
        system.grant(USERS, stager, both);
        for buffer in pages {
            system.grant(USERS, buffer, Rights::MAP);
        }
    }
    (mode == Mode::Normal).then_some([storage, staging])
}

/// Grants `files` its `ends` of the channels to `users`, and after them its
/// channel to the time service, which starts with it.
fn grant_ends<L: Locks>(system: &mut process::System<L>, ends: Option<[process::Object; 2]>) {
    let both = process::Rights::READ.with(process::Rights::WRITE);
    let Some(ends) = ends else {
        return;
    };
    let dates = system.channel_to(TIME);
    for end in ends.into_iter().chain([dates]) {
        system.grant(FILES, end, both);
    }
}

/// What device registers must stay clear of: the memory map, the kernel's
/// registers, the TPM and the boot framebuffer; and the TPM, unless its
/// registers or buffers reach the kernel's registers or the framebuffer.
fn claims(
    platform: &mut impl Platform,
    memory: &[MemoryRegion],
    display: Option<process::Display>,
    hardware: Option<Hardware>,
) -> (pci::Claims, Result<tpm::Tpm, tpm::Missing>) {
    let mut reserved = platform.kernel_registers();
    reserved.extend(display.map(|shown| (shown.base, shown.size)));
    let chipset = platform.chipset_space();
    let tpm = hardware.map_or(Err(tpm::Missing::NoTable), |hardware| hardware.tpm);
    let clear = tpm.and_then(|tpm| {
        tpm.clear_of(&reserved, &chipset)
            .then_some(tpm)
            .ok_or(tpm::Missing::Refused("registers"))
    });
    if clear != tpm {
        say!(platform, "{}", tpm::Line(&clear));
    }
    reserved.extend(chipset);
    if let Ok(tpm) = clear {
        reserved.push((tpm.page(), TPM_SIZE));
        reserved.extend(tpm.buffers.into_iter().flatten());
    }
    (pci::Claims::new(memory, reserved), clear)
}

/// Claims a memory BAR for a driver and turns its decoding on, or leaves its
/// decoding and bus mastering off when the BAR reaches memory or registers
/// that are not its own.
fn claim_registers(
    platform: &mut impl Platform,
    claims: &mut pci::Claims,
    pci: &process::Pci,
    bar: u8,
) -> Option<process::Object> {
    let (base, size) = pci::size_memory(platform, pci, bar)?;
    let space = (pci::Space::Memory, base, size);
    if pci::inside_bridges(platform, pci, space) && claims.take(base, size) {
        pci::decode_memory(platform, pci);
        return Some(process::Object::Registers { base, size });
    }
    pci::refuse_dma(platform, pci);
    say!(platform, "adkos: registers refused for {}", Address(pci));
    None
}

/// Whether a driver may take a function of this kind: a virtio device only
/// through the modern transport.
fn has_driver(platform: &mut impl Platform, pci: &process::Pci) -> bool {
    is_virtio(pci) && pci::virtio_common(platform, pci).is_some()
        || [NVME_CLASS, AHCI_CLASS].contains(&pci.class)
        || pci::is_xhci(platform, pci)
}

fn is_virtio(pci: &process::Pci) -> bool {
    pci.vendor == VIRTIO && (VIRTIO_BLOCK.contains(&pci.id) || VIRTIO_NET.contains(&pci.id))
}

/// Reserves the registers of every function of `present` (every function
/// found, those past a gap in a device's functions included) that no driver
/// takes, so that no driven device can claim them.
fn reserve(platform: &mut impl Platform, present: &[process::Pci], claims: &mut pci::Claims) {
    for pci in present {
        if has_driver(platform, pci) {
            continue;
        }
        for (space, base, size) in pci::ranges(platform, pci) {
            if space == pci::Space::Memory {
                claims.reserve(base, size);
            }
        }
    }
}

/// The devices to drive, how many of them are disks, and whether one is the
/// network card. The buses are walked once for `reserve` and
/// `usb_controllers`: claiming registers and isolating devices add or remove
/// no function.
fn hardware(
    platform: &mut impl Platform,
    functions: &[process::Pci],
    claims: &mut pci::Claims,
) -> (Vec<Driven>, usize, bool) {
    let present = pci::enumerate(platform, true);
    reserve(platform, &present, claims);
    let mut disks = claim_virtio(platform, claims, functions, (VIRTIO_BLOCK, MAX_BLOCKS));
    for (class, bar) in [(NVME_CLASS, NVME_BAR), (AHCI_CLASS, AHCI_BAR)] {
        let found = functions
            .iter()
            .filter(|pci| pci.class == class)
            .filter_map(|pci| Some((claim_registers(platform, claims, pci, bar)?, *pci)))
            .take(MAX_BLOCKS.saturating_sub(disks.len()))
            .collect::<Vec<_>>();
        disks.extend(found);
    }
    let mut hardware: Vec<Driven> = disks
        .into_iter()
        .zip(BLOCK..)
        .map(|((object, pci), id)| (id, object, pci))
        .collect();
    let blocks = hardware.len();
    let net = claim_virtio(platform, claims, functions, (VIRTIO_NET, 1))
        .pop()
        .map(|(registers, pci)| hardware.push((CARD, registers, pci)))
        .is_some();
    let controllers = usb_controllers(platform, &present, &hardware, claims);
    for ((registers, pci), id) in controllers.into_iter().zip(usb_ids()) {
        hardware.push((id, registers, pci));
    }
    (hardware, blocks, net)
}

/// The USB controllers to drive, one `xhci` each, as many as there are
/// [`usb_ids`]: every one that gets DMA once the devices already `driven`
/// are isolated, or else the first whose registers can be claimed, which
/// then shows why it cannot work. A chipset often shares one group between
/// its USB and SATA controllers, so only test mode, which relaxes the DMA
/// rules, drives such a controller. `present` holds every function found,
/// so controllers past a gap in the functions of a device are found too.
fn usb_controllers(
    platform: &mut impl Platform,
    present: &[process::Pci],
    driven: &[Driven],
    claims: &mut pci::Claims,
) -> Vec<(process::Object, process::Pci)> {
    for (_, _, pci) in driven {
        platform.isolate(pci);
    }
    let controllers: Vec<_> = present
        .iter()
        .copied()
        .filter(|pci| pci::is_xhci(platform, pci))
        .collect();
    let mut claim = |platform: &mut _, pci: &process::Pci| {
        Some((claim_registers(platform, claims, pci, XHCI_BAR)?, *pci))
    };
    let mut usable = Vec::new();
    for pci in &controllers {
        if usable.len() == usb_ids().count() {
            break;
        }
        let _ = platform.isolate(pci);
        if platform.allows_dma(pci) {
            usable.extend(claim(platform, pci));
        }
    }
    if usable.is_empty() {
        usable.extend(controllers.iter().find_map(|pci| claim(platform, pci)));
    }
    usable
}

/// `selftest`'s argument: the shell's process id, from bit
/// [`REPORTS_COUNT`] the number of its reports channels, one per `xhci`, and
/// from bit [`SELFTEST_TPM`] the TPM's argument.
fn selftest_argument(reports: usize, tpm: Option<tpm::Tpm>) -> u64 {
    let tpm = tpm.map_or(0, |tpm| tpm.argument());
    u64::from(SHELL) | (reports as u64) << REPORTS_COUNT | tpm << SELFTEST_TPM
}

/// The argument of each driver and of `display`: its interrupt count, with
/// [`TEST_MODE`] in test mode.
fn driver_argument(interrupts: usize, mode: Mode) -> u64 {
    let interrupts = interrupts as u64;
    if mode == Mode::SelfTest {
        interrupts | TEST_MODE
    } else {
        interrupts
    }
}

/// `files`, or `install`, gets the number of block devices in the low byte
/// and the base slot token above it.
fn files_argument(blocks: usize, base_slot: u64) -> u64 {
    let blocks = u64::try_from(blocks).unwrap_or(u64::MAX).min(0xff);
    blocks | (base_slot & ((1 << 56) - 1)) << 8
}

fn summary(display: bool, blocks: usize, net: bool, counts: [usize; 3]) -> String {
    let answer = |present: bool| if present { "yes" } else { "no" };
    let [pci, isolated, interrupts] = counts;
    format!(
        "display={} blocks={blocks} net={} pci={pci} isolated={isolated} interrupts={interrupts}",
        answer(display),
        answer(net)
    )
}

type Driven = (u32, process::Object, process::Pci);

/// Puts each driven device in a domain of its own, gives it DMA by the
/// mode's rules and an interrupt, and counts those the IOMMU isolates, which
/// only a `trusted` IOMMU does; one that bypasses the IOMMU
/// ([`Platform::bypass_iommu`]) never counts.
fn protect(
    platform: &mut impl Platform,
    claims: &mut pci::Claims,
    hardware: &[Driven],
    trusted: bool,
    (keyboard, serial_line): (bool, Option<u8>),
) -> (usize, Vec<(u32, u32)>) {
    let mut isolated = 0_usize;
    for (id, _, pci) in hardware {
        let own_domain = platform.isolate(pci) && trusted && !platform.bypasses_iommu(pci);
        isolated = isolated.saturating_add(usize::from(own_domain));
        let (name, address, alone) = (driver(*id, pci), Address(pci), yes(own_domain));
        say!(
            platform,
            "adkos: driver {name} for {address} process={id} isolated={alone}"
        );
        let allowed = platform.allows_dma(pci);
        if allowed && platform.only_relaxed(pci) {
            let device = records::Function::new(pci.bus, pci.device, pci.function);
            say!(platform, "{}", records::DmaOnlyInTestMode { device });
        }
        if !allowed {
            pci::refuse_dma(platform, pci);
            say!(platform, "adkos: dma refused for {address}");
        }
    }
    let mut interrupts: Vec<_> = hardware
        .iter()
        .filter_map(|driven| Some((driven.0, interrupt(platform, claims, driven)?)))
        .collect();
    let lines = [keyboard.then_some(KEYBOARD_LINE), serial_line];
    for line in lines.into_iter().flatten() {
        match platform.legacy_interrupt(line, INPUT) {
            Some(interrupt) => interrupts.push((INPUT, interrupt)),
            None => break,
        }
    }
    (isolated, interrupts)
}

/// The function the DMA probe drives and its registers, claimed before any
/// driver's as a driver's are, so never memory or another device's: QEMU's
/// `edu`, and only in an image built for the boot scenarios, since any device
/// can report its IDs.
fn claim_probe<'a>(
    platform: &mut impl Platform,
    claims: &mut pci::Claims,
    functions: &'a [process::Pci],
) -> Option<(&'a process::Pci, u64)> {
    let pci = functions.iter().find(|pci| is_dma_probe(pci))?;
    if let Some(process::Object::Registers { base, .. }) =
        claim_registers(platform, claims, pci, DMA_PROBE_BAR)
    {
        return Some((pci, base));
    }
    say!(platform, "adkos: iommu probe unavailable: no registers");
    None
}

fn is_dma_probe(pci: &process::Pci) -> bool {
    cfg!(feature = "scenarios") && (pci.vendor, pci.id) == DMA_PROBE
}

/// Runs the DMA probe on `pci`'s registers at `base` before any other
/// device is put in a domain, so that a device sharing the probe's IOMMU
/// group cannot keep it from a domain of its own, and says whether the
/// IOMMU may be trusted: only once the probe saw a stray DMA blocked. A
/// probe that could not run with an IOMMU present proves nothing, so it
/// fails closed like a stray DMA let through; without an IOMMU there is
/// nothing to trust and the mode's own rules apply.
fn probe_isolation(platform: &mut impl Platform, pci: &process::Pci, base: u64) -> bool {
    let Some((allowed, blocked)) = platform.probe_isolation(pci, base) else {
        say!(platform, "adkos: iommu probe unavailable: no domain");
        if !platform.iommu().0 {
            return true;
        }
        platform.distrust_iommu();
        return false;
    };
    if !blocked {
        platform.distrust_iommu();
    }
    say!(
        platform,
        "adkos: iommu mapped dma={} stray dma blocked={}",
        yes(allowed),
        yes(blocked)
    );
    blocked
}

fn launch(
    platform: &mut impl Platform,
    drivers: &[(u32, &str)],
    images: Vec<&'static [u8]>,
    arguments: &[(u32, u64)],
    interrupts: &[(u32, u32)],
) -> Result<(), UserCheckError> {
    for (&(id, _), image) in drivers.iter().zip(images) {
        let argument = arguments.iter().find(|entry| entry.0 == id).map_or_else(
            || interrupts.iter().filter(|entry| entry.0 == id).count() as u64,
            |entry| entry.1,
        );
        if !platform.start_process(id, image, argument) {
            return Err(UserCheckError::NotStarted(id));
        }
    }
    Ok(())
}

/// Programs a message interrupt for `pci`: MSI-X when the first entry of its
/// table, which the kernel itself writes, lies inside the `registers` claimed
/// for it or on a page the kernel can claim for it, and plain MSI otherwise.
fn interrupt(
    platform: &mut impl Platform,
    claims: &mut pci::Claims,
    (owner, registers, pci): &Driven,
) -> Option<u32> {
    if let Some((at, table)) = pci::message_table(platform, pci) {
        let own_table = owns_table(platform, claims, pci, registers, table);
        if own_table {
            pci::start_message_interrupts(platform, pci, at);
        }
        let interrupt = own_table
            .then(|| platform.interrupt(table, pci, *owner))
            .flatten();
        pci::finish_message_interrupts(platform, pci, at, interrupt.is_some());
        if own_table {
            return interrupt;
        }
    }
    let at = pci::message_capability(platform, pci)?;
    let message = platform.message(pci, *owner)?;
    pci::enable_message(platform, pci, at, message.address, message.data);
    Some(message.interrupt)
}

/// Whether the MSI-X entry at `table` is the device's own: inside its
/// claimed `registers`, or on a page inside its bridges' windows that no
/// memory, kernel register or other device holds or decodes, which it then
/// claims.
fn owns_table(
    platform: &mut impl Platform,
    claims: &mut pci::Claims,
    pci: &process::Pci,
    registers: &process::Object,
    table: u64,
) -> bool {
    if !table.is_multiple_of(MSIX_ENTRY) {
        return false;
    }
    if let &process::Object::Registers { base, size } = registers
        && table >= base
        && table < base.saturating_add(size)
    {
        return true;
    }
    let page = table & !(PAGE_SIZE - 1);
    pci::inside_bridges(platform, pci, (pci::Space::Memory, page, PAGE_SIZE))
        && !decoded_by_another(platform, pci, page)
        && claims.take(page, PAGE_SIZE)
}

/// Whether a function other than `pci` decodes memory on `page`, such as a
/// BAR no driver claimed, of a driven device or of one left without a driver.
fn decoded_by_another(platform: &mut impl Platform, pci: &process::Pci, page: u64) -> bool {
    let others = pci::enumerate(platform, true);
    others.iter().filter(|&other| other != pci).any(|other| {
        let ranges = pci::ranges(platform, other);
        ranges.iter().any(|&(space, base, size)| {
            space == pci::Space::Memory
                && base < page.saturating_add(PAGE_SIZE)
                && page < base.saturating_add(size)
        })
    })
}

fn check_user(
    platform: &mut impl Platform,
    initrd: &'static [u8],
    timeout: u64,
    timed: u64,
) -> Result<usize, UserCheckError> {
    let files = adkos_initrd::files(initrd)
        .collect::<Result<Vec<_>, _>>()
        .map_err(UserCheckError::Initrd)?;
    logged(write!(platform, "adkos: initrd files={}", files.len()));
    for file in &files {
        logged(write!(platform, " {}={}", file.name, file.data.len()));
    }
    say!(platform);
    let images = images(initrd, PROCESSES)?;
    let ids: Vec<u32> = PROCESSES.iter().map(|&(id, ..)| id).collect();
    let free = platform.free_frames();
    platform.system(&mut |system| {
        let [left, right] = system.channel();
        let both = process::Rights::READ.with(process::Rights::WRITE);
        for &id in &ids {
            shares::create(system, free, &ids, id);
            system.watch(id);
            if id != PONG {
                system.grant(id, process::Object::Console, process::Rights::ALL);
            }
        }
        shares::let_hello_launch(system, initrd);
        system.grant(PING, left, both);
        system.grant(PONG, right, both);
        system.supervise(FAULT_RESTARTED, None, FAULT_RESTARTS);
        system.set_testing(true);
    });
    let processes: Vec<_> = PROCESSES
        .iter()
        .map(|&(id, name, argument, expected)| {
            let argument = match id {
                PING | PONG => timed,
                _ => argument,
            };
            (id, name, argument, expected)
        })
        .collect();
    let runs = run_user(platform, &processes, images, timeout)?;
    let distinct = runs.iter().enumerate().all(|(index, run)| {
        runs.iter()
            .skip(index.saturating_add(1))
            .all(|other| run.code != other.code && run.stack != other.stack)
    });
    distinct
        .then_some(runs.len())
        .ok_or(UserCheckError::SameLayout)
}

fn images(
    initrd: &'static [u8],
    processes: &[(u32, &'static str, u64, Expected)],
) -> Result<Vec<&'static [u8]>, UserCheckError> {
    processes
        .iter()
        .map(|&(_, name, _, _)| program(initrd, name))
        .collect()
}

/// The index and id of the first process that has not finished yet.
fn first_unfinished(
    processes: &[(u32, &'static str, u64, Expected)],
    runs: &[Option<UserRun>],
) -> Option<(usize, u32)> {
    processes
        .iter()
        .zip(runs)
        .enumerate()
        .find_map(|(index, (&(id, ..), run))| run.is_none().then_some((index, id)))
}

/// Starts `processes`, waits for all of them, reports how each ended and
/// checks that each ended as expected, released its frames and left nothing
/// behind.
fn run_user(
    platform: &mut impl Platform,
    processes: &[(u32, &'static str, u64, Expected)],
    images: Vec<&'static [u8]>,
    timeout: u64,
) -> Result<Vec<UserRun>, UserCheckError> {
    for ((id, _, argument, _), image) in processes.iter().zip(images) {
        if !platform.start_process(*id, image, *argument) {
            return Err(UserCheckError::NotStarted(*id));
        }
    }
    let mut runs: Vec<Option<UserRun>> = vec![None; processes.len()];
    let start = platform.ticks();
    while let Some((waiting, id)) = first_unfinished(processes, &runs) {
        platform.system(&mut |system| {
            for ((id, ..), run) in processes.iter().zip(runs.iter_mut()) {
                if run.is_none() {
                    *run = system.finished(*id);
                }
            }
        });
        if runs.get(waiting).is_some_and(Option::is_some) {
            continue;
        }
        if elapsed(platform, start) > timeout {
            return Err(UserCheckError::TimedOut(id));
        }
        platform.yield_now();
    }
    let runs: Vec<UserRun> = runs.into_iter().flatten().collect();
    for ((id, _, _, expected), run) in processes.iter().zip(&runs) {
        logged(write!(
            platform,
            "adkos: process {id} code={:#x} stack={:#x} ",
            run.code, run.stack
        ));
        logged(match run.outcome {
            Some(UserOutcome::Exited(code)) => writeln!(platform, "exited code={code}"),
            Some(UserOutcome::Killed(Killed {
                fault,
                code,
                address: Some(address),
                ..
            })) => writeln!(
                platform,
                "killed {fault} code={code:#x} address={address:#x}"
            ),
            Some(UserOutcome::Killed(Killed { fault, code, .. })) => {
                writeln!(platform, "killed {fault} code={code:#x}")
            }
            None => writeln!(platform, "not loaded"),
        });
        if !expected.matches(run) {
            return Err(UserCheckError::Unexpected(*id, run.outcome));
        }
        if run.frames != run.released {
            return Err(UserCheckError::LeakedFrames(
                *id,
                run.frames.abs_diff(run.released),
            ));
        }
    }
    let mut live = (0, 0);
    platform.system(&mut |system| live = system.live());
    if live != (0, 0) {
        return Err(UserCheckError::Leftovers(live.0, live.1));
    }
    Ok(runs)
}

/// Checks that the heap does not grow when exercised twice and that an
/// impossible allocation fails without taking frames. Miri stops on an
/// allocation it cannot make instead of failing it, so it skips that part.
fn check_heap(platform: &impl Platform) -> Result<usize, HeapCheckError> {
    exercise_heap()?;
    let before = platform.heap_mapped();
    exercise_heap()?;
    let after = platform.heap_mapped();
    if after != before {
        return Err(HeapCheckError::Grew { before, after });
    }
    let frames = platform.free_frames();
    if !cfg!(miri)
        && Vec::<u8>::new()
            .try_reserve_exact(IMPOSSIBLE_ALLOCATION)
            .is_ok()
        || platform.free_frames() != frames
    {
        return Err(HeapCheckError::FailedAllocationKeptFrames);
    }
    Ok(after)
}

fn exercise_heap() -> Result<(), HeapCheckError> {
    let numbers: Vec<u64> = (0..HEAP_CHECK_ITEMS).collect();
    let boxes: Vec<Box<[u8; 100]>> = (0..HEAP_CHECK_ITEMS / 64)
        .map(|item| Box::new([item.to_le_bytes()[0]; 100]))
        .collect();
    let map: BTreeMap<u64, Vec<u8>> = (0..HEAP_CHECK_ITEMS / 64)
        .map(|item| {
            (
                item,
                alloc::vec![item.to_le_bytes()[0]; (item % 300) as usize],
            )
        })
        .collect();
    let intact = numbers.iter().sum::<u64>() == HEAP_CHECK_ITEMS * (HEAP_CHECK_ITEMS - 1) / 2
        && boxes
            .iter()
            .zip(0u64..)
            .all(|(bytes, item)| bytes.iter().all(|&byte| byte == item.to_le_bytes()[0]))
        && map.iter().all(|(item, bytes)| {
            bytes.len() == (item % 300) as usize
                && bytes.iter().all(|&byte| byte == item.to_le_bytes()[0])
        });
    if intact {
        Ok(())
    } else {
        Err(HeapCheckError::Corrupted)
    }
}

fn fill(bytes: &mut [u8; FRAME_SIZE], address: u64) {
    let seed = address.to_le_bytes();
    for (index, (byte, key)) in bytes.iter_mut().zip(seed.iter().cycle()).enumerate() {
        *byte = key ^ index.to_le_bytes()[0];
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    mod pci_tests;

    use std::boxed::Box;
    use std::collections::HashMap;
    use std::string::String;
    use std::vec;

    use adkos_bootinfo::MemoryKind;

    use super::*;

    const TEST_SERIAL: SerialPort = SerialPort {
        base: 0x3f8,
        line: 4,
    };

    #[test]
    fn outside_test_mode_a_run_reports_no_number_the_program_chose() {
        let exited = UserRun {
            stack: 0x7000_0000,
            outcome: Some(UserOutcome::Exited(0x4141_4141)),
            ..UserRun::default()
        };
        let killed = UserRun {
            outcome: Some(UserOutcome::Killed(Killed {
                cause: Cause::Memory,
                fault: "page-fault",
                code: 4,
                at: Some(0x4343_4343),
                address: Some(0x4242_4242),
            })),
            ..exited
        };
        let line = |run: &UserRun, testing| {
            let mut out = String::new();
            run.report(3, testing, &mut out).unwrap();
            String::from(out.trim_end())
        };
        assert_eq!(line(&exited, false), "adkos: process 3 exited");
        assert_eq!(line(&killed, false), "adkos: process 3 killed page-fault");
        assert_eq!(
            line(&exited, true),
            "adkos: process 3 exited code=1094795585"
        );
        assert_eq!(
            line(&killed, true),
            "adkos: process 3 killed page-fault address=0x42424242 stack=0x70000000"
        );
        let unstarted = UserRun::default();
        assert_eq!(line(&unstarted, false), "adkos: process 3 not started");
    }

    /// Far more than the threads of a check take on a busy host.
    const HUNG: std::time::Duration = std::time::Duration::from_secs(60);

    #[derive(Default)]
    struct FakePlatform {
        lock_cycles: Option<LockCycles>,
        yields: u32,
        console: String,
        memory: HashMap<u64, Box<[u8; FRAME_SIZE]>>,
        forgetful: bool,
        injected: Option<Fault>,
        /// Each time the boot log was told to keep lines or not.
        log_kept: Vec<bool>,
        ticks: u64,
        /// How long a tick of its clock is.
        tick_ms: u64,
        /// How long the loader ran before the clock started, if it said.
        loader_ms: Option<u64>,
        frames: KeptFrames,
        growing_heap: bool,
        spawned: usize,
        running: Vec<std::thread::JoinHandle<()>>,
        heap_reads: std::cell::Cell<usize>,
        layouts: u64,
        user_flaw: Option<UserFlaw>,
        system: process::System<lock::host::Host>,
        config: HashMap<u32, u32>,
        tables: Vec<(u64, u32)>,
        legacy: Vec<(u8, u32)>,
        lines: Lines,
        masks: HashMap<u32, u32>,
        /// Bits of configuration registers that no write clears.
        fixed: HashMap<u32, u32>,
        launched: Vec<(u32, u64)>,
        iommu: Option<Vec<u8>>,
        dma: DmaRules,
        probe: Option<(bool, bool)>,
        /// The registers the DMA probe was run on.
        probed_at: Option<u64>,
        /// How many devices were put in a domain.
        isolations: usize,
        /// How many devices were put in a domain before the DMA probe ran.
        isolated_when_probed: Option<usize>,
        kernel_registers: Vec<(u64, u64)>,
        /// Device registers by physical address.
        registers: HashMap<u64, u32>,
        bypassing: Vec<process::Pci>,
        /// Whether the kernel stopped the machine.
        stopped: bool,
        /// How many times the kernel restarted the machine.
        restarts: u32,
    }

    /// The legacy interrupt lines: not routed, routed, or routed on a machine
    /// without a PS/2 controller.
    #[derive(Default, PartialEq)]
    enum Lines {
        #[default]
        Unrouted,
        Routed,
        NoKeyboard,
    }

    #[derive(Default, PartialEq)]
    enum DmaRules {
        #[default]
        Strict,
        Relaxed,
        WithoutIommu,
        /// A probe saw a stray DMA go through outside test mode.
        Distrusted,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum UserFlaw {
        FixedLayout,
        Leaking,
        Wrong(u32),
        Lingering,
        /// Each program of the long test's stress loses the kernel a frame.
        Losing,
        Hung,
        /// No process exits, so the handles boot granted stay held.
        Running,
        /// `selftest` asks for the next boot of a run.
        Restarting,
    }

    const MEMORY: [MemoryRegion; 1] = [MemoryRegion {
        start: 1 << 20,
        pages: 16_384,
        kind: MemoryKind::Usable,
    }];

    /// Free maps of finished fakes, held by a static so Miri does not count
    /// them as leaks: the allocator borrows its map for `'static`.
    static KEPT: std::sync::Mutex<Vec<&'static mut [u64]>> = std::sync::Mutex::new(Vec::new());

    #[derive(Default)]
    struct KeptFrames(Option<FrameAllocator<'static>>);

    impl Drop for KeptFrames {
        fn drop(&mut self) {
            if let Some(frames) = self.0.take() {
                KEPT.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(frames.into_map());
            }
        }
    }

    /// Leaks `value` into a static, so it lives for `'static` without counting
    /// as a leak under Miri.
    pub(crate) fn keep(value: Vec<u8>) -> &'static [u8] {
        static KEPT_BYTES: std::sync::Mutex<Vec<&'static [u8]>> = std::sync::Mutex::new(Vec::new());
        let bytes: &'static [u8] = value.leak();
        KEPT_BYTES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(bytes);
        bytes
    }

    pub(crate) fn keep_str(value: String) -> &'static str {
        core::str::from_utf8(keep(value.into_bytes())).unwrap()
    }

    impl FakePlatform {
        fn with_memory(memory: &'static [MemoryRegion]) -> Self {
            let storage = FrameAllocator::storage(memory).unwrap();
            let words = vec![0; FrameAllocator::words(memory)].leak();
            Self {
                tick_ms: 250,
                loader_ms: None,
                frames: KeptFrames(Some(FrameAllocator::new(memory, words, &storage))),
                ..Self::default()
            }
        }

        fn new() -> Self {
            Self::with_memory(&MEMORY)
        }

        fn frames(&mut self) -> &mut FrameAllocator<'static> {
            self.frames.0.as_mut().unwrap()
        }
    }

    impl Write for FakePlatform {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.console.write_str(text)?;
            let ended = self.console.trim_end_matches('\n');
            let line = ended.rsplit('\n').next().unwrap();
            assert!(line.len() < MAX_LINE, "too long to write whole: {line}");
            Ok(())
        }
    }

    impl pci::Config for FakePlatform {
        fn pci_read(&mut self, address: u32) -> u32 {
            self.config.get(&address).copied().unwrap_or(u32::MAX)
        }

        fn pci_write(&mut self, address: u32, value: u32) {
            if self.config.contains_key(&address) {
                let mask = self.masks.get(&address).filter(|_| value == u32::MAX);
                let fixed = self.fixed.get(&address).copied().unwrap_or(0);
                self.config
                    .insert(address, mask.copied().unwrap_or(value) | fixed);
            }
        }
    }

    impl Platform for FakePlatform {
        fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE] {
            if self.forgetful {
                self.memory.clear();
            }
            self.memory
                .entry(frame.address())
                .or_insert_with(|| Box::new([0; FRAME_SIZE]))
        }

        fn spawn(&mut self, work: Work) -> bool {
            let cpu = self.spawned;
            self.spawned = self.spawned.saturating_add(1);
            self.running.push(std::thread::spawn(move || work(cpu % 3)));
            true
        }

        /// Lets the threads end before a tick passes, so no deadline of a check
        /// hangs on how busy the host is.
        fn yield_now(&mut self) {
            self.ticks = self.ticks.saturating_add(1);
            self.yields = self.yields.saturating_add(1);
            assert!(self.yields < 1_000_000, "a wait never ends");
            let start = std::time::Instant::now();
            while !self
                .running
                .iter()
                .all(std::thread::JoinHandle::is_finished)
            {
                assert!(start.elapsed() < HUNG, "the threads never end");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            self.running.clear();
        }

        fn allocate_frame(&mut self) -> Option<Frame> {
            self.frames().allocate()
        }

        fn free_frame(&mut self, frame: Frame) {
            self.frames().free(frame);
        }

        fn free_frames(&self) -> FreeFrames {
            FreeFrames {
                program: self.frames.0.as_ref().unwrap().free_frames() as u64,
                guard: 0,
                tables: 4096,
            }
        }

        fn heap_mapped(&self) -> usize {
            if self.growing_heap {
                self.heap_reads.set(self.heap_reads.get().saturating_add(1));
            }
            self.heap_reads.get().saturating_mul(4096)
        }

        fn keep_log(&mut self, keep: bool) {
            self.log_kept.push(keep);
        }

        fn inject(&mut self, fault: Fault) -> ! {
            self.injected = Some(fault);
            panic!("{}", self.console);
        }

        fn ticks(&self) -> u64 {
            self.ticks
        }

        fn switches(&self) -> Option<adkos_report::records::Switches> {
            Some(adkos_report::records::Switches {
                cpus: 1,
                count: self.launched.len() as u64,
                cleared: None,
                registers: None,
            })
        }

        fn milliseconds(&self) -> u64 {
            self.ticks.saturating_mul(self.tick_ms)
        }

        fn since_loader(&self) -> Option<u64> {
            self.loader_ms
                .map(|before| before.saturating_add(self.milliseconds()))
        }

        fn wait_for_interrupt(&mut self) {
            self.ticks = self.ticks.saturating_add(1);
        }

        fn start_process(&mut self, id: u32, _: &'static [u8], argument: u64) -> bool {
            self.launched.push((id, argument));
            assert!(self.launched.len() < 10_000, "a check never ends");
            if self.user_flaw == Some(UserFlaw::Losing) && argument & stress::GREEDY != 0 {
                assert!(self.allocate_frame().is_some());
            }
            if self.user_flaw != Some(UserFlaw::FixedLayout) {
                self.layouts = self.layouts.saturating_add(1);
            }
            let code = self.layouts.saturating_add(1) << 32;
            let killed = |fault, code, address| {
                UserOutcome::Killed(Killed {
                    cause: Cause::Other,
                    fault,
                    code,
                    at: None,
                    address,
                })
            };
            let outcome = match (id, argument) {
                _ if self.user_flaw == Some(UserFlaw::Wrong(id)) => UserOutcome::Exited(1),
                (SELFTEST, _) if self.user_flaw == Some(UserFlaw::Restarting) => {
                    UserOutcome::Exited(adkos_report::RESTART)
                }
                (_, 1) => killed("page-fault", 5, Some(KERNEL_ADDRESS)),
                (_, 2 | 4) => killed("general-protection", 0, None),
                (_, 3) => killed("page-fault", 7, Some(code.saturating_add(0x14e))),
                _ => UserOutcome::Exited(0),
            };
            let run = UserRun {
                code,
                size: 0x2000,
                stack: code << 8,
                outcome: Some(outcome),
                frames: 9,
                released: if self.user_flaw == Some(UserFlaw::Leaking) {
                    8
                } else {
                    9
                },
            };
            let hung = match self.user_flaw {
                Some(UserFlaw::Hung) => id == PONG,
                Some(UserFlaw::Running) => true,
                _ => false,
            };
            if !hung {
                self.system.finish(id, run);
            }
            if self.user_flaw == Some(UserFlaw::Lingering) {
                self.system.create(99, SERVICE);
            }
            true
        }

        type Locks = lock::host::Host;

        fn system(&mut self, work: &mut dyn FnMut(&mut process::System<lock::host::Host>)) {
            work(&mut self.system);
        }

        fn isolate(&mut self, pci: &process::Pci) -> bool {
            self.isolations = self.isolations.saturating_add(1);
            (!self.bypassing.contains(pci) || self.dma == DmaRules::Relaxed)
                && self
                    .iommu
                    .as_ref()
                    .is_some_and(|isolated| isolated.contains(&pci.device))
        }

        fn allows_dma(&mut self, pci: &process::Pci) -> bool {
            if self.dma == DmaRules::Distrusted {
                return false;
            }
            self.isolate(pci) || (self.dma != DmaRules::Strict && self.iommu.is_none())
        }

        fn relax_dma(&mut self) {
            self.dma = DmaRules::Relaxed;
        }

        fn only_relaxed(&mut self, pci: &process::Pci) -> bool {
            self.dma == DmaRules::Relaxed && (self.iommu.is_none() || self.bypassing.contains(pci))
        }

        fn iommu(&mut self) -> (bool, bool) {
            (self.iommu.is_some(), self.iommu.is_some())
        }

        fn allow_dma_without_iommu(&mut self) {
            if self.dma == DmaRules::Strict {
                self.dma = DmaRules::WithoutIommu;
            }
        }

        fn probe_isolation(&mut self, pci: &process::Pci, registers: u64) -> Option<(bool, bool)> {
            self.probed_at = Some(registers);
            self.isolated_when_probed = Some(self.isolations);
            self.probe.filter(|_| (pci.vendor, pci.id) == DMA_PROBE)
        }

        fn distrust_iommu(&mut self) {
            if self.dma != DmaRules::Relaxed {
                self.dma = DmaRules::Distrusted;
            }
        }

        fn kernel_registers(&mut self) -> Vec<(u64, u64)> {
            self.kernel_registers.clone()
        }

        fn read_indexed_register(&mut self, select: u64, index: u32) -> Option<u32> {
            self.registers.insert(select, index);
            let window = select.saturating_add(4);
            Some(self.registers.get(&window).copied().unwrap_or(u32::MAX))
        }

        fn bypass_iommu(&mut self, pci: &process::Pci) {
            self.bypassing.push(*pci);
        }

        fn bypasses_iommu(&mut self, pci: &process::Pci) -> bool {
            self.bypassing.contains(pci)
        }

        fn chipset_space(&mut self) -> Vec<(u64, u64)> {
            Vec::from([(0xfec0_0000, 0x140_0000)])
        }

        fn keyboard_controller(&mut self) -> bool {
            self.lines != Lines::NoKeyboard
        }

        fn image_pages(&self, image: &[u8]) -> u64 {
            (image.len() as u64).div_ceil(FRAME_SIZE as u64)
        }

        fn take_lock_cycles(&mut self) -> Option<LockCycles> {
            self.lock_cycles.take()
        }

        fn stop(&mut self) {
            self.stopped = true;
        }

        fn restart(&mut self) {
            self.restarts = self.restarts.saturating_add(1);
        }

        fn interrupt(&mut self, table: u64, _: &process::Pci, owner: u32) -> Option<u32> {
            self.tables.push((table, owner));
            (owner != 0).then_some(48)
        }

        fn message(&mut self, _: &process::Pci, owner: u32) -> Option<Message> {
            (owner != 0).then_some(Message {
                address: 0xfee0_0000,
                data: 0x4049,
                interrupt: 49,
            })
        }

        fn legacy_interrupt(&mut self, line: u8, owner: u32) -> Option<u32> {
            self.legacy.push((line, owner));
            (self.lines != Lines::Unrouted).then_some(u32::from(line).saturating_add(50))
        }
    }

    const HARDWARE: Hardware = Hardware {
        processors: 2,
        online: 2,
        io_apics: 1,
        apic: "x2apic",
        clock: "acpi-pm",
        timer_hz: 4,
        timer_input_hz: 1000,
        tpm: Err(tpm::Missing::NoTable),
    };

    fn initrd() -> &'static [u8] {
        let files: Vec<(&str, &[u8])> = [
            "hello", "fault", "ping", "pong", "input", "shell", "files", "users", "stress",
            "selftest", "time",
        ]
        .into_iter()
        .map(|name| (name, name.as_bytes()))
        .collect();
        keep(adkos_initrd::archive(&files).unwrap())
    }

    fn boot(platform: &mut FakePlatform, command_line: &str) -> fmt::Result {
        boot_with(platform, command_line, Some(HARDWARE))
    }

    fn boot_with(
        platform: &mut FakePlatform,
        command_line: &str,
        hardware: Option<Hardware>,
    ) -> fmt::Result {
        start(
            platform,
            Boot {
                memory: &MEMORY,
                command_line,
                initrd: initrd(),
                program_keys: &[],
                base_slot: 0,
                display: None,
                hardware,
                machine: b"Test Box 1.0",
                clock: Some(adkos_bootinfo::Clock {
                    year: 2026,
                    month: 12,
                    day: 6,
                    hour: 9,
                    minute: 5,
                    second: 7,
                }),
                release: Some(adkos_bootinfo::Release { keys: 3, floor: 5 }),
                secure_boot: Some(adkos_bootinfo::SecureBoot {
                    enabled: 0,
                    setup_mode: 0,
                }),
                event_log: &[],
                loader: &[],
                install_image: false,
                install_mode: Some(adkos_bootinfo::STRICT),
                serial: Some(TEST_SERIAL),
            },
        )
    }

    #[test]
    fn names_an_unknown_machine_and_clock() {
        for name in [&b""[..], b"\xff"] {
            let mut platform = FakePlatform::new();
            let boot = Boot {
                memory: &MEMORY,
                command_line: "",
                initrd: &[],
                program_keys: &[],
                base_slot: 0,
                display: None,
                hardware: None,
                machine: name,
                clock: None,
                release: None,
                secure_boot: None,
                event_log: &[],
                loader: &[],
                install_image: false,
                install_mode: Some(adkos_bootinfo::STRICT),
                serial: None,
            };
            log_origin(&mut platform, &boot).unwrap();
            assert_eq!(
                platform.console,
                "adkos: machine unknown\nadkos: firmware clock unknown\nadkos: secure-boot unknown\n"
            );
        }
    }

    #[test]
    fn files_gets_the_block_count_and_the_base_slot() {
        assert_eq!(files_argument(3, 0), 3);
        assert_eq!(files_argument(2, 0xabc) >> 8, 0xabc);
        assert_eq!(files_argument(1000, u64::MAX), u64::MAX);
    }

    /// The console with the numbers of its `adkos: time` lines left out,
    /// since how long a stage takes depends on how fast the test runs.
    fn without_timings(console: &str) -> String {
        console
            .lines()
            .map(|line| match line.split_once(" ms=") {
                Some((stage, _)) if line.starts_with("adkos: time ") => format!("{stage} ms=\n"),
                _ => format!("{line}\n"),
            })
            .collect()
    }

    #[test]
    fn times_the_boot_from_the_start_of_the_loader_when_it_is_known() {
        let mut platform = FakePlatform::new();
        log_since_loader(&mut platform, "hardware").unwrap();
        assert_eq!(platform.console, "");
        platform.loader_ms = Some(40);
        platform.ticks += 1;
        log_since_loader(&mut platform, "drivers").unwrap();
        assert_eq!(platform.console, "adkos: loader to drivers ms=290\n");
    }

    /// `stress` counts only in a build for the boot scenarios.
    #[test]
    fn only_a_boot_in_test_mode_or_told_to_checks_under_load() {
        assert!(checks_under_load(Mode::SelfTest, ""));
        for mode in [Mode::Normal, Mode::Install, Mode::Closed] {
            assert!(!checks_under_load(mode, "stressed"));
            let told = checks_under_load(mode, "quiet stress");
            assert_eq!(told, cfg!(feature = "scenarios"));
        }
    }

    #[test]
    fn stage_times_are_in_milliseconds() {
        let mut platform = FakePlatform::new();
        let mut stage = Stage::start(&platform);
        platform.ticks += 3;
        stage.done(&mut platform, "one").unwrap();
        stage.done(&mut platform, "two").unwrap();
        assert_eq!(
            platform.console,
            "adkos: time one ms=750\nadkos: time two ms=0\n"
        );
    }

    #[test]
    fn a_closed_boot_leaves_every_disk_off_and_test_mode_serves_none() {
        let command = 0x8000_1004;
        for offers in [true, false] {
            for mode in [Mode::Normal, Mode::SelfTest, Mode::Closed] {
                let mut platform = FakePlatform::new();
                let disk = virtio_disk(&mut platform, 2, 0xfeb0_0000, offers);
                let claims = &mut pci::Claims::new(&[], Vec::new());
                let (driven, blocks, _) = drivable(&mut platform, &[disk], claims, mode);
                let on = mode == Mode::Normal || mode == Mode::SelfTest && offers;
                assert_eq!(driven.len(), usize::from(on), "{mode:?} {offers}");
                assert_eq!(blocks, usize::from(mode == Mode::Normal));
                assert_eq!(platform.config[&command], if on { 2 } else { 0 });
                assert_eq!(platform.dma == DmaRules::Relaxed, mode == Mode::SelfTest);
                let off = platform
                    .console
                    .contains("adkos: driver block for 00:02.0 off");
                assert_eq!(off, !on);
            }
        }
    }

    #[test]
    fn test_mode_drives_nvme_and_ahci_disks_only_to_prove_their_dma_blocked() {
        let at = |offset: u8| 0x8000_2000 | u32::from(offset);
        for (class, bar, name) in [
            (NVME_CLASS, NVME_BAR, "nvme"),
            (AHCI_CLASS, AHCI_BAR, "ahci"),
        ] {
            let disk = process::Pci {
                bus: 0,
                device: 4,
                function: 0,
                vendor: 0x1b36,
                id: 0x0010,
                class,
            };
            for (mode, driven) in [
                (Mode::Normal, true),
                (Mode::SelfTest, true),
                (Mode::Closed, false),
            ] {
                let mut platform = FakePlatform::new();
                for (offset, value, mask) in [(0x04, 0, 0), (bar, 0xfebd_0000, 0xffff_c000)] {
                    platform.config.insert(at(offset), value);
                    platform.masks.insert(at(offset), mask);
                }
                let claims = &mut pci::Claims::new(&[], Vec::new());
                let (hardware, blocks, _) = drivable(&mut platform, &[disk], claims, mode);
                assert_eq!(hardware.len(), usize::from(driven), "{name} {mode:?}");
                assert_eq!(blocks, usize::from(mode == Mode::Normal));
                let off = format!("adkos: driver {name} for 00:04.0 off");
                assert_eq!(platform.console.contains(&off), !driven);
            }
        }
        let other = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x8086,
            id: 0x7010,
            class: 0x0101,
        };
        assert!(
            !proves_its_dma_blocked(&other),
            "a disk without the test flag"
        );
        let same_id = process::Pci {
            id: VIRTIO_BLOCK[1],
            ..other
        };
        let virtio_net = process::Pci {
            vendor: VIRTIO,
            id: VIRTIO_NET[1],
            ..other
        };
        assert!(!proves_its_dma_blocked(&same_id), "another vendor's device");
        assert!(
            !proves_its_dma_blocked(&virtio_net),
            "a virtio network card"
        );
    }

    #[test]
    fn test_mode_starts_nvme_with_the_test_flag_and_no_files() {
        let address = 4_u32 << 11;
        let mut platform = FakePlatform::new();
        for (offset, value) in [(0x00, 0x0010_1b36), (0x04, 0x0006), (0x08, 0x0108_0200)] {
            platform
                .config
                .insert(0x8000_0000 | address | offset, value);
        }
        platform.config.insert(0x8000_0010 | address, 0xfebd_0000);
        platform.masks.insert(0x8000_0010 | address, 0xffff_c000);
        platform.iommu = Some(vec![4]);
        platform.user_flaw = Some(UserFlaw::Running);
        let names = ["input", "shell", "selftest", "fault", "nvme"];
        let files: Vec<(&str, &[u8])> = names.map(|name| (name, name.as_bytes())).to_vec();
        let boot = Boot {
            memory: &MEMORY,
            command_line: "selftest",
            initrd: keep(adkos_initrd::archive(&files).unwrap()),
            program_keys: &[],
            base_slot: 0,
            display: None,
            hardware: None,
            machine: &[],
            clock: None,
            release: None,
            secure_boot: None,
            event_log: &[],
            loader: &[],
            install_image: false,
            install_mode: Some(adkos_bootinfo::STRICT),
            serial: None,
        };
        let summary = start_drivers(&mut platform, &boot, Mode::SelfTest).unwrap();
        assert!(summary.contains("blocks=0"), "{summary}");
        let nvme = platform.launched.iter().find(|entry| entry.0 == BLOCK);
        assert_eq!(nvme.map(|entry| entry.1 & TEST_MODE), Some(TEST_MODE));
        assert!(!platform.launched.iter().any(|entry| entry.0 == FILES));
    }

    /// The devices of each kind of driver, each with an interrupt of its own.
    fn one_device_of_each_kind(platform: &mut FakePlatform) {
        let devices = 2_u8..7;
        for (device, ids, class) in [
            (
                2,
                u32::from(VIRTIO_BLOCK[1]) << 16 | u32::from(VIRTIO),
                0x0100_0000,
            ),
            (
                3,
                u32::from(VIRTIO_NET[1]) << 16 | u32::from(VIRTIO),
                0x0200_0000,
            ),
            (4, 0x0010_1b36, 0x0108_0200),
            (5, 0x2922_8086, 0x0106_0100),
            (6, 0x000d_1b36, 0x0c03_3000),
        ] {
            let base = 0xfe00_0000 | u32::from(device) << 20;
            virtio_disk(platform, device, base, true);
            let is_virtio = ids & 0xffff == u32::from(VIRTIO);
            let first = if is_virtio { 0x40 } else { 0x60 };
            let bar = if class == 0x0106_0100 { 0x24 } else { 0x10 };
            let address = 0x8000_0000 | u32::from(device) << 11;
            for (offset, value) in [
                (0x00, ids),
                (0x08, class),
                (0x10, 0),
                (bar, base),
                (0x34, first),
                (0x40, 0x0110_6009),
                (0x60, if is_virtio { 0x11 } else { 0x05 }),
                (0x64, 0x1000),
            ] {
                platform.config.insert(address | offset, value);
            }
            platform.masks.remove(&(address | 0x10));
            platform.masks.insert(address | bar, 0xffff_c000);
            platform.fixed.insert(address | 0x04, 0x0010_0000);
        }
        platform.iommu = Some(devices.collect());
    }

    /// What `id` was granted, in the order that gives each handle its number.
    fn granted(system: &process::System<lock::host::Host>, id: u32) -> Vec<&'static str> {
        use process::{Object, Record};
        let name = |object| match object {
            Object::Registers { .. } => "registers",
            Object::Dma => "dma",
            Object::Console => "console",
            Object::Channel { .. } => "channel",
            Object::Record(Record::Config) => "config",
            Object::Interrupt { .. } => "interrupt",
            _ => "other",
        };
        system.held(id).into_iter().map(name).collect()
    }

    /// Every driver in `user/src/bin` has its handles as constants: a change
    /// here changes them there.
    #[test]
    #[cfg_attr(miri, ignore = "boots two machines, which takes minutes under Miri")]
    fn drivers_get_their_handles_in_the_order_they_number_them() {
        let names = [
            "input",
            "shell",
            "files",
            "users",
            "time",
            "programs",
            "selftest",
            "fault",
            "block",
            "net",
            "virtio-net",
            "nvme",
            "ahci",
            "xhci",
        ];
        let files: Vec<(&str, &[u8])> = names.map(|name| (name, name.as_bytes())).to_vec();
        for (mode, zone) in [(Mode::Normal, None), (Mode::SelfTest, Some("channel"))] {
            let mut platform = FakePlatform::new();
            one_device_of_each_kind(&mut platform);
            platform.user_flaw = Some(UserFlaw::Running);
            let boot = Boot {
                memory: &MEMORY,
                command_line: "",
                initrd: keep(adkos_initrd::archive(&files).unwrap()),
                program_keys: &[],
                base_slot: 0,
                display: None,
                hardware: None,
                machine: &[],
                clock: None,
                release: None,
                secure_boot: None,
                event_log: &[],
                loader: &[],
                install_image: false,
                install_mode: Some(adkos_bootinfo::STRICT),
                serial: None,
            };
            start_drivers(&mut platform, &boot, mode).unwrap();
            platform.system(&mut |system| {
                let first = ["registers", "dma", "console", "channel"];
                let virtio = [&first[..], &["config", "interrupt"]].concat();
                let disk = [&first[..], &["interrupt"]].concat();
                let net = [&["console"][..], &["channel"; 3]].concat();
                let xhci = disk.iter().copied().chain(zone).collect::<Vec<_>>();
                assert_eq!(granted(system, BLOCK), virtio);
                assert_eq!(granted(system, CARD), virtio);
                assert_eq!(granted(system, BLOCK + 1), disk);
                assert_eq!(granted(system, BLOCK + 2), disk);
                assert_eq!(granted(system, NET), net);
                let channel = |id, handle: usize| match system.held(id).get(handle) {
                    Some(process::Object::Channel { id, .. }) => Some(*id),
                    _ => None,
                };
                assert_eq!(channel(NET, 3), channel(CARD, 3));
                assert!(channel(CARD, 3).is_some());
                assert_eq!(granted(system, USB), xhci);
            });
        }
    }

    #[test]
    #[cfg(not(feature = "scenarios"))]
    fn the_image_that_ships_serves_no_echo_even_in_test_mode() {
        let mut platform = FakePlatform::new();
        virtio_disk(&mut platform, 5, 0xfeb0_0000, true);
        let ids = u32::from(VIRTIO_NET[1]) << 16 | u32::from(VIRTIO);
        for (offset, value) in [(0x00, ids), (0x08, 0x0200_0000)] {
            platform
                .config
                .insert(0x8000_0000 | 5 << 11 | offset, value);
        }
        platform.iommu = Some(vec![5]);
        platform.user_flaw = Some(UserFlaw::Running);
        let names = ["input", "shell", "selftest", "fault", "virtio-net", "net"];
        let files: Vec<(&str, &[u8])> = names.map(|name| (name, name.as_bytes())).to_vec();
        let boot = Boot {
            memory: &MEMORY,
            command_line: "selftest echo",
            initrd: keep(adkos_initrd::archive(&files).unwrap()),
            program_keys: &[],
            base_slot: 0,
            display: None,
            hardware: None,
            machine: &[],
            clock: None,
            release: None,
            secure_boot: None,
            event_log: &[],
            loader: &[],
            install_image: false,
            install_mode: Some(adkos_bootinfo::STRICT),
            serial: None,
        };
        start_drivers(&mut platform, &boot, Mode::SelfTest).unwrap();
        assert!(platform.launched.iter().any(|entry| entry.0 == NET));
        assert!(platform.launched.iter().all(|entry| entry.0 != ECHO));
    }

    #[test]
    fn the_card_serves_the_network_and_a_disk_the_files() {
        assert_eq!([CARD, BLOCK].map(served_by), [NET, FILES]);
    }

    #[test]
    fn test_mode_starts_no_files_or_users() {
        let ids = |mode| {
            services(&[], false, false, mode)
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>()
        };
        let normal = ids(Mode::Normal);
        let selftest = ids(Mode::SelfTest);
        for id in [FILES, USERS, TIME] {
            assert!(normal.contains(&id) && !selftest.contains(&id));
        }
        assert!(selftest.contains(&SELFTEST));
        assert!((BLOCK..BLOCK + 4).all(is_disk));
        assert!(![FILES, NET, CARD, USB].into_iter().any(is_disk));
    }

    #[test]
    fn the_time_service_gets_the_clock_and_its_three_clients_a_channel_to_it() {
        let mut platform = FakePlatform::new();
        platform.user_flaw = Some(UserFlaw::Running);
        boot(&mut platform, "").unwrap();
        let time = platform.launched.iter().find(|entry| entry.0 == TIME);
        assert_eq!(time, Some(&(TIME, 20_261_206_090_507)));
        platform.system(&mut |system| {
            let peer = |object: process::Object| match object {
                process::Object::Channel { id, end: 0 } => process::Object::Channel { id, end: 1 },
                other => panic!("{other:?} is no first end"),
            };
            let clients: Vec<_> = system.held(TIME).into_iter().map(peer).collect();
            assert_eq!(clients.len(), 3);
            assert_eq!(system.held(SHELL).get(7), clients.first());
            assert_eq!(system.held(USERS).get(3), clients.get(1));
            let held = system.held(FILES);
            assert_eq!((held.len(), held.last()), (5, clients.last()));
        });
    }

    #[test]
    fn install_mode_runs_install_in_place_of_files_and_users() {
        let started = services(&[], false, false, Mode::Install);
        assert!(started.contains(&(FILES, "install")));
        assert!(
            !started
                .iter()
                .any(|&(id, _)| [USERS, SELFTEST, TIME].contains(&id))
        );
        let strict = Some(adkos_bootinfo::STRICT);
        assert_eq!(mode("stress", true, strict), Mode::Install);
        assert_eq!(mode("selftest", true, strict), Mode::SelfTest);
        assert_eq!(mode("install", false, strict), Mode::Normal);
    }

    #[test]
    fn an_unknown_install_mode_keeps_the_disk_and_the_accounts_closed() {
        assert_eq!(mode("", false, None), Mode::Closed);
        assert_eq!(mode("selftest", false, None), Mode::SelfTest);
        for known in [adkos_bootinfo::NO_IOMMU, adkos_bootinfo::UNPROVEN_TPM] {
            assert_eq!(mode("", false, Some(known)), Mode::Normal);
        }
        let started = services(&[], false, false, Mode::Closed);
        assert_eq!(started, [(INPUT, "input"), (SHELL, "shell")]);
        let mut system = process::System::<lock::host::Host>::new();
        assert!(users(&mut system, None, Mode::Closed).is_none());
    }

    #[test]
    fn only_a_normal_boot_gives_files_its_channels_to_users() {
        let mut system = process::System::<lock::host::Host>::new();
        assert!(users(&mut system, None, Mode::Normal).is_some());
        assert!(users(&mut system, None, Mode::Install).is_none());
        assert!(users(&mut system, None, Mode::SelfTest).is_none());
    }

    #[test]
    fn checks_get_ten_seconds_of_ticks() {
        assert_eq!(check_deadline(4), 40);
        assert_eq!(check_deadline(100), 1000);
        assert_eq!(check_deadline(u32::MAX), u64::from(u32::MAX) * 10);
    }

    #[test]
    fn start_reports_memory_and_checks_frames() {
        let mut platform = FakePlatform::new();
        boot(&mut platform, "selftest").unwrap();
        assert_eq!(
            without_timings(&platform.console),
            "adkos: hello from the kernel\n\
             adkos: machine Test Box 1.0\n\
             adkos: firmware clock 2026-12-06 09:05:07\n\
             adkos: secure-boot off\n\
             adkos: test mode, not secure: for diagnosis only; disks and accounts stay closed\n\
             adkos: memory usable=65536 KiB above-4g=0 KiB reclaimable=0 KiB regions=1\n\
             adkos: frames free=20479\n\
             adkos: check memory ok frames=8\n\
             adkos: check heap ok mapped=0 KiB\n\
             adkos: cpus=2 online=2 io-apics=1 apic=x2apic clock=acpi-pm timer=4 Hz input=1000 Hz\n\
             adkos: sleeping 1000 ms\n\
             adkos: woke after 1000 ms\n\
             adkos: check threads ok count=16 cpus=3\n\
             adkos: time threads ms=\n\
             adkos: initrd files=11 hello=5 fault=5 ping=4 pong=4 input=5 shell=5 files=5 users=5 stress=6 selftest=8 time=4\n\
             adkos: process 1 code=0x200000000 stack=0x20000000000 exited code=0\n\
             adkos: process 2 code=0x300000000 stack=0x30000000000 killed page-fault code=0x5 address=0xffff800000000000\n\
             adkos: process 3 code=0x400000000 stack=0x40000000000 killed general-protection code=0x0\n\
             adkos: process 4 code=0x500000000 stack=0x50000000000 killed page-fault code=0x7 address=0x50000014e\n\
             adkos: process 5 code=0x600000000 stack=0x60000000000 exited code=0\n\
             adkos: process 6 code=0x700000000 stack=0x70000000000 exited code=0\n\
             adkos: process 7 code=0x800000000 stack=0x80000000000 killed general-protection code=0x0\n\
             adkos: check user-mode ok processes=7 aslr=yes\n\
             adkos: time user-mode ms=\n\
             adkos: process 20 code=0x900000000 stack=0x90000000000 exited code=0\n\
             adkos: process 21 code=0xa00000000 stack=0xa0000000000 exited code=0\n\
             adkos: process 22 code=0xb00000000 stack=0xb0000000000 exited code=0\n\
             adkos: process 23 code=0xc00000000 stack=0xc0000000000 exited code=0\n\
             adkos: process 24 code=0xd00000000 stack=0xd0000000000 exited code=0\n\
             adkos: process 25 code=0xe00000000 stack=0xe0000000000 exited code=0\n\
             adkos: check stress ok processes=6\n\
             adkos: time stress ms=\n\
             adkos: switches cpus=1 count=13 cleared=none registers=none\n\
             adkos: process 21 code=0xf00000000 stack=0xf0000000000 exited code=0\n\
             adkos: process 22 code=0x1000000000 stack=0x100000000000 exited code=0\n\
             adkos: process 23 code=0x1100000000 stack=0x110000000000 exited code=0\n\
             adkos: process 24 code=0x1200000000 stack=0x120000000000 exited code=0\n\
             adkos: process 20 code=0x1300000000 stack=0x130000000000 exited code=0\n\
             adkos: check wakes ok processes=5 seconds=3\n\
             adkos: time wakes ms=\n\
             adkos: memory free=81916 KiB before drivers\n\
             adkos: drivers started display=no blocks=0 net=no pci=0 isolated=0 interrupts=0\n\
             adkos: time drivers ms=\n\
             adkos: idle\n"
        );
    }

    #[test]
    fn only_a_selftest_boot_asks_ping_to_time_round_trips() {
        let ping = |command_line| {
            let mut platform = FakePlatform::new();
            boot(&mut platform, command_line).unwrap();
            platform.launched.into_iter().find(|entry| entry.0 == PING)
        };
        assert_eq!(ping("selftest"), Some((PING, TIMED_ROUND_TRIPS)));
        assert_eq!(ping(""), Some((PING, 0)));
    }

    #[test]
    fn the_keyboard_and_serial_lines_go_to_input_through_the_io_apic() {
        let mut platform = FakePlatform::new();
        boot(&mut platform, "selftest").unwrap();
        assert_eq!(platform.legacy, [(1, INPUT)]);
        let mut routed = FakePlatform {
            lines: Lines::Routed,
            ..FakePlatform::new()
        };
        boot(&mut routed, "selftest").unwrap();
        assert_eq!(routed.legacy, [(1, INPUT), (4, INPUT)]);
        assert!(routed.console.contains(" interrupts=2\n"));
    }

    #[test]
    fn without_a_ps2_controller_input_gets_no_keyboard_ports_or_line() {
        let mut platform = FakePlatform {
            lines: Lines::NoKeyboard,
            user_flaw: Some(UserFlaw::Running),
            ..FakePlatform::new()
        };
        boot(&mut platform, "selftest").unwrap();
        assert_eq!(platform.legacy, [(4, INPUT)]);
        assert!(platform.console.contains("adkos: no ps/2 controller\n"));
        for base in terminal::KEYBOARD_PORTS {
            let none = process::Object::Ports { base, count: 0 };
            assert!(platform.system.held(INPUT).contains(&none));
        }
    }

    #[test]
    fn outside_test_mode_the_serial_port_takes_no_keys() {
        let mut routed = FakePlatform {
            lines: Lines::Routed,
            ..FakePlatform::new()
        };
        boot(&mut routed, "").unwrap();
        if cfg!(feature = "scenarios") {
            assert_eq!(routed.legacy, [(1, INPUT), (4, INPUT)]);
        } else {
            assert_eq!(routed.legacy, [(1, INPUT)]);
            assert!(routed.console.contains(" interrupts=1\n"));
        }
    }

    #[test]
    fn input_keeps_its_handle_numbers_without_the_keyboard_or_serial_port() {
        for keyboard in [false, true] {
            for serial in [None, Some(TEST_SERIAL)] {
                let mut system = process::System::<lock::host::Host>::new();
                assert!(system.create(INPUT, SERVICE));
                assert!(system.create(SHELL, SERVICE));
                let [keys, reader] = system.channel();
                terminal::grant(&mut system, keys, reader, keyboard, serial);
                let next = system.grant(INPUT, process::Object::Console, process::Rights::READ);
                assert_eq!(next, Some(6));
            }
        }
    }

    #[test]
    fn the_users_service_learns_whether_a_tpm_was_found() {
        let users = |tpm| {
            let mut platform = FakePlatform::new();
            boot_with(&mut platform, "", Some(Hardware { tpm, ..HARDWARE })).unwrap();
            platform.launched.into_iter().find(|entry| entry.0 == USERS)
        };
        let tpm = |control, interface| tpm::Tpm {
            control,
            interface,
            buffers: None,
        };
        assert_eq!(users(Err(tpm::Missing::NoTable)), Some((USERS, 0)));
        let fifo = tpm(0xfed4_0000, tpm::Interface::Fifo);
        assert_eq!(users(Ok(fifo)), Some((USERS, 1)));
        let crb = tpm(0xfed4_0040, tpm::Interface::Crb);
        assert_eq!(users(Ok(crb)), Some((USERS, 0x40_0002)));
        let amd = tpm(0xfd21_0510, tpm::Interface::AcpiStart);
        assert_eq!(users(Ok(amd)), Some((USERS, 0x510_0003)));
    }

    #[test]
    fn in_test_mode_selftest_gets_the_tpm_and_event_log_and_users_does_not() {
        let crb = tpm::Tpm {
            control: 0xfed4_0040,
            interface: tpm::Interface::Crb,
            buffers: Some([(0xfed4_0000, 0x1000); 2]),
        };
        let mut platform = FakePlatform::new();
        platform.user_flaw = Some(UserFlaw::Running);
        let hardware = Hardware {
            tpm: Ok(crb),
            ..HARDWARE
        };
        boot_with(&mut platform, "selftest", Some(hardware)).unwrap();
        let argument = platform.launched.iter().find(|entry| entry.0 == SELFTEST);
        assert_eq!(
            argument.map(|entry| entry.1 >> SELFTEST_TPM),
            Some(crb.argument())
        );
        let registers = process::Object::Registers {
            base: 0xfed4_0000,
            size: TPM_SIZE,
        };
        platform.system(&mut |system| {
            assert!(system.held(SELFTEST).contains(&registers));
            assert!(!system.held(USERS).contains(&registers));
            let event_log = process::Object::Record(process::Record::EventLog);
            assert!(system.held(SELFTEST).contains(&event_log));
        });
    }

    #[test]
    fn users_gets_the_tpm_outside_test_mode() {
        let tpm = tpm::Tpm {
            control: 0xfed4_0040,
            interface: tpm::Interface::Crb,
            buffers: Some([(0xfed4_0000, 0x1000), (0xdd85_8000, 0x1000)]),
        };
        let hardware = Hardware {
            tpm: Ok(tpm),
            ..HARDWARE
        };
        let mut platform = FakePlatform::new();
        platform.user_flaw = Some(UserFlaw::Running);
        boot_with(&mut platform, "", Some(hardware)).unwrap();
        platform.system(&mut |system| {
            let held = system.held(USERS);
            let [registers, buffers @ ..] = &tpm.registers()[..] else {
                panic!("no registers");
            };
            assert_eq!(held.get(4), Some(registers));
            assert_eq!(held.get(9..), Some(buffers));
        });
    }

    #[test]
    fn refuses_a_tpm_whose_buffers_reach_the_kernel_s_registers() {
        let mut platform = FakePlatform {
            kernel_registers: Vec::from([(0xfee0_0000, 0x1000)]),
            ..FakePlatform::new()
        };
        let tpm = tpm::Tpm {
            control: 0xfd21_0510,
            interface: tpm::Interface::AcpiStart,
            buffers: Some([(0xfee0_0000, 0x1000), (0xdd85_8000, 0x1000)]),
        };
        let hardware = Hardware {
            tpm: Ok(tpm),
            ..HARDWARE
        };
        boot_with(&mut platform, "", Some(hardware)).unwrap();
        let users = platform.launched.iter().find(|entry| entry.0 == USERS);
        assert_eq!(users, Some(&(USERS, 0)));
        let refused = "adkos: tpm interface=none refused=registers\n";
        assert!(platform.console.contains(refused));
    }

    #[test]
    fn user_check_detects_wrong_outcomes_leaks_hangs_and_fixed_layouts() {
        let check = |flaw| {
            let mut platform = FakePlatform::new();
            platform.user_flaw = flaw;
            check_user(&mut platform, initrd(), 10, 0)
        };
        assert_eq!(check(None).unwrap(), 7);
        assert!(matches!(
            check(Some(UserFlaw::Wrong(3))),
            Err(UserCheckError::Unexpected(3, Some(UserOutcome::Exited(1))))
        ));
        assert!(matches!(
            check(Some(UserFlaw::Leaking)),
            Err(UserCheckError::LeakedFrames(1, 1))
        ));
        assert!(matches!(
            check(Some(UserFlaw::FixedLayout)),
            Err(UserCheckError::SameLayout)
        ));
        assert!(matches!(
            check(Some(UserFlaw::Hung)),
            Err(UserCheckError::TimedOut(PONG))
        ));
        assert!(matches!(
            check(Some(UserFlaw::Lingering)),
            Err(UserCheckError::Leftovers(1, 0))
        ));
        let mut platform = FakePlatform::new();
        let missing = keep(adkos_initrd::archive(&[("hello", b"x")]).unwrap());
        assert!(matches!(
            check_user(&mut platform, missing, 10, 0),
            Err(UserCheckError::MissingProgram("fault"))
        ));
    }

    #[test]
    fn stress_check_detects_a_failed_process_and_a_missing_program() {
        let mut platform = FakePlatform::new();
        assert_eq!(
            stress::check(&mut platform, initrd(), 10, false).unwrap(),
            6
        );
        assert_eq!(platform.launched[0], (20, 20));
        platform.user_flaw = Some(UserFlaw::Wrong(22));
        assert!(matches!(
            stress::check(&mut platform, initrd(), 10, false),
            Err(UserCheckError::Unexpected(22, Some(UserOutcome::Exited(1))))
        ));
        let missing = keep(adkos_initrd::archive(&[("hello", b"x")]).unwrap());
        assert!(matches!(
            stress::check(&mut FakePlatform::new(), missing, 10, false),
            Err(UserCheckError::MissingProgram("stress"))
        ));
    }

    #[test]
    fn the_lock_cycles_are_logged_where_the_platform_times_them() {
        let mut platform = FakePlatform::new();
        lock_times::log(&mut platform, "wakes").unwrap();
        assert_eq!(platform.console, "");
        platform.lock_cycles = Some(LockCycles::default());
        lock_times::log(&mut platform, "wakes").unwrap();
        let said = LockCycles::default().line("wakes");
        assert_eq!(platform.console, format!("{said}\n"));
    }

    #[test]
    fn the_wake_check_keeps_each_cpu_busy_for_longer_than_a_program_sleeps() {
        let run = |cpus, long| {
            let mut platform = FakePlatform::new();
            let hardware = Hardware {
                online: cpus,
                ..HARDWARE
            };
            let said = wakes::check(&mut platform, initrd(), &hardware, 10, long).unwrap();
            (platform.launched, said)
        };
        let (launched, said) = run(1, false);
        let (busy, sleeps) = (4000 << 40, 1 << 33 | 3000 << 40);
        assert_eq!(launched, [(21, busy + 21), (22, busy + 22), (20, sleeps)]);
        assert_eq!(said, "processes=3 seconds=3");
        let (cpus, processes) = if cfg!(miri) {
            (2, 5)
        } else {
            (u32::try_from(cores::MAX_CPUS).unwrap(), 80)
        };
        let (launched, said) = run(cpus, true);
        assert_eq!(said, format!("processes={processes} seconds=60"));
        assert!(launched.iter().all(|&(id, _)| id < process::FIRST_LAUNCHED));
        let mut failing = FakePlatform::new();
        failing.user_flaw = Some(UserFlaw::Wrong(20));
        assert!(matches!(
            wakes::check(&mut failing, initrd(), &HARDWARE, 10, false),
            Err(UserCheckError::Unexpected(20, _))
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore = "repeats a boot's checks for minutes under Miri")]
    fn the_long_option_repeats_the_checks_in_a_selftest_boot_only() {
        let mut platform = FakePlatform::new();
        platform.tick_ms = 5_000;
        boot(&mut platform, "selftest long=1").unwrap();
        let line = "adkos: check long ok minutes=1 rounds=12 heap-grown=0 KiB\n";
        assert!(platform.console.contains(line), "{}", platform.console);
        assert_eq!(platform.log_kept, [false, true]);
        let counted = platform.console.matches("adkos: switches cpus=1 count=");
        assert_eq!(counted.count(), 2);
        let mut slow = FakePlatform::new();
        slow.tick_ms = 60_000;
        let least = soak::check(&mut slow, initrd(), 10, 1).unwrap();
        assert_eq!(least, "minutes=1 rounds=6 heap-grown=0 KiB");
        let greedy = |&&(id, argument): &&(u32, u64)| (id, argument) == (20, stress::GREEDY + 20);
        assert_eq!(platform.launched.iter().filter(greedy).count(), 12);
        assert!(!platform.console.contains("unknown boot option"));

        let mut normal = FakePlatform::new();
        boot(&mut normal, "long=1").unwrap();
        assert!(normal.console.contains("adkos: long=1 needs test mode\n"));
        assert!(normal.log_kept.is_empty());
        let mut absurd = FakePlatform::new();
        boot(&mut absurd, "selftest long=0").unwrap();
        assert!(
            absurd
                .console
                .contains("adkos: unknown boot option long=0\n")
        );
        assert!(absurd.log_kept.is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "boots six machines, which takes minutes under Miri")]
    fn a_boot_of_a_run_restarts_the_machine_only_when_selftest_asks() {
        let restarts = |command_line, flaw| {
            let mut platform = FakePlatform::new();
            platform.user_flaw = flaw;
            boot(&mut platform, command_line).unwrap();
            (platform.restarts, platform.console)
        };
        let asking = Some(UserFlaw::Restarting);
        let (count, console) = restarts("selftest loop=3", asking);
        assert_eq!(count, 1);
        let before_the_drivers = console
            .find("adkos: loop boots=3\n")
            .zip(console.find("adkos: drivers started"))
            .is_some_and(|(line, drivers)| line < drivers);
        assert!(before_the_drivers, "{console}");
        assert!(!console.contains("unknown boot option"));

        let ended = Some(UserFlaw::Wrong(SELFTEST));
        for flaw in [None, ended] {
            let (count, console) = restarts("selftest loop=3", flaw);
            assert_eq!(count, 0);
            let code = u64::from(flaw.is_some());
            let how = format!("exited code={code}");
            let ended = console.lines().rev().take(2).collect::<Vec<_>>();
            assert!(matches!(ended[..], ["adkos: loop ended", line] if line.contains(&how)));
        }
        for command_line in ["selftest", "selftest loop=0"] {
            let (count, console) = restarts(command_line, asking);
            assert_eq!(count, 0);
            assert!(!console.contains("adkos: loop boots="));
        }
        let (count, console) = restarts("loop=3", asking);
        assert_eq!(count, 0);
        assert!(console.contains("adkos: loop=3 needs test mode\n"));
    }

    #[test]
    fn a_long_test_that_fails_says_in_which_round_and_keeps_the_log_again() {
        let mut platform = FakePlatform::new();
        platform.user_flaw = Some(UserFlaw::Wrong(22));
        let failed = soak::check(&mut platform, initrd(), 10, 1);
        assert!(matches!(
            failed,
            Err(soak::SoakError::Failed { round: 1, .. })
        ));
        assert_eq!(platform.log_kept, [false, true]);

        let mut losing = FakePlatform::new();
        losing.user_flaw = Some(UserFlaw::Losing);
        assert!(matches!(
            soak::check(&mut losing, initrd(), 10, 1),
            Err(soak::SoakError::LeakedPages { round: 1, pages: 6 })
        ));

        let mut growing = FakePlatform::new();
        growing.growing_heap = true;
        growing.tick_ms = 60_000;
        assert!(matches!(
            soak::check(&mut growing, initrd(), 10, 1),
            Err(soak::SoakError::HeapKeepsGrowing { rounds: 6, .. })
        ));
        assert_eq!(growing.log_kept, [false, true]);
    }

    #[test]
    fn too_little_memory_for_the_services_stops_the_machine() {
        const SMALL: [MemoryRegion; 1] = [MemoryRegion {
            start: 1 << 20,
            pages: 256,
            kind: MemoryKind::Usable,
        }];
        let mut platform = FakePlatform::with_memory(&SMALL);
        boot(&mut platform, "").unwrap();
        assert!(platform.stopped);
        assert!(platform.console.contains(
            "adkos: stopped: not enough memory: input needs 132 KiB to start, \
             its share of the 17404 KiB free is 0 KiB\n"
        ));
        assert!(!platform.console.contains("sleeping"));
        assert!(!platform.console.contains("drivers started"));
        assert!(!platform.console.contains("adkos: idle"));
        let services = [INPUT, SHELL, FILES, USERS, TIME];
        assert!(
            !platform
                .launched
                .iter()
                .any(|entry| services.contains(&entry.0))
        );
    }

    #[test]
    fn start_skips_the_sleep_without_a_timer() {
        let mut platform = FakePlatform::new();
        boot_with(&mut platform, "selftest", None).unwrap();
        assert!(platform.console.contains("adkos: no timer\n"));
        assert_eq!(platform.ticks, 0);
    }

    #[test]
    fn unknown_boot_options_are_reported_and_ignored() {
        let mut platform = FakePlatform::new();
        boot(&mut platform, "verbose fault=nope\n").unwrap();
        assert!(
            platform
                .console
                .contains("adkos: unknown boot option verbose\n")
        );
        assert!(
            platform
                .console
                .contains("adkos: unknown boot option fault=nope\n")
        );
        assert!(!platform.console.contains("adkos: process 20 "));
        assert!(platform.console.ends_with("adkos: idle\n"));
    }

    #[test]
    fn fault_options_are_injected_after_the_report() {
        for &(name, fault) in Fault::ALL {
            let mut platform = FakePlatform::new();
            let line = std::format!("selftest fault={name}");
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                boot(&mut platform, &line)
            }));
            assert!(outcome.is_err());
            assert_eq!(platform.injected, Some(fault));
            assert!(
                platform
                    .console
                    .ends_with(&std::format!("adkos: injecting fault={name}\n"))
            );
        }
    }

    #[test]
    #[cfg(not(feature = "scenarios"))]
    fn test_options_need_test_mode() {
        let mut platform = FakePlatform::new();
        boot(&mut platform, "stress echo one-cpu fault=null-deref").unwrap();
        assert_eq!(platform.injected, None);
        assert!(!platform.console.contains("check stress"));
        assert!(
            platform
                .console
                .contains("adkos: fault=null-deref needs test mode\n")
        );
        assert!(
            platform
                .console
                .contains("adkos: one-cpu needs test mode\n")
        );
        assert!(platform.launched.iter().all(|entry| entry.0 != ECHO));
    }

    #[test]
    fn frame_check_detects_memory_that_does_not_hold_its_contents() {
        let mut platform = FakePlatform {
            forgetful: true,
            ..FakePlatform::new()
        };
        let first = (1 << 20) + PAGE_SIZE;
        assert_eq!(
            check_frames(&mut platform),
            Err(FrameCheckError::Corrupted(first))
        );
    }

    #[test]
    fn heap_check_exercises_allocations_and_detects_growth() {
        assert_eq!(check_heap(&FakePlatform::new()), Ok(0));
        let growing = FakePlatform {
            growing_heap: true,
            ..FakePlatform::new()
        };
        assert_eq!(
            check_heap(&growing),
            Err(HeapCheckError::Grew {
                before: 4096,
                after: 8192
            })
        );
    }

    #[test]
    fn message_interrupts_are_found_programmed_and_unmasked() {
        let pci = process::Pci {
            bus: 0,
            device: 3,
            function: 0,
            vendor: 0x1af4,
            id: 0x1000,
            class: 0x0200,
        };
        let at = |offset: u32| 0x8000_1800 | offset;
        let mut platform = FakePlatform::new();
        for (offset, value) in [
            (0x04, 0x0010_0005),
            (0x14, 0xfebd_1000),
            (0x18, 0xfebd_100c),
            (0x1c, 0x0000_0001),
            (0x34, 0x50),
            (0x50, 0x0000_6009),
            (0x60, 0x0002_0011),
            (0x64, 0x0000_2002),
        ] {
            platform.config.insert(at(offset), value);
        }
        let registers = process::Object::Registers {
            base: 0x1_febd_1000,
            size: 0x4000,
        };
        let claims = &mut pci::Claims::new(&[], Vec::new());
        assert_eq!(
            interrupt(&mut platform, claims, &(CARD, registers, pci)),
            Some(48)
        );
        assert_eq!(platform.tables, [(0x1_febd_3000, CARD)]);
        assert_eq!(platform.config[&at(0x60)] >> 30, 0b10);
        assert_eq!(platform.config[&at(0x04)], 0x0000_0007);
        platform.config.insert(at(0x04), 0x0010_0007);
        assert_eq!(interrupt(&mut platform, claims, &(0, registers, pci)), None);
        assert_eq!(platform.config[&at(0x60)] >> 30, 0);
        platform.config.insert(at(0x04), 0x0000_0005);
        assert_eq!(
            interrupt(&mut platform, claims, &(CARD, registers, pci)),
            None
        );
        assert_eq!(platform.tables.len(), 2);
    }

    #[test]
    fn plain_message_interrupts_are_programmed_when_there_is_no_table() {
        let pci = process::Pci {
            bus: 0,
            device: 31,
            function: 2,
            vendor: 0x8086,
            id: 0x2922,
            class: AHCI_CLASS,
        };
        let at = |offset: u32| 0x8000_fa00 | offset;
        let mut platform = FakePlatform::new();
        for (offset, value) in [
            (0x04, 0x0010_0007),
            (0x34, 0x80),
            (0x80, 0x0080_a805),
            (0x84, 0),
            (0x88, 0),
            (0x8c, 0),
            (0xa8, 0x0000_0012),
        ] {
            platform.config.insert(at(offset), value);
        }
        assert_eq!(
            interrupt(
                &mut platform,
                &mut pci::Claims::new(&[], Vec::new()),
                &(5, process::Object::Console, pci)
            ),
            Some(49)
        );
        assert_eq!(
            [0x80, 0x84, 0x88, 0x8c, 0x04].map(|offset| platform.config[&at(offset)]),
            [0x0081_a805, 0xfee0_0000, 0, 0x4049, 0x0000_0407]
        );
        assert!(platform.tables.is_empty());
        platform.config.insert(at(0x80), 0x0000_a805);
        assert_eq!(
            interrupt(
                &mut platform,
                &mut pci::Claims::new(&[], Vec::new()),
                &(0, process::Object::Console, pci)
            ),
            None
        );
        assert_eq!(platform.config[&at(0x80)], 0x0000_a805);
    }

    #[test]
    fn the_kernel_writes_a_message_table_only_on_the_device_own_pages() {
        let pci = process::Pci {
            bus: 0,
            device: 3,
            function: 0,
            vendor: 0x1b36,
            id: 0x0010,
            class: NVME_CLASS,
        };
        let at = |offset: u32| 0x8000_1800 | offset;
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x1000,
            kind: MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, vec![(0xfebd_8000, 0x1000)]);
        let registers = process::Object::Registers {
            base: 0xfebd_0000,
            size: 0x4000,
        };
        let cases = [
            (0x0010_0000, false),
            (0xfebd_8010, false),
            (0xfebd_3ff8, false),
            (0xfebd_3ff0, true),
            (0xfebd_c000, true),
            (0xfebd_c010, false),
        ];
        for (table, owned) in cases {
            let mut platform = FakePlatform::new();
            for (offset, value) in [
                (0x04, 0x0010_0006),
                (0x10, table & !0xfff),
                (0x34, 0x60),
                (0x60, 0x0000_0011),
                (0x64, table & 0xff8),
            ] {
                platform.config.insert(at(offset), value);
            }
            let found = interrupt(&mut platform, claims, &(1, registers, pci));
            assert_eq!(found.is_some(), owned, "{table:#x}");
            let written = if owned {
                vec![(u64::from(table), 1)]
            } else {
                vec![]
            };
            assert_eq!(platform.tables, written);
            assert_eq!(platform.config[&at(0x60)] >> 31, u32::from(owned));
        }
    }

    /// A virtio network card at `bus` and `device`, driven through its ports,
    /// whose MSI-X table lies at `table` in a memory BAR 1 nothing claimed.
    fn net_card(platform: &mut FakePlatform, bus: u8, device: u8, table: u32) -> Driven {
        let address = 0x8000_0000 | u32::from(bus) << 16 | u32::from(device) << 11;
        for (offset, value) in [
            (0x04, 0x0010_0001),
            (0x14, table & !0xfff),
            (0x34, 0x60),
            (0x60, 0x0000_0011),
            (0x64, table & 0xff8 | 1),
        ] {
            platform.config.insert(address | offset, value);
        }
        let pci = process::Pci {
            bus,
            device,
            function: 0,
            vendor: VIRTIO,
            id: VIRTIO_NET[1],
            class: 0,
        };
        let ports = process::Object::Ports {
            base: 0xc000,
            count: 0x20,
        };
        (CARD, ports, pci)
    }

    #[test]
    fn a_message_table_on_another_device_registers_is_not_written() {
        let mut platform = FakePlatform::new();
        for (offset, value) in [
            (0x00, 0x1234_8086),
            (0x04, 0x0000_0003),
            (0x0c, 0x0001_0000),
            (0x18, 0x0001_0100),
            (0x20, 0xfe00_fe00),
            (0x24, 0x0000_fff0),
        ] {
            platform.config.insert(0x8000_1000 | offset, value);
        }
        for (device, base) in [(0_u32, 0xfe00_0000), (1, 0xfe01_0000)] {
            let address = 1 << 16 | device << 11;
            add_xhci(&mut platform, address);
            platform.config.insert(0x8000_0004 | address, 0x0006);
            platform.config.insert(0x8000_000c | address, 0);
            platform.config.insert(0x8000_0010 | address, base);
            platform.masks.insert(0x8000_0010 | address, 0xffff_c000);
        }
        let claims = &mut pci::Claims::new(&[], Vec::new());
        let (driven, _, _) = hardware(&mut platform, &[], claims);
        assert_eq!(driven.len(), 1);
        let card = net_card(&mut platform, 1, 2, 0xfe01_0000);
        interrupt(&mut platform, claims, &card);
        assert_eq!(platform.tables, []);
    }

    #[test]
    fn a_refused_message_table_leaves_memory_decoding_and_msix_off() {
        let mut platform = FakePlatform::new();
        let card = net_card(&mut platform, 0, 5, 0x0010_0000);
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, Vec::new());
        interrupt(&mut platform, claims, &card);
        assert_eq!(platform.tables, []);
        assert_eq!(platform.config[&0x8000_2804], 0x0010_0001);
        assert_eq!(platform.config[&0x8000_2860], 0x0000_0011);
    }

    #[test]
    fn memory_registers_are_sized_then_enabled() {
        let pci = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x1b36,
            id: 0x0010,
            class: NVME_CLASS,
        };
        let at = |offset: u32| 0x8000_2000 | offset;
        let mut platform = FakePlatform::new();
        for (offset, value, mask) in [
            (0x04, 0x0010_0000, 0),
            (0x10, 0xfebd_0004, 0xffff_c004),
            (0x14, 0x0000_0001, u32::MAX),
        ] {
            platform.config.insert(at(offset), value);
            platform.masks.insert(at(offset), mask);
        }
        assert_eq!(
            pci::size_memory(&mut platform, &pci, NVME_BAR),
            Some((0x1_febd_0000, 0x4000))
        );
        assert_eq!(platform.config[&at(0x04)], 0);
        pci::decode_memory(&mut platform, &pci);
        assert_eq!(platform.config[&at(0x04)], 0x0000_0002);
        assert_eq!(platform.config[&at(0x10)], 0xfebd_0004);
        platform.config.insert(at(0x10), 0xc001);
        assert_eq!(pci::size_memory(&mut platform, &pci, NVME_BAR), None);
        platform.config.insert(at(0x10), 0);
        assert_eq!(pci::size_memory(&mut platform, &pci, NVME_BAR), None);
        platform.config.insert(at(0x24), 0xfebd_5000);
        platform.masks.insert(at(0x24), 0xffff_f000);
        assert_eq!(
            pci::size_memory(&mut platform, &pci, AHCI_BAR),
            Some((0xfebd_5000, 0x1000))
        );
        assert_eq!(pci::size_memory(&mut platform, &pci, 0x28), None);
    }

    #[test]
    fn a_bar_over_memory_leaves_its_device_off_and_the_next_one_is_claimed() {
        let xhci = |device| process::Pci {
            bus: 0,
            device,
            function: 0,
            vendor: 0x1b36,
            id: 0x000d,
            class: pci::USB_CLASS,
        };
        let functions = [xhci(2), xhci(3)];
        let mut platform = FakePlatform::new();
        for (device, base) in [(2_u32, 0x10_0000), (3, 0xfebd_0000)] {
            add_xhci(&mut platform, device << 11);
            platform.config.insert(0x8000_0004 | device << 11, 0x0006);
            platform.config.insert(0x8000_0010 | device << 11, base);
            platform
                .masks
                .insert(0x8000_0010 | device << 11, 0xffff_c000);
        }
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: adkos_bootinfo::MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, Vec::new());
        let (driven, _, _) = hardware(&mut platform, &functions, claims);
        let registers = process::Object::Registers {
            base: 0xfebd_0000,
            size: 0x4000,
        };
        assert_eq!(driven, [(USB, registers, xhci(3))]);
        assert_eq!(platform.config[&0x8000_1004], 0);
        assert_eq!(platform.config[&0x8000_1804], 0x0006);
    }

    /// Gives the fake function at configuration `address` the identity of
    /// QEMU's xHCI controller.
    fn add_xhci(platform: &mut FakePlatform, address: u32) {
        platform.config.insert(0x8000_0000 | address, 0x000d_1b36);
        platform.config.insert(0x8000_0008 | address, 0x0c03_3000);
    }

    #[test]
    fn the_usb_controller_the_iommu_isolates_is_driven_even_past_a_gap() {
        let shared = 2_u32 << 11;
        let own = 3 << 11 | 2 << 8;
        let mut platform = FakePlatform::new();
        platform.config.insert(0x8000_0000 | 3 << 11, 0x1485_1022);
        platform.config.insert(0x8000_000c | 3 << 11, 0x0080_0000);
        for (address, base) in [(shared, 0xfebd_0000), (own, 0xfebe_0000)] {
            add_xhci(&mut platform, address);
            platform.config.insert(0x8000_0004 | address, 0x0006);
            platform.config.insert(0x8000_000c | address, 0);
            platform.config.insert(0x8000_0010 | address, base);
            platform.masks.insert(0x8000_0010 | address, 0xffff_c000);
        }
        platform.iommu = Some(vec![3]);
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: adkos_bootinfo::MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, Vec::new());
        let (driven, _, _) = hardware(&mut platform, &[], claims);
        let [(id, _, pci)] = driven.as_slice() else {
            panic!("one controller should be driven: {driven:?}");
        };
        assert_eq!((*id, pci.device, pci.function), (USB, 3, 2));
    }

    #[test]
    fn every_usb_controller_that_gets_dma_is_driven() {
        let mut platform = FakePlatform::new();
        for (device, base) in [(2_u32, 0xfebd_0000), (3, 0xfebe_0000), (4, 0xfebf_0000)] {
            let address = device << 11;
            add_xhci(&mut platform, address);
            platform.config.insert(0x8000_0004 | address, 0x0006);
            platform.config.insert(0x8000_0010 | address, base);
            platform.masks.insert(0x8000_0010 | address, 0xffff_c000);
        }
        platform.iommu = Some(vec![2, 4]);
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: adkos_bootinfo::MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, Vec::new());
        let (driven, _, _) = hardware(&mut platform, &[], claims);
        let driven: Vec<_> = driven
            .iter()
            .map(|&(id, _, pci)| (id, pci.device))
            .collect();
        assert_eq!(driven, [(USB, 2), (MORE_USB.start, 4)]);
    }

    #[test]
    fn more_than_four_usb_controllers_are_driven() {
        let mut platform = FakePlatform::new();
        let devices = 2_u8..9;
        for device in devices.clone() {
            let address = u32::from(device) << 11;
            add_xhci(&mut platform, address);
            platform.config.insert(0x8000_0004 | address, 0x0006);
            platform
                .config
                .insert(0x8000_0010 | address, 0xfe00_0000 | u32::from(device) << 16);
            platform.masks.insert(0x8000_0010 | address, 0xffff_c000);
        }
        platform.iommu = Some(devices.clone().collect());
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: adkos_bootinfo::MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, Vec::new());
        let (driven, _, _) = hardware(&mut platform, &[], claims);
        let driven: Vec<_> = driven
            .iter()
            .map(|&(id, _, pci)| (id, pci.device))
            .collect();
        let expected: Vec<_> = usb_ids().zip(devices).collect();
        assert_eq!(driven, expected);
    }

    #[test]
    fn usb_ids_take_no_other_fixed_id_or_a_launched_one() {
        let fixed = PROCESSES.iter().chain(stress::STRESS).map(|entry| entry.0);
        let services = [
            DISPLAY, INPUT, SHELL, FILES, NET, CARD, ECHO, USERS, SELFTEST, TIME,
        ];
        let mut taken: Vec<u32> = fixed.chain(services).collect();
        taken.extend((BLOCK..).take(MAX_BLOCKS));
        assert!(usb_ids().all(|id| id < process::FIRST_LAUNCHED && !taken.contains(&id)));
        assert_eq!(usb_ids().count(), 75);
    }

    /// Checks that `hardware`, given `count` disks of `NVME_CLASS`, each
    /// with its own registers, listed over and over in `listed` functions,
    /// drives only the first `MAX_BLOCKS` of them, as blocks.
    fn drives_max_blocks(count: usize, listed: usize) {
        let count = u32::try_from(count).unwrap();
        let mut platform = FakePlatform::new();
        let disks: Vec<process::Pci> = (0..count)
            .map(|index| {
                let (bus, device) = (index / 32, index % 32);
                let address = bus << 16 | device << 11;
                platform.config.insert(0x8000_0004 | address, 0x0006);
                platform
                    .config
                    .insert(0x8000_0010 | address, 0xc000_0000 | index << 16);
                platform.masks.insert(0x8000_0010 | address, 0xffff_c000);
                process::Pci {
                    bus: u8::try_from(bus).unwrap(),
                    device: u8::try_from(device).unwrap(),
                    function: 0,
                    vendor: 0x1b36,
                    id: 0x0010,
                    class: NVME_CLASS,
                }
            })
            .collect();
        let functions: Vec<process::Pci> = disks.iter().copied().cycle().take(listed).collect();
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: adkos_bootinfo::MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, Vec::new());
        let (driven, blocks, _) = hardware(&mut platform, &functions, claims);
        let ids: Vec<u32> = driven.iter().map(|entry| entry.0).collect();
        assert_eq!(blocks, MAX_BLOCKS);
        assert_eq!(ids, (BLOCK..).take(MAX_BLOCKS).collect::<Vec<_>>());
    }

    #[test]
    fn disks_up_to_max_blocks_are_all_driven() {
        drives_max_blocks(MAX_BLOCKS, MAX_BLOCKS);
    }

    #[test]
    fn disks_past_max_blocks_are_left_undriven() {
        for count in [MAX_BLOCKS + 1, 10 * MAX_BLOCKS] {
            drives_max_blocks(count, count);
        }
    }

    #[test]
    fn millions_of_listed_disks_drive_only_max_blocks() {
        let listed = if cfg!(miri) { 1_000 } else { 1_000_000 };
        drives_max_blocks(10 * MAX_BLOCKS, listed);
    }

    #[test]
    fn controllers_past_the_last_usb_id_are_left_undriven() {
        let mut platform = FakePlatform::new();
        for device in 1_u32..11 {
            platform
                .config
                .insert(0x8000_000c | device << 11, 0x0080_0000);
            for function in 0..8 {
                let address = device << 11 | function << 8;
                add_xhci(&mut platform, address);
                platform.config.insert(0x8000_0004 | address, 0x0006);
                let base = 0xc000_0000 | (device * 8 + function) << 16;
                platform.config.insert(0x8000_0010 | address, base);
                platform.masks.insert(0x8000_0010 | address, 0xffff_c000);
            }
        }
        platform.iommu = Some((1..11).collect());
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: adkos_bootinfo::MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, Vec::new());
        let (driven, _, _) = hardware(&mut platform, &[], claims);
        let ids: Vec<_> = driven.iter().map(|entry| entry.0).collect();
        assert_eq!(ids, usb_ids().collect::<Vec<_>>());
    }

    #[test]
    fn each_xhci_serves_its_own_reports_channel() {
        let mut platform = FakePlatform::new();
        for (device, base) in [(2_u32, 0xfebd_0000), (4, 0xfebf_0000)] {
            let address = device << 11;
            add_xhci(&mut platform, address);
            platform.config.insert(0x8000_0004 | address, 0x0006);
            platform.config.insert(0x8000_0010 | address, base);
            platform.masks.insert(0x8000_0010 | address, 0xffff_c000);
        }
        platform.iommu = Some(vec![2, 4]);
        platform.user_flaw = Some(UserFlaw::Running);
        let names = ["input", "shell", "selftest", "fault", "xhci"];
        let files: Vec<(&str, &[u8])> = names.map(|name| (name, name.as_bytes())).to_vec();
        let boot = Boot {
            memory: &MEMORY,
            command_line: "selftest",
            initrd: keep(adkos_initrd::archive(&files).unwrap()),
            program_keys: &[],
            base_slot: 0,
            display: None,
            hardware: None,
            machine: &[],
            clock: None,
            release: None,
            secure_boot: None,
            event_log: &[],
            loader: &[],
            install_image: false,
            install_mode: Some(adkos_bootinfo::STRICT),
            serial: None,
        };
        start_drivers(&mut platform, &boot, Mode::SelfTest).unwrap();
        let channels = |id| {
            let held = platform.system.held(id);
            held.into_iter()
                .filter(|object| matches!(object, process::Object::Channel { .. }))
                .collect::<Vec<_>>()
        };
        let (first, second) = (channels(USB), channels(MORE_USB.start));
        let shared = first.iter().filter(|end| second.contains(end)).count();
        assert_eq!((first.len(), shared), (2, 1));
        let selftest = u64::from(SHELL) | 2 << REPORTS_COUNT;
        assert!(platform.launched.contains(&(SELFTEST, selftest)));
    }

    #[test]
    fn a_display_on_registers_no_program_may_map_is_left_out() {
        let shown = |base| process::Display {
            base,
            size: 0x1000,
            width: 32,
            height: 32,
            stride: 32,
            format: 0,
        };
        let mut platform = FakePlatform {
            kernel_registers: Vec::from([(0xfed0_0000, 0x1000)]),
            ..FakePlatform::new()
        };
        for (base, clear) in [
            (0xfecf_f000, true),
            (0xfed0_0000, false),
            (0xfed0_0800, false),
        ] {
            let kept = terminal::clear_display(&mut platform, Some(shown(base)));
            assert_eq!(kept, clear.then(|| shown(base)));
            let refused = platform
                .console
                .contains("adkos: display refused registers\n");
            assert_eq!(refused, !clear);
        }
        platform.console.clear();
        assert_eq!(terminal::clear_display(&mut platform, None), None);
        assert_eq!(platform.console, "");
    }

    #[test]
    fn test_mode_names_the_display_and_gives_it_the_test_flag() {
        let mut platform = FakePlatform::new();
        platform.user_flaw = Some(UserFlaw::Running);
        let names = ["input", "shell", "selftest", "fault", "display"];
        let files: Vec<(&str, &[u8])> = names.map(|name| (name, name.as_bytes())).to_vec();
        let boot = Boot {
            memory: &MEMORY,
            command_line: "selftest",
            initrd: keep(adkos_initrd::archive(&files).unwrap()),
            program_keys: &[],
            base_slot: 0,
            display: Some(process::Display {
                base: 0xc000_0000,
                size: 0x1000,
                width: 32,
                height: 32,
                stride: 32,
                format: 0,
            }),
            hardware: None,
            machine: &[],
            clock: None,
            release: None,
            secure_boot: None,
            event_log: &[],
            loader: &[],
            install_image: false,
            install_mode: Some(adkos_bootinfo::STRICT),
            serial: None,
        };
        start_drivers(&mut platform, &boot, Mode::SelfTest).unwrap();
        assert!(platform.launched.contains(&(DISPLAY, TEST_MODE)));
        assert!(
            platform
                .console
                .contains("adkos: driver display process=7\n")
        );
    }

    #[test]
    fn the_boot_log_lists_functions_past_a_gap() {
        let mut platform = FakePlatform::new();
        platform.config.insert(0x8000_0000 | 3 << 11, 0x1485_1022);
        platform.config.insert(0x8000_000c | 3 << 11, 0x0080_0000);
        platform
            .config
            .insert(0x8000_0000 | 3 << 11 | 3 << 8, 0x15e0_1022);
        platform
            .config
            .insert(0x8000_0008 | 3 << 11 | 3 << 8, 0x0c03_3001);
        let boot = Boot {
            memory: &MEMORY,
            command_line: "selftest",
            initrd: keep(adkos_initrd::archive(&[]).unwrap()),
            program_keys: &[],
            base_slot: 0,
            display: None,
            hardware: None,
            machine: &[],
            clock: None,
            release: None,
            secure_boot: None,
            event_log: &[],
            loader: &[],
            install_image: false,
            install_mode: Some(adkos_bootinfo::STRICT),
            serial: None,
        };
        start_drivers(&mut platform, &boot, Mode::SelfTest).unwrap_err();
        assert!(platform.console.contains("adkos: pci 00:03.0 1022:1485"));
        assert!(
            platform
                .console
                .contains("adkos: pci 00:03.3 1022:15e0 class=0c0330\n")
        );
    }

    #[test]
    fn a_usb_controller_that_is_not_xhci_is_never_driven() {
        let mut platform = FakePlatform::new();
        for (device, base) in [(2_u32, 0xfebd_0000), (3, 0xfebe_0000)] {
            add_xhci(&mut platform, device << 11);
            platform.config.insert(0x8000_0004 | device << 11, 0x0006);
            platform.config.insert(0x8000_0010 | device << 11, base);
            platform
                .masks
                .insert(0x8000_0010 | device << 11, 0xffff_c000);
        }
        platform.config.insert(0x8000_1008, 0x0c03_2000);
        platform.config.insert(0x8000_100c, 0);
        platform.iommu = Some(vec![2, 3]);
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: adkos_bootinfo::MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, Vec::new());
        let (driven, _, _) = hardware(&mut platform, &[], claims);
        let [(USB, _, pci)] = driven.as_slice() else {
            panic!("one controller should be driven: {driven:?}");
        };
        assert_eq!(pci.device, 3);
        assert!(!claims.take(0xfebd_0000, 0x4000));
    }

    /// A modern virtio disk at `device` on bus 0, with 16 KiB of registers
    /// at `base` that start with its common configuration, and whether it
    /// offers `VIRTIO_F_ACCESS_PLATFORM`.
    fn virtio_disk(
        platform: &mut FakePlatform,
        device: u8,
        base: u32,
        offers: bool,
    ) -> process::Pci {
        let address = 0x8000_0000 | u32::from(device) << 11;
        for (offset, value) in [
            (0x04, 0x0010_0000),
            (0x10, base),
            (0x34, 0x40),
            (0x40, 0x0110_0009),
            (0x44, 0),
            (0x48, 0),
            (0x4c, 0x38),
        ] {
            platform.config.insert(address | offset, value);
        }
        platform.masks.insert(address | 0x10, 0xffff_c000);
        let features = if offers { ACCESS_PLATFORM } else { 0 };
        platform.registers.insert(u64::from(base) + 4, features);
        process::Pci {
            bus: 0,
            device,
            function: 0,
            vendor: VIRTIO,
            id: VIRTIO_BLOCK[1],
            class: 0x0100,
        }
    }

    #[test]
    fn a_virtio_device_whose_registers_overlap_claimed_ones_gets_no_driver() {
        let mut platform = FakePlatform::new();
        let functions = [
            virtio_disk(&mut platform, 2, 0xfeb0_0000, true),
            virtio_disk(&mut platform, 3, 0xfeb0_0000, true),
            virtio_disk(&mut platform, 4, 0xfeb1_0000, true),
        ];
        let claims = &mut pci::Claims::new(&[], Vec::new());
        let claimed = claim_virtio(&mut platform, claims, &functions, (VIRTIO_BLOCK, 4));
        let registers = |base| process::Object::Registers { base, size: 0x4000 };
        assert_eq!(
            claimed,
            [
                (registers(0xfeb0_0000), functions[0]),
                (registers(0xfeb1_0000), functions[2])
            ]
        );
        for (device, decoding) in [(2_u32, 2), (3, 0), (4, 2)] {
            assert_eq!(platform.config[&(0x8000_0004 | device << 11)], decoding);
        }
        assert_eq!(
            platform.registers[&0xfeb0_0000], 1,
            "feature word 1 selected"
        );
    }

    #[test]
    fn a_legacy_only_virtio_device_gets_no_driver_and_keeps_its_registers_reserved() {
        let mut platform = FakePlatform::new();
        let disk = virtio_disk(&mut platform, 2, 0xfeb0_0000, true);
        platform.config.insert(0x8000_1004, 0);
        let ids = u32::from(disk.id) << 16 | u32::from(VIRTIO);
        let class = u32::from(disk.class) << 16;
        for (offset, value) in [(0x00, ids), (0x08, class), (0x0c, 0)] {
            platform.config.insert(0x8000_1000 | offset, value);
        }
        assert!(!has_driver(&mut platform, &disk));
        let claims = &mut pci::Claims::new(&[], Vec::new());
        let present = pci::enumerate(&mut platform, true);
        reserve(&mut platform, &present, claims);
        assert!(claim_virtio(&mut platform, claims, &[disk], (VIRTIO_BLOCK, 4)).is_empty());
        assert!(!claims.take(0xfeb0_0000, 0x4000), "registers reserved");
    }

    #[test]
    fn virtio_common_configuration_must_fit_its_registers() {
        for (offset, length) in [(0x3fd0, 0x38), (0, 0x30), (2, 0x38), (0xffc, 0x38)] {
            let mut platform = FakePlatform::new();
            let disk = virtio_disk(&mut platform, 2, 0xfeb0_0000, true);
            platform.config.insert(0x8000_1048, offset);
            platform.config.insert(0x8000_104c, length);
            let claims = &mut pci::Claims::new(&[], Vec::new());
            let claimed = claim_virtio(&mut platform, claims, &[disk], (VIRTIO_BLOCK, 4));
            assert!(claimed.is_empty(), "{offset:#x}+{length:#x}");
            assert_eq!(platform.config[&0x8000_1004] & 6, 0, "{offset:#x}");
        }
    }

    #[test]
    fn only_a_virtio_device_without_access_platform_is_marked_as_bypassing_the_iommu() {
        let mut platform = FakePlatform::new();
        let functions = [
            virtio_disk(&mut platform, 2, 0xfeb0_0000, true),
            virtio_disk(&mut platform, 3, 0xfeb1_0000, false),
        ];
        let claims = &mut pci::Claims::new(&[], Vec::new());
        let claimed = claim_virtio(&mut platform, claims, &functions, (VIRTIO_BLOCK, 4));
        assert_eq!(claimed.len(), 2);
        assert_eq!(platform.bypassing, [functions[1]]);
    }

    /// A feature word that reads as all ones, as a read that master-aborts
    /// does, never counts as offering `VIRTIO_F_ACCESS_PLATFORM`: the device
    /// gets no driver and no DMA.
    #[test]
    fn an_unreadable_feature_word_never_counts_as_offering_access_platform() {
        let mut platform = FakePlatform::new();
        let disk = virtio_disk(&mut platform, 2, 0xfeb0_0000, false);
        platform.registers.remove(&(0xfeb0_0000 + 4));
        let claims = &mut pci::Claims::new(&[], Vec::new());
        let claimed = claim_virtio(&mut platform, claims, &[disk], (VIRTIO_BLOCK, 4));
        assert!(claimed.is_empty(), "claimed {claimed:?}");
        assert_eq!(platform.config[&0x8000_1004] & 4, 0, "no bus mastering");
    }

    /// A refused virtio device still counts against its kind's limit, so
    /// hostile devices cannot make the kernel read more feature words, each
    /// through a page of the register window, than it drives devices.
    #[test]
    fn a_refused_virtio_device_counts_against_the_limit_of_its_kind() {
        let mut platform = FakePlatform::new();
        let disks: Vec<_> = (2..7)
            .map(|device| {
                let base = 0xfeb0_0000 + u32::from(device) * 0x1_0000;
                virtio_disk(&mut platform, device, base, false)
            })
            .collect();
        platform.registers.remove(&(0xfeb2_0000 + 4));
        let claims = &mut pci::Claims::new(&[], Vec::new());
        let claimed = claim_virtio(&mut platform, claims, &disks, (VIRTIO_BLOCK, 4));
        let devices: Vec<_> = claimed.iter().map(|(_, pci)| pci.device).collect();
        assert_eq!(devices, [3, 4, 5]);
        assert!(
            !platform.registers.contains_key(&0xfeb6_0000),
            "fifth probed"
        );
    }

    #[test]
    fn only_modern_virtio_nvme_ahci_and_xhci_functions_have_a_driver() {
        let mut platform = FakePlatform::new();
        let disk = virtio_disk(&mut platform, 2, 0xfeb0_0000, true);
        let net = process::Pci {
            device: 3,
            id: VIRTIO_NET[1],
            ..virtio_disk(&mut platform, 3, 0xfeb1_0000, true)
        };
        let lookalike = process::Pci {
            device: 4,
            vendor: 0x1234,
            ..virtio_disk(&mut platform, 4, 0xfeb2_0000, true)
        };
        let of_class = |device, class| process::Pci {
            device,
            vendor: 0x8086,
            id: 0x1234,
            class,
            ..disk
        };
        for (pci, driven) in [
            (disk, true),
            (net, true),
            (lookalike, false),
            (of_class(5, NVME_CLASS), true),
            (of_class(6, AHCI_CLASS), true),
            (of_class(7, 0x0300), false),
        ] {
            assert_eq!(has_driver(&mut platform, &pci), driven, "{pci:?}");
        }
    }

    #[test]
    fn a_feature_select_at_the_end_of_a_page_still_gets_a_driver() {
        let mut platform = FakePlatform::new();
        let disk = virtio_disk(&mut platform, 2, 0xfeb0_0000, true);
        platform.config.insert(0x8000_1048, 0xff8);
        platform.registers.insert(0xfeb0_0ffc, ACCESS_PLATFORM);
        let claims = &mut pci::Claims::new(&[], Vec::new());
        let claimed = claim_virtio(&mut platform, claims, &[disk], (VIRTIO_BLOCK, 4));
        assert_eq!(claimed.len(), 1, "claimed {claimed:?}");
    }

    #[test]
    fn a_virtio_card_of_another_kind_is_not_claimed() {
        let mut platform = FakePlatform::new();
        let net = process::Pci {
            id: VIRTIO_NET[1],
            ..virtio_disk(&mut platform, 2, 0xfeb0_0000, true)
        };
        let claims = &mut pci::Claims::new(&[], Vec::new());
        assert!(claim_virtio(&mut platform, claims, &[net], (VIRTIO_BLOCK, 4)).is_empty());
        assert_eq!(
            claim_virtio(&mut platform, claims, &[net], (VIRTIO_NET, 1)).len(),
            1
        );
    }

    #[test]
    fn a_feature_select_that_straddles_a_page_gets_no_driver() {
        let mut platform = FakePlatform::new();
        let disk = virtio_disk(&mut platform, 2, 0xfeb0_0000, true);
        platform.config.insert(0x8000_1048, 0xffc);
        platform.registers.insert(0xfeb0_1000, ACCESS_PLATFORM);
        let claims = &mut pci::Claims::new(&[], Vec::new());
        let claimed = claim_virtio(&mut platform, claims, &[disk], (VIRTIO_BLOCK, 4));
        assert!(claimed.is_empty(), "claimed {claimed:?}");
        assert_eq!(platform.config[&0x8000_1004] & 4, 0, "no bus mastering");
    }

    #[test]
    fn test_mode_gives_dma_without_an_iommu_but_not_past_one() {
        let pci = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x1b36,
            id: 0x000d,
            class: 0x0c03,
        };
        let command = 0x8000_2004;
        let hardware = [(USB, process::Object::Console, pci)];
        for (iommu, allowed) in [(None, true), (Some(vec![5]), false)] {
            let mut platform = FakePlatform {
                iommu,
                ..FakePlatform::new()
            };
            platform.config.insert(command, 0x0010_0002);
            platform.relax_dma();
            protect(
                &mut platform,
                &mut pci::Claims::new(&[], Vec::new()),
                &hardware,
                true,
                (true, None),
            );
            assert_eq!(platform.config[&command] & 2 != 0, allowed);
            assert_eq!(
                platform.console.contains("dma only-in-test-mode=00:04.0"),
                allowed
            );
            assert!(
                platform
                    .console
                    .contains("adkos: driver xhci for 00:04.0 process=17 isolated=")
            );
        }
    }

    #[test]
    fn unproven_tpm_mode_warns_and_keeps_strict_dma() {
        for iommu in [None, Some(vec![4])] {
            let mut platform = FakePlatform {
                iommu,
                ..FakePlatform::new()
            };
            let unproven = Some(adkos_bootinfo::UNPROVEN_TPM);
            apply_mode(&mut platform, Mode::Normal, unproven).unwrap();
            assert!(platform.dma == DmaRules::Strict);
            assert!(platform.console.contains(UNPROVEN_TPM_WARNING));
            assert!(!platform.console.contains(NO_IOMMU_WARNING));
        }
    }

    #[test]
    fn an_install_image_warns_and_gives_dma_without_an_iommu_only_where_there_is_none() {
        for (iommu, warned) in [(None, true), (Some(vec![4]), false)] {
            let mut platform = FakePlatform {
                iommu,
                ..FakePlatform::new()
            };
            let strict = Some(adkos_bootinfo::STRICT);
            apply_mode(&mut platform, Mode::Install, strict).unwrap();
            assert!(platform.dma == DmaRules::WithoutIommu);
            assert_eq!(platform.console.contains(NO_IOMMU_WARNING), warned);
        }
        let mut platform = FakePlatform::new();
        apply_mode(&mut platform, Mode::Normal, Some(adkos_bootinfo::STRICT)).unwrap();
        assert!(platform.dma == DmaRules::Strict && platform.console.is_empty());
        apply_mode(&mut platform, Mode::Normal, None).unwrap();
        assert!(platform.console.contains(UNKNOWN_MODE_WARNING));
    }

    #[test]
    fn no_iommu_mode_gives_dma_only_on_a_machine_without_an_iommu() {
        let pci = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x1b36,
            id: 0x0010,
            class: NVME_CLASS,
        };
        let command = 0x8000_2004;
        let hardware = [(1, process::Object::Console, pci)];
        for (iommu, allowed) in [(None, true), (Some(vec![5]), false), (Some(vec![4]), true)] {
            let mut platform = FakePlatform {
                iommu,
                ..FakePlatform::new()
            };
            platform.config.insert(command, 0x0010_0002);
            platform.allow_dma_without_iommu();
            protect(
                &mut platform,
                &mut pci::Claims::new(&[], Vec::new()),
                &hardware,
                true,
                (true, None),
            );
            assert_eq!(platform.config[&command] & 2 != 0, allowed);
            assert!(!platform.console.contains("test mode"));
            assert!(!platform.console.contains("only-in-test-mode"));
        }
    }

    /// Free device registers for the DMA probe in the tests: 1 MiB, as `edu`'s.
    const PROBE_REGISTERS: u64 = 0xfea0_0000;

    fn dma_probe_at(device: u8) -> process::Pci {
        process::Pci {
            bus: 0,
            device,
            function: 0,
            vendor: DMA_PROBE.0,
            id: DMA_PROBE.1,
            class: 0x00ff,
        }
    }

    /// Gives `pci` a 32-bit memory BAR 0 of 1 MiB at `base`.
    fn give_registers(platform: &mut FakePlatform, pci: &process::Pci, base: u64) {
        let function = 0x8000_0000 | u32::from(pci.device) << 11;
        platform
            .config
            .insert(function, u32::from(pci.id) << 16 | u32::from(pci.vendor));
        platform.config.entry(function | 4).or_insert(0);
        platform.config.insert(function | 0x0c, 0);
        platform
            .config
            .insert(function | 0x10, u32::try_from(base).unwrap());
        platform.masks.insert(function | 0x10, 0xfff0_0000);
    }

    #[test]
    fn only_a_kernel_built_for_the_scenarios_drives_the_dma_probe() {
        let functions = [dma_probe_at(3)];
        let mut platform = FakePlatform {
            iommu: Some(vec![3]),
            probe: Some((true, true)),
            ..FakePlatform::new()
        };
        give_registers(&mut platform, &functions[0], PROBE_REGISTERS);
        let claims = &mut pci::Claims::new(&[], Vec::new());
        if let Some((pci, base)) = claim_probe(&mut platform, claims, &functions) {
            probe_isolation(&mut platform, pci, base);
        }
        let scenarios = cfg!(feature = "scenarios");
        assert_eq!(platform.probed_at, scenarios.then_some(PROBE_REGISTERS));
    }

    /// A USB controller beside the probe, in its IOMMU group, is put in a
    /// domain only after the probe ran, or the probe could not get one.
    #[test]
    fn the_dma_probe_runs_before_any_device_is_put_in_a_domain() {
        let mut platform = FakePlatform::new();
        let xhci = 2_u32 << 11;
        add_xhci(&mut platform, xhci);
        platform.config.insert(0x8000_0004 | xhci, 0x0006);
        platform.config.insert(0x8000_0010 | xhci, 0xfebd_0000);
        platform.masks.insert(0x8000_0010 | xhci, 0xffff_c000);
        give_registers(&mut platform, &dma_probe_at(3), PROBE_REGISTERS);
        platform.iommu = Some(vec![2, 3]);
        platform.probe = Some((true, true));
        platform.user_flaw = Some(UserFlaw::Running);
        let names = ["input", "shell", "selftest", "fault", "xhci"];
        let files: Vec<(&str, &[u8])> = names.map(|name| (name, name.as_bytes())).to_vec();
        let boot = Boot {
            memory: &MEMORY,
            command_line: "selftest",
            initrd: keep(adkos_initrd::archive(&files).unwrap()),
            program_keys: &[],
            base_slot: 0,
            display: None,
            hardware: None,
            machine: &[],
            clock: None,
            release: None,
            secure_boot: None,
            event_log: &[],
            loader: &[],
            install_image: false,
            install_mode: Some(adkos_bootinfo::STRICT),
            serial: None,
        };
        start_drivers(&mut platform, &boot, Mode::SelfTest).unwrap();
        assert!(platform.isolations > 0);
        let scenarios = cfg!(feature = "scenarios");
        assert_eq!(platform.isolated_when_probed, scenarios.then_some(0));
    }

    #[test]
    fn the_dma_probe_gets_only_registers_claimed_as_a_drivers() {
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: adkos_bootinfo::MemoryKind::Usable,
        }];
        let (kernel_registers, other_device) = (0xfee0_0000, 0xfeb0_0000);
        for (base, claimed) in [
            (0x10_0000, false),
            (kernel_registers, false),
            (other_device, false),
            (PROBE_REGISTERS, true),
        ] {
            let probe = dma_probe_at(3);
            let mut platform = FakePlatform::new();
            give_registers(&mut platform, &probe, base);
            let claims = &mut pci::Claims::new(&memory, Vec::from([(kernel_registers, 0x1000)]));
            assert!(claims.take(other_device, 0x4000));
            let probed = claim_probe(&mut platform, claims, &[probe]).map(|(_, base)| base);
            let claimed = claimed && cfg!(feature = "scenarios");
            assert_eq!(probed, claimed.then_some(base), "{base:#x}");
        }
    }

    #[test]
    fn no_driver_gets_the_registers_of_an_edu_device() {
        let xhci = process::Pci {
            bus: 0,
            device: 2,
            function: 0,
            vendor: 0x1b36,
            id: 0x000d,
            class: pci::USB_CLASS,
        };
        let edu = dma_probe_at(3);
        let mut platform = FakePlatform::new();
        add_xhci(&mut platform, 2 << 11);
        platform.config.insert(0x8000_1004, 0x0006);
        platform.config.insert(0x8000_100c, 0);
        platform.config.insert(0x8000_1010, 0xfea0_0000);
        platform.masks.insert(0x8000_1010, 0xffff_c000);
        give_registers(&mut platform, &edu, PROBE_REGISTERS);
        let claims = &mut pci::Claims::new(&[], Vec::new());
        claim_probe(&mut platform, claims, &[xhci, edu]);
        let (driven, _, _) = hardware(&mut platform, &[xhci, edu], claims);
        assert_eq!(driven, []);
    }

    #[test]
    fn only_test_mode_gives_dma_once_a_probe_sees_a_stray_dma_go_through_or_cannot_run() {
        let pci = |device, id, class| process::Pci {
            bus: 0,
            device,
            function: 0,
            vendor: 0x1b36,
            id,
            class,
        };
        let disk = pci(4, 0x0010, NVME_CLASS);
        let probe = dma_probe_at(5);
        let command = 0x8000_2004;
        let hardware = [(1, process::Object::Console, disk)];
        for (probed, rules, allowed) in [
            (None, DmaRules::Strict, false),
            (None, DmaRules::WithoutIommu, false),
            (None, DmaRules::Relaxed, true),
            (Some((true, true)), DmaRules::Strict, true),
            (Some((true, false)), DmaRules::Strict, false),
            (Some((false, false)), DmaRules::Strict, false),
            (Some((true, false)), DmaRules::WithoutIommu, false),
            (Some((true, false)), DmaRules::Relaxed, true),
        ] {
            let mut platform = FakePlatform {
                iommu: Some(vec![4]),
                probe: probed,
                dma: rules,
                ..FakePlatform::new()
            };
            platform.config.insert(command, 0x0010_0002);
            let trusted = probe_isolation(&mut platform, &probe, PROBE_REGISTERS);
            let (isolated, _) = protect(
                &mut platform,
                &mut pci::Claims::new(&[], Vec::new()),
                &hardware,
                trusted,
                (true, None),
            );
            let distrusted = probed.is_none_or(|(_, blocked)| !blocked);
            assert_eq!(platform.config[&command] & 2 != 0, allowed);
            assert_eq!(isolated, usize::from(!distrusted));
            assert_eq!(
                platform.console.contains("dma refused for 00:04.0"),
                !allowed
            );
            assert_eq!(
                platform.console.contains("blocked=no"),
                probed.is_some() && distrusted
            );
            assert_eq!(
                platform.console.contains("probe unavailable"),
                probed.is_none()
            );
        }
    }

    #[test]
    fn a_probe_device_without_an_iommu_keeps_the_no_iommu_mode_working() {
        let disk = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x1b36,
            id: 0x0010,
            class: NVME_CLASS,
        };
        let probe = dma_probe_at(5);
        let command = 0x8000_2004;
        let mut platform = FakePlatform {
            dma: DmaRules::WithoutIommu,
            ..FakePlatform::new()
        };
        platform.config.insert(command, 0x0010_0002);
        let trusted = probe_isolation(&mut platform, &probe, PROBE_REGISTERS);
        protect(
            &mut platform,
            &mut pci::Claims::new(&[], Vec::new()),
            &[(1, process::Object::Console, disk)],
            trusted,
            (true, None),
        );
        assert!(platform.config[&command] & 2 != 0);
        assert!(platform.dma == DmaRules::WithoutIommu);
    }

    #[test]
    fn a_driver_dies_with_a_live_device_only_in_test_mode() {
        let card = process::Pci {
            vendor: 0x10ec,
            id: 0x8139,
            ..dma_probe_at(5)
        };
        let other = dma_probe_at(4);
        for (mode, driven) in [
            (Mode::SelfTest, true),
            (Mode::Normal, false),
            (Mode::Install, false),
            (Mode::Closed, false),
        ] {
            let mut platform = FakePlatform::new();
            platform.config.insert(0x8000_2814, 0xfea0_0000);
            platform.masks.insert(0x8000_2814, 0xffff_ff00);
            let registers = process::Object::Registers {
                base: 0xfea0_0000,
                size: PAGE_SIZE,
            };
            let claims = &mut pci::Claims::new(&[], Vec::new());
            assert_eq!(
                late_dma::claim(&mut platform, claims, &[other, card], mode),
                driven.then_some((late_dma::PROCESS, registers, card))
            );
        }
        assert_eq!(driver(late_dma::PROCESS, &card), "fault");
    }

    /// A virtio device whose DMA bypasses the IOMMU is never counted or
    /// logged as isolated and gets DMA behind one only in test mode, in
    /// neither the strict nor the `no-iommu` mode; one that does not bypass
    /// it is isolated like any other device.
    #[test]
    fn a_virtio_device_that_bypasses_the_iommu_is_never_called_isolated_and_gets_dma_only_in_test_mode()
     {
        let disk = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: VIRTIO,
            id: VIRTIO_BLOCK[1],
            class: 0x0100,
        };
        for (bypasses, dma, isolated, said) in [
            (true, DmaRules::Strict, 0, "dma refused for 00:04.0"),
            (true, DmaRules::WithoutIommu, 0, "dma refused for 00:04.0"),
            (true, DmaRules::Relaxed, 0, "dma only-in-test-mode=00:04.0"),
            (false, DmaRules::Strict, 1, "isolated=yes"),
        ] {
            let relaxed = dma == DmaRules::Relaxed;
            let mut platform = FakePlatform {
                iommu: Some(vec![4]),
                dma,
                ..FakePlatform::new()
            };
            platform.config.insert(0x8000_2004, 0b10);
            if bypasses {
                platform.bypass_iommu(&disk);
            }
            let hardware = [(BLOCK, process::Object::Console, disk)];
            let claims = &mut pci::Claims::new(&[], Vec::new());
            let (counted, _) = protect(&mut platform, claims, &hardware, true, (true, None));
            assert_eq!(counted, isolated);
            let line = format!(
                "driver block for 00:04.0 process=10 isolated={}",
                yes(!bypasses)
            );
            assert!(platform.console.contains(&line), "{}", platform.console);
            assert!(platform.console.contains(said), "{}", platform.console);
            assert_eq!(platform.config[&0x8000_2004] & 2 != 0, !bypasses || relaxed);
        }
    }

    #[test]
    fn only_devices_isolated_by_an_iommu_get_dma() {
        let pci = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x1b36,
            id: 0x0010,
            class: NVME_CLASS,
        };
        let command = 0x8000_2004;
        let hardware = [(1, process::Object::Console, pci)];
        let cases = [(None, false), (Some(vec![4]), true), (Some(vec![5]), false)];
        for ((iommu, allowed), firmware) in cases
            .into_iter()
            .flat_map(|case| [(case.clone(), 0x0010_0002), (case, 0x0010_0006)])
        {
            let mut platform = FakePlatform {
                iommu,
                ..FakePlatform::new()
            };
            platform.config.insert(command, firmware);
            protect(
                &mut platform,
                &mut pci::Claims::new(&[], Vec::new()),
                &hardware,
                true,
                (true, None),
            );
            assert_eq!(platform.config[&command] & 2 != 0, allowed);
            let left_on = if allowed { firmware & 4 } else { 0 };
            assert_eq!(platform.config[&command] & 4, left_on);
            assert_eq!(
                platform.console.contains("dma refused for 00:04.0"),
                !allowed
            );
        }
    }
}
