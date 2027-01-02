//! Ports (2): the ACPI PM timer at the port the FADT gives, and the legacy PIC's two mask ports,
//! written once so that it raises nothing.
//!
//! Attack: none, drives the processor or firmware state it set up itself

use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count, CpuidResult};
use core::num::NonZeroU64;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use adkos_acpi::PmTimer;
use adkos_bootinfo::{MINIMUM_PHYSICAL_WINDOW, rate};
use adkos_kernel::cores::legacy_smt_bits;
use adkos_kernel::speculation::family;

use super::interrupts::{RESCHEDULE_VECTOR, SPURIOUS_VECTOR, TIMER_VECTOR};
use super::port::Port;
use super::{AMD_VENDOR, INTEL_VENDOR, cpu, read_msr, write_msr};
use super::{MAX_CPUS, PAGE};
use crate::registers::Mmio;

const APIC_BASE: u32 = 0x1b;
const MESSAGE_ADDRESS: u64 = 0xfee0_0000;
const GLOBAL_ENABLE: u64 = 1 << 11;
const X2APIC_ENABLE: u64 = 1 << 10;
const X2APIC_SUPPORTED: u32 = 1 << 21;
const TOPOLOGY_EXTENSIONS: u32 = 1 << 22;
/// CPUID leaf 1, EDX.
const HYPER_THREADING: u32 = 1 << 28;
const ZEN: u32 = 0x17;
const X2APIC_REGISTERS: u32 = 0x800;
const BASE_ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const SPURIOUS: u32 = 0xf0;
const END_OF_INTERRUPT: u32 = 0xb0;
const TIMER: u32 = 0x320;
const INITIAL_COUNT: u32 = 0x380;
const CURRENT_COUNT: u32 = 0x390;
const DIVIDE: u32 = 0x3e0;
const ID: u32 = 0x20;
const INTERRUPT_COMMAND: u32 = 0x300;
const INTERRUPT_COMMAND_HIGH: u32 = 0x310;
const DELIVERY_PENDING: u32 = 1 << 12;
/// How many reads a message gets to leave: far more than any takes, so that a broken APIC does not
/// keep a kernel that failed from restarting the machine.
const DELIVERY_READS: u32 = 1 << 20;
pub const INIT: u32 = 0x4500;
pub const STARTUP: u32 = 0x4600;
const ASSERT: u32 = 1 << 14;
const NON_MASKABLE: u32 = 0b100 << 8;
const NO_ID: u32 = u32::MAX;
const SOFTWARE_ENABLE: u32 = 1 << 8;
const MASKED: u32 = 1 << 16;
const PERIODIC: u32 = 1 << 17;
const DIVIDE_BY_16: u32 = 0b11;
const CALIBRATION_HZ: u32 = 100;
const MINIMUM_INPUT_HZ: u32 = 1_000_000;
const PM_FREQUENCY: u32 = 3_579_545;
const PM_NARROW_MASK: u32 = 0x00ff_ffff;
const PM_STUCK_READS: u32 = 100_000;

static X2APIC: AtomicBool = AtomicBool::new(false);
static REGISTERS: AtomicU64 = AtomicU64::new(0);
static PERIOD: AtomicU32 = AtomicU32::new(0);
/// The ticks of its own timer that a CPU takes before it counts as ready: a second one shows
/// that the timer keeps ticking. None of them gives it a thread.
pub const READY_TICKS: u64 = 2;
static TICKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// The local APIC ID of each CPU whose timer has started.
static IDS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(NO_ID) }; MAX_CPUS];

#[derive(Debug, Clone, Copy)]
pub struct TimerSetup {
    pub apic: &'static str,
    pub clock: &'static str,
    pub input_hz: u32,
}

pub fn ticks() -> u64 {
    cpu_ticks(0)
}

#[expect(
    clippy::indexing_slicing,
    reason = "CPUs are numbered below `MAX_CPUS`"
)]
pub fn cpu_ticks(cpu: usize) -> u64 {
    TICKS[cpu].load(Ordering::Relaxed)
}

#[expect(
    clippy::indexing_slicing,
    reason = "`cpu` numbers CPUs below `MAX_CPUS`"
)]
pub extern "sysv64" fn tick(frame: *const u64) {
    let before = TICKS[cpu()].fetch_add(1, Ordering::Relaxed);
    super::usage::tick(crate::scheduler::idle());
    write(END_OF_INTERRUPT, 0);
    if cpu() == 0 {
        crate::scheduler::expire(crate::clock());
    }
    let idle = crate::scheduler::rest::was_idle();
    if before >= READY_TICKS {
        crate::scheduler::preempt();
    }
    if idle {
        crate::scheduler::rest::rest();
    }
    // SAFETY: the timer stub passes the stack pointer below the nine registers it saved, so the code segment the CPU pushed is ten words above it.
    if unsafe { frame.add(10).read() } & 3 == 3 {
        crate::user::unmap_expired();
        crate::user::stop_if_killed();
    }
}

/// How many CPUs have ticked.
pub fn ticking_cpus() -> u64 {
    TICKS
        .iter()
        .filter(|ticks| ticks.load(Ordering::Relaxed) > 0)
        .count() as u64
}

pub fn end_of_interrupt() {
    write(END_OF_INTERRUPT, 0);
}

pub fn message_address() -> u64 {
    MESSAGE_ADDRESS | u64::from(id()) << 12
}

pub fn start_timer(
    physical_offset: u64,
    hz: u32,
    pm_timer: Option<PmTimer>,
    counter_hz: Option<u64>,
) -> Result<TimerSetup, &'static str> {
    mask_legacy_pic();
    let apic = enable(physical_offset)?;
    prepare();
    let (clock, per_calibration) = pm_timer
        .and_then(|timer| Some(("acpi-pm", calibrate_with_pm_timer(timer)?)))
        .or_else(|| Some(("tsc", calibrate_with_counter(counter_hz?)?)))
        .ok_or("calibration failed")?;
    let per_second = u64::from(per_calibration).saturating_mul(u64::from(CALIBRATION_HZ));
    let period = per_second / NonZeroU64::new(u64::from(hz)).unwrap_or(NonZeroU64::MIN);
    PERIOD.store(
        u32::try_from(period.max(1)).unwrap_or(u32::MAX),
        Ordering::Relaxed,
    );
    super::usage::start(hz);
    start_periodic();
    Ok(TimerSetup {
        apic,
        clock,
        input_hz: per_calibration.saturating_mul(CALIBRATION_HZ),
    })
}

pub fn start_local_timer() {
    let mode = if X2APIC.load(Ordering::Relaxed) {
        X2APIC_ENABLE
    } else {
        0
    };
    write_msr(APIC_BASE, read_msr(APIC_BASE) | GLOBAL_ENABLE | mode);
    prepare();
    super::usage::start_this_cpu();
    start_periodic();
}

fn prepare() {
    write(SPURIOUS, SOFTWARE_ENABLE | u32::from(SPURIOUS_VECTOR));
    if let Some(slot) = IDS.get(cpu()) {
        slot.store(id(), Ordering::SeqCst);
    }
    write(DIVIDE, DIVIDE_BY_16);
    write(TIMER, MASKED);
}

fn start_periodic() {
    write(TIMER, PERIODIC | u32::from(TIMER_VECTOR));
    write(INITIAL_COUNT, PERIOD.load(Ordering::Relaxed));
}

/// Stops this CPU's periodic tick, for one tick `milliseconds` later, or sooner if the timer cannot
/// count that far.
pub fn rest(milliseconds: u64) {
    super::usage::rest(true);
    let count = u64::from(PERIOD.load(Ordering::Relaxed)).saturating_mul(milliseconds)
        / crate::pc::MILLISECONDS_PER_TICK;
    write(TIMER, u32::from(TIMER_VECTOR));
    write(INITIAL_COUNT, u32::try_from(count).unwrap_or(u32::MAX));
}

/// Starts this CPU's periodic tick again after [`rest`].
pub fn tick_again() {
    super::usage::tick(true);
    super::usage::rest(false);
    start_periodic();
}

pub fn id() -> u32 {
    if X2APIC.load(Ordering::Relaxed) {
        read(ID)
    } else {
        read(ID) >> 24
    }
}

pub fn initial_id() -> u32 {
    topology().map_or_else(|| __cpuid(1).ebx >> 24, |leaf| leaf.edx)
}

/// How many low APIC ID bits number the threads of one core: the SMT level of
/// CPUID leaf 0xB or, on AMD CPUs without it, the threads per compute unit of
/// leaf 0x8000001E; otherwise what the legacy fields of leaves 1 and 4 give,
/// and zero on a CPU without hyper-threading.
pub fn smt_bits() -> u32 {
    if let Some(leaf) = topology().filter(|leaf| (leaf.ecx >> 8) & 0xff == 1) {
        return leaf.eax & 0x1f;
    }
    let extended = __cpuid(0x8000_0000).eax;
    if extended >= 0x8000_001e && __cpuid(0x8000_0001).ecx & TOPOLOGY_EXTENSIONS != 0 {
        return (((__cpuid(0x8000_001e).ebx >> 8) & 0xff).saturating_add(1))
            .next_power_of_two()
            .trailing_zeros();
    }
    let leaf_1 = __cpuid(1);
    if leaf_1.edx & HYPER_THREADING == 0 {
        return 0;
    }
    let logical_ids = (leaf_1.ebx >> 16) & 0xff;
    legacy_smt_bits(logical_ids, legacy_core_ids(logical_ids, leaf_1.eax))
}

/// The core IDs per package: leaf 4 on Intel. AMD had no SMT before Zen
/// (family 0x17), whose CPUs report a topology leaf unless a hypervisor
/// hides it; then the count is unknown.
fn legacy_core_ids(logical_ids: u32, leaf_1_eax: u32) -> Option<u32> {
    let leaf_0 = __cpuid(0);
    if leaf_0.ebx == INTEL_VENDOR && leaf_0.eax >= 4 {
        let leaf_4 = __cpuid_count(4, 0);
        (leaf_4.eax & 0x1f != 0).then_some((leaf_4.eax >> 26).saturating_add(1))
    } else if leaf_0.ebx == AMD_VENDOR && family(leaf_1_eax) < ZEN {
        Some(logical_ids)
    } else {
        None
    }
}

fn topology() -> Option<CpuidResult> {
    (__cpuid(0).eax >= 0xb)
        .then(|| __cpuid_count(0xb, 0))
        .filter(|leaf| leaf.ebx != 0)
}

pub fn x2apic() -> bool {
    X2APIC.load(Ordering::Relaxed)
}

/// Whether a message can go to the CPU `id` alone: the highest ID reaches every CPU.
pub fn addressable(id: u32) -> bool {
    let everyone = if X2APIC.load(Ordering::Relaxed) {
        u32::MAX
    } else {
        0xff
    };
    id < everyone
}

pub fn send(destination: u32, command: u32) {
    core::sync::atomic::fence(Ordering::SeqCst);
    if X2APIC.load(Ordering::Relaxed) {
        write_msr(
            X2APIC_REGISTERS + INTERRUPT_COMMAND / 16,
            u64::from(destination) << 32 | u64::from(command),
        );
    } else {
        write(INTERRUPT_COMMAND_HIGH, destination << 24);
        write(INTERRUPT_COMMAND, command);
        for _ in 0..DELIVERY_READS {
            if read(INTERRUPT_COMMAND) & DELIVERY_PENDING == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }
}

/// Interrupts `cpu` with the reschedule vector, so that a halted CPU looks
/// for a ready thread now instead of at its next timer tick or the end of its rest. Does nothing
/// for a CPU whose local APIC the layer has not prepared.
pub fn kick(cpu: usize) {
    if let Some(id) = IDS
        .get(cpu)
        .map(|id| id.load(Ordering::Relaxed))
        .filter(|&id| id != NO_ID)
    {
        send(id, ASSERT | u32::from(RESCHEDULE_VECTOR));
    }
}

/// Sends a non-maskable interrupt to every other CPU whose local APIC the
/// layer has prepared. A CPU it misses, still starting, sees why once it
/// prepared its own: the ID and what it checks then are in one order.
pub fn interrupt_others() {
    let others = IDS.iter().enumerate().filter(|&(other, _)| other != cpu());
    for id in others.map(|(_, id)| id.load(Ordering::SeqCst)) {
        if id != NO_ID {
            send(id, ASSERT | NON_MASKABLE);
        }
    }
}

/// The physical address of this CPU's local APIC registers.
pub fn base() -> u64 {
    read_msr(APIC_BASE) & BASE_ADDRESS
}

fn enable(physical_offset: u64) -> Result<&'static str, &'static str> {
    let base = read_msr(APIC_BASE);
    if base & X2APIC_ENABLE != 0 || __cpuid(1).ecx & X2APIC_SUPPORTED != 0 {
        write_msr(APIC_BASE, base | GLOBAL_ENABLE | X2APIC_ENABLE);
        X2APIC.store(true, Ordering::Relaxed);
        return Ok("x2apic");
    }
    let address = base & BASE_ADDRESS;
    if address >= MINIMUM_PHYSICAL_WINDOW {
        return Err("local APIC is outside the physical window");
    }
    write_msr(APIC_BASE, base | GLOBAL_ENABLE);
    REGISTERS.store(physical_offset.saturating_add(address), Ordering::Relaxed);
    Ok("xapic")
}

fn calibrate_with_pm_timer(timer: PmTimer) -> Option<u32> {
    let port = Port::of_firmware(timer.port);
    let mask = if timer.wide { u32::MAX } else { PM_NARROW_MASK };
    let start = port.read_wide();
    (0..PM_STUCK_READS).find(|_| port.read_wide() != start)?;
    measure(
        || u64::from(port.read_wide()),
        u64::from(PM_FREQUENCY),
        u64::from(mask),
    )
}

/// Counts the timer's input against the time stamp counter, at the rate the kernel chose, when
/// that rate holds: the CPU says its TSC is invariant, or a hypervisor runs it at a fixed rate.
fn calibrate_with_counter(counter_hz: u64) -> Option<u32> {
    if !super::clock::steady() {
        return None;
    }
    measure(super::timestamp, counter_hz, u64::MAX)
}

/// Counts the timer's input against `reference`, which ticks `reference_hz` times a second and
/// wraps at `mask`, from readings taken in pairs, for at least a hundredth of a second and longer
/// when the reference is slow to read ([`rate::span`]).
fn measure(mut reference: impl FnMut() -> u64, reference_hz: u64, mask: u64) -> Option<u32> {
    let least = reference_hz.checked_div(u64::from(CALIBRATION_HZ))?;
    let counted = || u64::from(u32::MAX.saturating_sub(read(CURRENT_COUNT)));
    write(INITIAL_COUNT, u32::MAX);
    let (start, width) = rate::read_pair(counted, &mut reference, mask);
    let span = rate::span(least, width, reference_hz.min(mask / 2));
    while reference().wrapping_sub(start.reference) & mask < span && read(CURRENT_COUNT) != 0 {
        core::hint::spin_loop();
    }
    let (end, _) = rate::read_pair(counted, &mut reference, mask);
    let ran_out = read(CURRENT_COUNT) == 0;
    write(INITIAL_COUNT, 0);
    if ran_out {
        return None;
    }
    let per_second = rate::per_second(start, end, reference_hz, mask)?;
    let per_calibration = per_second.checked_div(u64::from(CALIBRATION_HZ))?;
    u32::try_from(per_calibration)
        .ok()
        .filter(|count| (MINIMUM_INPUT_HZ / CALIBRATION_HZ..u32::MAX).contains(count))
}

fn mask_legacy_pic() {
    for port in [0x21, 0xa1] {
        // SAFETY: masking every line of the legacy PIC has no effect beyond silencing it.
        unsafe { Port::new(port) }.write(0xff);
    }
}

fn write(offset: u32, value: u32) {
    if X2APIC.load(Ordering::Relaxed) {
        write_msr(x2apic_register(offset), u64::from(value));
    } else {
        registers().write(offset as usize, value);
    }
}

fn read(offset: u32) -> u32 {
    if X2APIC.load(Ordering::Relaxed) {
        read_msr(x2apic_register(offset)) as u32
    } else {
        registers().read(offset as usize)
    }
}

/// The MSR of the register at xAPIC `offset`, which x2APIC numbers by 16 bytes.
const fn x2apic_register(offset: u32) -> u32 {
    X2APIC_REGISTERS.saturating_add(offset / 16)
}

/// This CPU's local APIC registers, where each CPU sees its own.
fn registers() -> Mmio {
    // SAFETY: the address is the one `APIC_BASE` gives, where the CPU itself answers as its local APIC; `enable`, which runs before any access, checked that the physical window maps it.
    unsafe { Mmio::at(REGISTERS.load(Ordering::Relaxed) as usize, PAGE as usize) }
}

pub(super) fn wait_for_interrupt() {
    // SAFETY: interrupt handlers are installed; enabling interrupts only around `hlt` keeps the rest of the kernel uninterrupted.
    unsafe { asm!("sti", "hlt", "cli", options(nostack)) }
}
