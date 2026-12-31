//! Ports (2): only the ranges a process was granted through a ports handle.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

mod apic;
mod chipset;
mod clock;
mod context;
mod cpu;
mod entropy;
mod entry;
mod gdt;
mod interrupt_controller;
mod interrupts;
mod ioapic;
mod iommu;
mod iommu_engine;
mod isolation;
pub mod layout;
mod paging;
mod port;
mod processor;
mod serial;
mod smp;
mod speculation;
mod steal;
mod timer;
mod trampoline;
mod tsc;
mod usage;
mod user;

use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub use adkos_kernel::cores::MAX_CPUS;
use adkos_kernel::process::GrantedPort;
use adkos_kernel::{Fault, Use};
pub use apic::{
    base as local_apic, id as apic_id, initial_id as initial_apic_id, message_address, start_timer,
    x2apic,
};
pub use clock::start as start_clock;
pub use interrupts::claim as claim_vector;
pub use ioapic::{keep_routing, keep_timers};
pub use iommu::{start_interrupt_remapping, start_iommus};
pub use processor::processor;
pub use smp::start_processors;
pub use speculation::{
    barrier_costs, left_open as speculation_left_open, report_line as speculation, switches,
};
pub use steal::start as start_stolen_time;
pub use tsc::rate as counter_rate;
pub use user::{LARGE, PAGE};

/// `x86_64`, the architecture the kernel is built for: the type that
/// implements the traits of [`crate::arch`] it has so far.
pub enum Arch {}

const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const LOWER_HALF_ENTRIES: usize = 256;
const PRESENT: u64 = 1;
/// Every entry that maps nothing is all zeros, so its address is frame 0,
/// which the frame allocator never hands out: L1TF cannot read anything
/// through it.
const NOT_PRESENT: u64 = 0;
const HUGE: u64 = 1 << 7;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
/// CR0.WP: read-only pages are read-only for the kernel too.
const WRITE_PROTECT: u64 = 1 << 16;
const UNCACHED: u64 = 0b11 << 3;
/// In a 4 KiB page entry, picks entry 1 of the page attribute table, which
/// [`PAGE_ATTRIBUTES`] makes write-combining.
const WRITE_COMBINING: u64 = 1 << 3;
const NO_EXECUTE: u64 = 1 << 63;
const PAGE_ATTRIBUTE_TABLE: u32 = 0x277;
/// The power-on page attribute table with entry 1 write-combining instead
/// of write-through, as Linux sets entry 1: entries 0 to 7 are write-back,
/// write-combining, uncached-minus, uncached, write-back, write-through,
/// uncached-minus and uncached. Write-combining lets the CPU send
/// framebuffer writes in bursts, where uncached writes go one at a time.
const PAGE_ATTRIBUTES: u64 = 0x0007_0406_0007_0106;
const EFER: u32 = 0xc000_0080;
/// The first four bytes of the CPU vendor string, in EBX of CPUID leaf 0:
/// "Genu", "Auth" and "Hygo".
const INTEL_VENDOR: u32 = 0x756e_6547;
const AMD_VENDOR: u32 = 0x6874_7541;
const HYGON_VENDOR: u32 = 0x6f67_7948;
/// CPUID leaf 1, ECX: set when running under a hypervisor.
const HYPERVISOR: u32 = 1 << 31;
const NO_EXECUTE_ENABLE: u64 = 1 << 11;
/// EFER.LME and EFER.LMA, which 64-bit code needs.
const LONG_MODE_ACTIVE: u64 = 1 << 8 | 1 << 10;
/// The code segment `sysenter` loads; 0 makes it fault.
const SYSENTER_SEGMENT: u32 = 0x174;
const INTERRUPT_FLAG: u64 = 1 << 9;
const DIRECTION_FLAG: u64 = 1 << 10;
const ALIGNMENT_FLAG: u64 = 1 << 18;

const CPU_INDEX: u32 = 0xc000_0102;

/// CR0.EM: x87, MMX and SSE instructions fault, since no register state
/// of them is saved or cleared between processes.
const EMULATE_FLOATING_POINT: u64 = 1 << 2;
/// All of CR0: paging, its write protection and protected mode, CR0.NE (x87
/// errors as exceptions), CR0.ET, which is always set, and no FPU.
const CR0_KERNEL: u64 = 1 << 31 | WRITE_PROTECT | 1 << 5 | 1 << 4 | EMULATE_FLOATING_POINT | 1;
/// DR7 with every breakpoint off.
const NO_BREAKPOINTS: u64 = 1 << 10;
/// CPUID leaf 1 EDX: the CPU has CR4.MCE.
const MACHINE_CHECK: u32 = 1 << 7;
/// CR4.PAE, which 64-bit code needs.
const CR4_PAE: u64 = 1 << 5;
/// CR4.MCE: a machine check raises an exception instead of shutting the CPU down.
const CR4_MCE: u64 = 1 << 6;
const CR4_UMIP: u64 = 1 << 11;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const RDRAND: u32 = 1 << 30;
const RDSEED: u32 = 1 << 18;

static PHYSICAL_OFFSET: AtomicU64 = AtomicU64::new(0);
static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);
static HAS_RDRAND: AtomicBool = AtomicBool::new(false);
static HAS_RDSEED: AtomicBool = AtomicBool::new(false);

fn init(physical_offset: u64) {
    PHYSICAL_OFFSET.store(physical_offset, Ordering::Relaxed);
    gdt::load(0);
    write_msr(CPU_INDEX, 0);
    set_page_attributes();
    interrupts::load();
    unmap_lower_half(physical_offset);
    KERNEL_ROOT.store(root_table(), Ordering::Relaxed);
    HAS_RDRAND.store(__cpuid(1).ecx & RDRAND != 0, Ordering::Relaxed);
    HAS_RDSEED.store(
        __cpuid(0).eax >= 7 && __cpuid_count(7, 0).ebx & RDSEED != 0,
        Ordering::Relaxed,
    );
    speculation::detect();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the choices made just above are what this same CPU was seen to keep"
    )]
    let _ = protect();
}

/// Turns `syscall` and `sysenter` off, as the kernel takes calls only through
/// the interrupts it installs, and keeps the bits of EFER that it needs.
fn close_fast_entries() {
    let kept = read_msr(EFER) & (LONG_MODE_ACTIVE | NO_EXECUTE_ENABLE);
    write_msr(EFER, kept);
    write_msr(SYSENTER_SEGMENT, 0);
}

/// Turns on, in the images of the boot scenarios, a bit of each register that
/// [`protect`] then clears, so that they show it does.
fn leave_modes_on() {
    const SYSCALL_ENABLE: u64 = 1;
    const ALIGNMENT_MASK: u64 = 1 << 18;
    const DEBUGGING_EXTENSIONS: u64 = 1 << 3;
    const EXACT_BREAKPOINTS: u64 = 0b11 << 8;
    write_msr(EFER, read_msr(EFER) | SYSCALL_ENABLE);
    write_msr(SYSENTER_SEGMENT, u64::from(gdt::KERNEL_CODE));
    set_modes(
        control_register_0() | ALIGNMENT_MASK,
        control_register_4() | DEBUGGING_EXTENSIONS,
        NO_BREAKPOINTS | EXACT_BREAKPOINTS,
    );
}

/// Sets CR0, CR4 and DR7.
fn set_modes(cr0: u64, cr4: u64, dr7: u64) {
    // SAFETY: both callers keep paging, its write protection and 64-bit mode on, ask only for features that the CPU reports or always has, and arm no breakpoint; the kernel never touches user pages through user addresses, the loader refuses 5-level paging, which could not be turned off here, no firmware hands over a CPU that still runs virtual machines, and the kernel is built without x87, MMX or SSE code and uses no global page, no PCID and none of the other features of CR4.
    unsafe {
        asm!("mov cr4, {}", "mov cr0, {}", "mov dr7, {}", in(reg) cr4, in(reg) cr0, in(reg) dr7, options(nomem, nostack, preserves_flags));
    }
}

/// Sets this CPU's modes to what the kernel needs, whatever the firmware left.
/// False if this CPU cannot apply the boot processor's mitigations.
#[must_use]
fn protect() -> bool {
    if cfg!(feature = "scenarios") {
        leave_modes_on();
    }
    close_fast_entries();
    let features = (__cpuid(0).eax >= 7).then(|| __cpuid_count(7, 0));
    let wanted = features.map_or(0, |leaf| {
        [
            (leaf.ebx, 1 << 7, CR4_SMEP),
            (leaf.ebx, 1 << 20, CR4_SMAP),
            (leaf.ecx, 1 << 2, CR4_UMIP),
        ]
        .iter()
        .filter(|(register, bit, _)| register & bit != 0)
        .fold(0, |flags, (_, _, flag)| flags | flag)
    });
    let machine_check = if __cpuid(1).edx & MACHINE_CHECK == 0 {
        0
    } else {
        CR4_MCE
    };
    set_modes(CR0_KERNEL, CR4_PAE | wanted | machine_check, NO_BREAKPOINTS);
    speculation::apply()
}

fn control_register_0() -> u64 {
    let cr0: u64;
    // SAFETY: reading CR0 has no side effects.
    unsafe { asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags)) };
    cr0
}

fn control_register_4() -> u64 {
    let cr4: u64;
    // SAFETY: reading CR4 has no side effects.
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    cr4
}

pub fn protections() -> [(&'static str, bool); 4] {
    let cr4 = control_register_4();
    [
        ("nx", read_msr(EFER) & NO_EXECUTE_ENABLE != 0),
        ("smep", cr4 & CR4_SMEP != 0),
        ("smap", cr4 & CR4_SMAP != 0),
        ("umip", cr4 & CR4_UMIP != 0),
    ]
}

/// Whether the running page tables map every page from `start` to `end`
/// and the kernel itself cannot write any of them, there or through the
/// physical window. It only reads the tables.
fn read_only(start: u64, end: u64) -> bool {
    let first = start & !(PAGE - 1);
    control_register_0() & WRITE_PROTECT != 0
        && start < end
        && (first..end).step_by(PAGE as usize).all(|page| {
            read_only_frame(page)
                .and_then(|frame| read_only_frame(physical_window(frame) as u64))
                .is_some()
        })
}

/// The frame a 4 KiB page maps, if it maps one read only.
fn read_only_frame(page: u64) -> Option<u64> {
    let entry = leaf(root_table(), page, false, || None)?;
    // SAFETY: `leaf` returns a valid entry of the running page tables.
    let entry = unsafe { *entry };
    (entry & (PRESENT | WRITABLE) == PRESENT).then_some(entry & ADDRESS)
}

/// The first top-level entry whose range the kernel may still map something
/// new in: the loader mapped the physical window below the heap whole, and
/// only KASAN adds its shadow there.
const FIRST_GROWING_ENTRY: usize = if cfg!(kasan) {
    LOWER_HALF_ENTRIES
} else {
    (layout::HEAP_START >> 39 & 511) as usize
};

/// Gives the kernel root a table for every top-level entry the kernel may
/// still map something under, so every root that copies them shares the
/// kernel half, and builds the page table isolation template when the CPU
/// needs it.
fn share_kernel_half(mut allocate: impl FnMut() -> Option<u64>) -> bool {
    let root = table(KERNEL_ROOT.load(Ordering::Relaxed));
    // SAFETY: the kernel root is mapped through the physical window and is only changed here, before any process exists.
    let entries = unsafe { &mut (&mut *root)[FIRST_GROWING_ENTRY..] };
    let shared = entries
        .iter_mut()
        .filter(|entry| **entry & PRESENT == 0)
        .all(|entry| {
            allocate().is_some_and(|child| {
                // SAFETY: `child` is a fresh frame mapped through the physical window.
                unsafe { *table(child) = [0; 512] };
                *entry = child | PRESENT | WRITABLE;
                true
            })
        });
    shared && isolation::build(allocate)
}

/// The processor's brand string from CPUID leaves `0x8000_0002` to
/// `0x8000_0004`, if it has them.
pub fn cpu_brand() -> Option<[u8; 48]> {
    if core::arch::x86_64::__cpuid(0x8000_0000).eax < 0x8000_0004 {
        return None;
    }
    let mut brand = [0; 48];
    for (leaf, chunk) in (0x8000_0002..).zip(brand.chunks_mut(16)) {
        let result = core::arch::x86_64::__cpuid(leaf);
        for (bytes, register) in chunk
            .chunks_mut(4)
            .zip([result.eax, result.ebx, result.ecx, result.edx])
        {
            bytes.copy_from_slice(&register.to_le_bytes());
        }
    }
    Some(brand)
}

fn timestamp() -> u64 {
    // SAFETY: RDTSC exists on every x86_64 CPU and has no side effects.
    unsafe { core::arch::x86_64::_rdtsc() }
}

pub fn physical_window(physical: u64) -> usize {
    PHYSICAL_OFFSET
        .load(Ordering::Relaxed)
        .saturating_add(physical) as usize
}

pub fn flush_frame(frame: *mut u8) {
    for line in (0..PAGE as usize).step_by(64) {
        // SAFETY: flushing cache lines of a mapped frame only writes them back to memory.
        unsafe {
            asm!("clflush [{}]", in(reg) frame.wrapping_add(line), options(nostack, preserves_flags));
        };
    }
    // SAFETY: a fence has no other effect.
    unsafe { asm!("mfence", options(nostack, preserves_flags)) };
}

pub fn clear_frame(physical: u64) {
    // SAFETY: the caller just allocated the frame or is about to free it, so nothing else uses it, and it is mapped through the physical window.
    unsafe { (*table(physical)).fill(0) };
}

/// Copies `bytes` into the frame at `physical` from `offset`, within the frame.
pub fn write_frame(physical: u64, offset: u64, bytes: &[u8]) {
    let start = offset as usize;
    assert!(start <= PAGE as usize && bytes.len() <= (PAGE as usize).saturating_sub(start));
    let target = table(physical).cast::<u8>().wrapping_add(start);
    // SAFETY: the range lies in a frame of live shared memory, mapped through the physical window; no reference is made, so a process that maps it only sees the bytes change.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), target, bytes.len()) };
}

/// The address of element `index` of the static array at `array`. Taking
/// it needs no `unsafe`; only reading or writing through it does.
#[track_caller]
fn element<T, const N: usize>(array: *mut [T; N], index: usize) -> *mut T {
    assert!(index < N, "index {index} past a static array of {N}");
    array.cast::<T>().wrapping_add(index)
}

fn table(physical: u64) -> *mut [u64; 512] {
    core::ptr::with_exposed_provenance_mut(physical_window(physical))
}

fn unmap_lower_half(physical_offset: u64) {
    let root = root_table();
    let table = core::ptr::with_exposed_provenance_mut::<[u64; 512]>(
        physical_offset.saturating_add(root) as usize,
    );
    // SAFETY: the root table is mapped through the physical window and the lower half is no longer used once the kernel runs.
    unsafe {
        (&mut *table)[..LOWER_HALF_ENTRIES].fill(NOT_PRESENT);
        asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
    }
}

fn cpu() -> usize {
    read_msr(CPU_INDEX) as usize
}

fn read_msr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: callers only read MSRs that exist on every x86_64 CPU, that CPUID reports, or that the CPU's family defines on bare metal.
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    }
    u64::from(high) << 32 | u64::from(low)
}

fn write_msr(msr: u32, value: u64) {
    // SAFETY: callers only write MSRs that exist on every x86_64 CPU or that CPUID reports, with values that keep the CPU state valid.
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
    }
}

/// Loads CR3 again with the root it holds, which empties the TLB but for
/// global pages.
pub(super) fn reload_root() {
    // SAFETY: writing back the value CR3 holds keeps every mapping, so the running code stays mapped.
    unsafe { asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags)) };
}

fn root_table() -> u64 {
    let root: u64;
    // SAFETY: reading CR3 has no side effects.
    unsafe { asm!("mov {}, cr3", out(reg) root, options(nomem, nostack, preserves_flags)) };
    root & ADDRESS
}

fn leaf(
    physical: u64,
    virtual_address: u64,
    user: bool,
    allocate: impl FnMut() -> Option<u64>,
) -> Option<*mut u64> {
    entry(physical, virtual_address, 0, user, allocate)
}

/// The entry that maps `virtual_address` at `depth` (0 for the last level), creating the tables above it.
#[expect(
    clippy::indexing_slicing,
    reason = "a slot is masked to 9 bits, below 512"
)]
fn entry(
    mut physical: u64,
    virtual_address: u64,
    depth: u32,
    user: bool,
    mut allocate: impl FnMut() -> Option<u64>,
) -> Option<*mut u64> {
    let slot = |level: u32| {
        let shift = level.saturating_mul(9).saturating_add(12);
        ((virtual_address >> shift) & 511) as usize
    };
    for level in (depth.saturating_add(1)..4).rev() {
        // SAFETY: page tables are mapped through the physical window and only changed under the heap or stack locks.
        let entry = unsafe { &mut (*table(physical))[slot(level)] };
        if *entry & PRESENT == 0 {
            let child = allocate()?;
            debug_assert!(crate::lies_in(child, Use::Table));
            // SAFETY: `child` is a fresh frame owned by the caller and mapped through the physical window.
            unsafe { *table(child) = [0; 512] };
            *entry = child | PRESENT | WRITABLE | if user { USER } else { 0 };
        } else if *entry & HUGE != 0 {
            return None;
        }
        physical = *entry & ADDRESS;
    }
    // SAFETY: the table at `depth` is mapped through the physical window.
    Some(unsafe { &raw mut (*table(physical))[slot(depth)] })
}

/// Maps a frame of `allocate` at `virtual_address`, unless something is
/// mapped there, with the page tables missing above it from `tables`.
fn map_page(
    virtual_address: u64,
    tables: impl FnMut() -> Option<u64>,
    allocate: impl FnOnce() -> Option<u64>,
) -> bool {
    let Some(entry) = leaf(root_table(), virtual_address, false, tables) else {
        return false;
    };
    // SAFETY: `leaf` returns a valid entry of a mapped page table.
    if unsafe { *entry } & PRESENT == 0 {
        let Some(frame) = allocate() else {
            return false;
        };
        // SAFETY: the entry is valid and the frame belongs to the caller from now on.
        unsafe { *entry = frame | PRESENT | WRITABLE | NO_EXECUTE };
    }
    true
}

/// A plain load, which compiles to one instruction and calls nothing, so
/// KASAN can read its own state without checking it.
#[cfg(kasan)]
#[expect(
    clippy::inline_always,
    reason = "KASAN's checks must not call into instrumented code"
)]
#[inline(always)]
pub fn plain_load(cell: &AtomicU64) -> u64 {
    let value;
    // SAFETY: an aligned 8-byte load of a live static; x86 makes it atomic.
    unsafe {
        asm!("mov {value}, qword ptr [{cell}]", cell = in(reg) &raw const *cell, value = out(reg) value, options(nostack, readonly, preserves_flags));
    }
    value
}

/// The current stack pointer.
#[cfg(kasan)]
#[expect(
    clippy::inline_always,
    reason = "KASAN's checks must not call into instrumented code"
)]
#[inline(always)]
pub fn stack_pointer() -> u64 {
    let rsp: u64;
    // SAFETY: reads the stack pointer only.
    unsafe { asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags)) };
    rsp
}

/// The current frame pointer. KASAN builds keep frame pointers, and each
/// frame starts with the caller's frame pointer and then its return address.
#[cfg(kasan)]
#[expect(
    clippy::inline_always,
    reason = "KASAN's checks must not call into instrumented code"
)]
#[inline(always)]
pub fn frame_pointer() -> u64 {
    let rbp: u64;
    // SAFETY: reads the frame pointer register only.
    unsafe { asm!("mov {}, rbp", out(reg) rbp, options(nomem, nostack, preserves_flags)) };
    rbp
}

/// Maps `physical` read-only at `virtual_address`, unless something is mapped there.
#[cfg(kasan)]
fn map_read_only(
    virtual_address: u64,
    physical: u64,
    allocate: impl FnMut() -> Option<u64>,
) -> bool {
    let Some(entry) = leaf(root_table(), virtual_address, false, allocate) else {
        return false;
    };
    // SAFETY: `leaf` returns a valid entry of a mapped page table, and a present entry is kept.
    unsafe {
        if *entry & PRESENT == 0 {
            *entry = physical & ADDRESS | PRESENT | NO_EXECUTE;
        }
    }
    true
}

/// Maps the page of device registers at `physical` uncached (PAT type UC).
fn map_registers(
    virtual_address: u64,
    physical: u64,
    allocate: impl FnMut() -> Option<u64>,
) -> bool {
    map_device_page(virtual_address, physical, UNCACHED, allocate)
}

/// Loads [`PAGE_ATTRIBUTES`]; every CPU must, before it touches a
/// write-combining page, so that they agree.
pub(super) fn set_page_attributes() {
    write_msr(PAGE_ATTRIBUTE_TABLE, PAGE_ATTRIBUTES);
}

/// Maps a page of the firmware's framebuffer write-combining, as `display`
/// maps it.
fn map_framebuffer(
    virtual_address: u64,
    physical: u64,
    allocate: impl FnMut() -> Option<u64>,
) -> bool {
    map_device_page(virtual_address, physical, WRITE_COMBINING, allocate)
}

fn map_device_page(
    virtual_address: u64,
    physical: u64,
    cache: u64,
    allocate: impl FnMut() -> Option<u64>,
) -> bool {
    let Some(entry) = leaf(root_table(), virtual_address, false, allocate) else {
        return false;
    };
    // SAFETY: `leaf` returns a valid entry of a mapped page table, and a present entry is never replaced.
    unsafe {
        if *entry & PRESENT != 0 {
            return false;
        }
        *entry = physical & ADDRESS | PRESENT | WRITABLE | cache | NO_EXECUTE;
    }
    true
}

/// Unmaps a page of the kernel's half that nothing uses any more, and says
/// whether its table was there. Another CPU may keep the translation until
/// it next loads a root table.
fn unmap_page(virtual_address: u64) -> bool {
    let Some(entry) = leaf(root_table(), virtual_address, false, || None) else {
        return false;
    };
    // SAFETY: the page is no longer used, and `invlpg` drops its stale translation.
    unsafe {
        *entry = NOT_PRESENT;
        asm!("invlpg [{}]", in(reg) virtual_address, options(nostack, preserves_flags));
    }
    true
}

/// Disables interrupts and says whether they were on. Like
/// `restore_interrupts`, it is a compiler barrier: memory accesses inside
/// the section it opens stay inside it.
fn disable_interrupts() -> bool {
    take_flags() & INTERRUPT_FLAG != 0
}

/// The flags of the CPU, which it then keeps but for interrupts, disabled.
fn take_flags() -> u64 {
    let flags: u64;
    // SAFETY: reading the flags and disabling interrupts has no other effect.
    unsafe { asm!("pushfq", "pop {}", "cli", out(reg) flags) };
    flags
}

/// Whether the CPU runs with the flags the kernel expects: the direction flag
/// clear, and the alignment flag, which would turn SMAP off, too. An
/// exception handler, which runs with interrupts disabled, asks.
fn flags_are_clean() -> bool {
    take_flags() & (ALIGNMENT_FLAG | DIRECTION_FLAG) == 0
}

fn restore_interrupts(enabled: bool) {
    if enabled {
        // SAFETY: the interrupt handlers are installed before anything turns interrupts on.
        unsafe { asm!("sti", options(nostack)) };
    }
}

fn fault_address() -> u64 {
    let address;
    // SAFETY: reading CR2 has no side effects.
    unsafe { asm!("mov {}, cr2", out(reg) address, options(nomem, nostack, preserves_flags)) };
    address
}

static DATA_PAGE: [u8; 16] = [0xc3; 16];

pub fn inject(fault: Fault) -> ! {
    // SAFETY: each fault is raised on purpose and is caught by the exception handlers.
    unsafe {
        match fault {
            Fault::NullDereference => asm!("mov {}, qword ptr [0]", out(reg) _, options(nostack)),
            Fault::CodeWrite => {
                asm!("mov byte ptr [{}], 0", in(reg) inject as *const (), options(nostack));
            }
            Fault::DataExecute => asm!("call {}", in(reg) &raw const DATA_PAGE, options(nostack)),
            Fault::StackOverflow => asm!("2:", "push rax", "jmp 2b", options(noreturn)),
            Fault::NmiInEntry => {
                let user_root = isolation::template();
                trampoline::set_entry_roots(root_table(), user_root);
                interrupts::adkos_nmi_in_entry(user_root)
            }
        }
    }
    halt()
}

fn halt() -> ! {
    loop {
        // SAFETY: halting with interrupts disabled stops this CPU for good.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

fn port_in(port: GrantedPort) -> u32 {
    // SAFETY: a `GrantedPort` is a port that a process's ports handle allows.
    unsafe { port::Port::new(port.port()) }.read_sized(port.width())
}

fn port_out(port: GrantedPort, value: u32) {
    // SAFETY: a `GrantedPort` is a port that a process's ports handle allows.
    unsafe { port::Port::new(port.port()) }.write_sized(port.width(), value);
}
