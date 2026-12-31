//! Attack: none, drives the processor or firmware state it set up itself

use core::arch::global_asm;
use core::ptr::with_exposed_provenance_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use adkos_bootinfo::{MemoryKind, MemoryRegion};
use adkos_kernel::cores::to_start;

use super::{
    CPU_INDEX, MAX_CPUS, NO_EXECUTE_ENABLE, PAGE, apic, gdt, interrupts, root_table, unmap_page,
    write_msr,
};

const LOW_MEMORY: u64 = 0x10_0000;
const PAGES: u64 = 4;
const PARAMETERS: u64 = 0xf00;
const GDT_POINTER: u64 = 0x00;
const FAR_32: u64 = 0x08;
const FAR_64: u64 = 0x10;
const TEMPORARY_ROOT: u64 = 0x18;
const EXTENDED_FEATURES: u64 = 0x20;
const ENTRY: u64 = 0x28;
const KERNEL_ROOT: u64 = 0x30;
const GDT: u64 = 0x38;
const DESCRIPTORS: [u64; 4] = [
    0,
    0x00cf_9a00_0000_ffff,
    0x00cf_9200_0000_ffff,
    0x00af_9a00_0000_ffff,
];
/// The startup table's limit: its size less one.
const GDT_LIMIT: u64 = size_of_val(&DESCRIPTORS) as u64 - 1;
const CODE_32: u64 = 0x08;
const CODE_64: u64 = 0x18;
const LONG_MODE: u64 = 1 << 8;
const PRESENT_WRITABLE: u64 = 0b11;
const HUGE: u64 = 1 << 7;
const STACK_SIZE: usize = 16 * 1024 * crate::STACK_SCALE;
const INIT_TICKS: u64 = 2;
const STARTUP_TICKS: u64 = 2;
const ALL_READY_TICKS: u64 = 100;

global_asm!(
    ".section .rodata.trampoline, \"a\"",
    ".global adkos_trampoline",
    ".code16",
    "adkos_trampoline:",
    "cli",
    "mov %cs, %ax",
    "mov %ax, %ds",
    "movzwl %ax, %ebx",
    "shll $4, %ebx",
    "lgdtl {parameters}",
    "mov %cr0, %eax",
    "orl $1, %eax",
    "mov %eax, %cr0",
    "ljmpl *({parameters} + {far_32})",
    ".code32",
    ".global adkos_trampoline_protected",
    "adkos_trampoline_protected:",
    "movw $0x10, %ax",
    "movw %ax, %ds",
    "movw %ax, %es",
    "movw %ax, %ss",
    "movl %cr4, %eax",
    "orl $0x20, %eax",
    "movl %eax, %cr4",
    "movl ({parameters} + {temporary_root})(%ebx), %eax",
    "movl %eax, %cr3",
    "movl $0xc0000080, %ecx",
    "rdmsr",
    "orl ({parameters} + {extended_features})(%ebx), %eax",
    "wrmsr",
    "movl %cr0, %eax",
    "andl $0x9fffffff, %eax",
    "orl $0x80010000, %eax",
    "movl %eax, %cr0",
    "ljmpl *({parameters} + {far_64})(%ebx)",
    ".code64",
    ".global adkos_trampoline_long",
    "adkos_trampoline_long:",
    "movl %ebx, %ebx",
    "movq ({parameters} + {kernel_root})(%rbx), %rsi",
    "jmpq *({parameters} + {entry})(%rbx)",
    ".global adkos_trampoline_end",
    "adkos_trampoline_end:",
    parameters = const PARAMETERS,
    far_32 = const FAR_32,
    far_64 = const FAR_64,
    temporary_root = const TEMPORARY_ROOT,
    extended_features = const EXTENDED_FEATURES,
    entry = const ENTRY,
    kernel_root = const KERNEL_ROOT,
    options(att_syntax),
);

global_asm!(
    ".section .text",
    ".global adkos_processor_entry",
    "adkos_processor_entry:",
    "mov cr3, rsi",
    "mov edi, 1",
    "lock xadd qword ptr [rip + {next}], rdi",
    "imul rax, rdi, {size}",
    "lea rsp, [rip + {stacks}]",
    "lea rsp, [rsp + rax + {size}]",
    "xor ebp, ebp",
    "call {main}",
    "ud2",
    next = sym NEXT,
    size = const size_of::<GuardedStack>(),
    stacks = sym STACKS,
    main = sym processor_main,
);

unsafe extern "C" {
    static adkos_trampoline: u8;
    static adkos_trampoline_protected: u8;
    static adkos_trampoline_long: u8;
    static adkos_trampoline_end: u8;
    static adkos_processor_entry: u8;
}

#[repr(C, align(4096))]
struct GuardedStack {
    guard: [u8; PAGE as usize],
    stack: [u8; STACK_SIZE],
}

static mut STACKS: [GuardedStack; MAX_CPUS] = [const {
    GuardedStack {
        guard: [0; PAGE as usize],
        stack: [0; STACK_SIZE],
    }
}; MAX_CPUS];
/// The number the next processor to arrive takes, and with it a stack of its own.
static NEXT: AtomicUsize = AtomicUsize::new(1);
/// How many processors the boot processor started are ready, until it stops waiting: then
/// [`CLOSED`] or more, and one that comes later halts.
static READY: AtomicUsize = AtomicUsize::new(0);
const CLOSED: usize = 1 << 32;

/// The processors that run, this one included, and those that were asked to and do not.
#[derive(Debug, Clone, Copy)]
pub struct Processors {
    pub online: usize,
    pub missing: usize,
}

/// Starts the other processors, all at once, one thread of each core.
pub fn start_processors(
    physical_offset: u64,
    memory: &[MemoryRegion],
    processors: &[u32],
) -> Result<Processors, &'static str> {
    let others = to_start(apic::id(), processors, apic::smt_bits(), apic::addressable);
    if others.is_empty() {
        return Ok(Processors {
            online: 1,
            missing: 0,
        });
    }
    let base = low_pages(memory).ok_or("no free memory below 1 MiB")?;
    let page = |index: u64| {
        let physical = base.saturating_add(index.saturating_mul(PAGE));
        with_exposed_provenance_mut::<[u64; 512]>(physical_offset.saturating_add(physical) as usize)
    };
    // SAFETY: the low pages are usable memory below 1 MiB that nothing else owns, mapped through the physical window.
    let code = unsafe { &mut *page(0).cast::<[u8; PAGE as usize]>() };
    prepare(code, base, physical_offset, [page(1), page(2), page(3)])?;
    let mut guards =
        (1..=others.len()).map(|cpu| super::element(&raw mut STACKS, cpu).addr() as u64);
    if !guards.all(unmap_page) {
        return Err("kernel stacks are not mapped with 4 KiB pages");
    }
    let ready = wake(&others, base);
    Ok(Processors {
        online: ready.saturating_add(1),
        missing: others.len().saturating_sub(ready),
    })
}

fn low_pages(memory: &[MemoryRegion]) -> Option<u64> {
    memory
        .iter()
        .filter(|region| region.kind == MemoryKind::Usable)
        .map(|region| {
            (
                region.start.max(PAGE).next_multiple_of(PAGE),
                region.end().min(LOW_MEMORY),
            )
        })
        .find(|&(start, end)| start.saturating_add(PAGES * PAGE) <= end)
        .map(|(start, _)| start)
}

fn prepare(
    code: &mut [u8; PAGE as usize],
    base: u64,
    physical_offset: u64,
    [root, directory_pointers, directory]: [*mut [u64; 512]; 3],
) -> Result<(), &'static str> {
    let address = |symbol: *const u8| symbol.addr() as u64;
    let start = address(&raw const adkos_trampoline);
    let len = address(&raw const adkos_trampoline_end)
        .checked_sub(start)
        .and_then(|len| usize::try_from(len).ok())
        .filter(|&len| len as u64 <= PARAMETERS)
        .ok_or("startup code does not fit")?;
    // SAFETY: the startup code lies between the two symbols in read-only memory.
    let source = unsafe { core::slice::from_raw_parts(&raw const adkos_trampoline, len) };
    code.fill(0);
    code.split_at_mut(len).0.copy_from_slice(source);
    let relocated = |symbol: *const u8| base.saturating_add(address(symbol).saturating_sub(start));
    put(
        code,
        GDT_POINTER,
        base.saturating_add(PARAMETERS + GDT) << 16 | GDT_LIMIT,
    );
    put(
        code,
        FAR_32,
        CODE_32 << 32 | relocated(&raw const adkos_trampoline_protected),
    );
    put(
        code,
        FAR_64,
        CODE_64 << 32 | relocated(&raw const adkos_trampoline_long),
    );
    put(code, TEMPORARY_ROOT, base.saturating_add(PAGE));
    put(code, EXTENDED_FEATURES, LONG_MODE | NO_EXECUTE_ENABLE);
    put(code, ENTRY, address(&raw const adkos_processor_entry));
    put(code, KERNEL_ROOT, root_table());
    for (offset, descriptor) in (GDT..).step_by(8).zip(DESCRIPTORS) {
        put(code, offset, descriptor);
    }
    let kernel = with_exposed_provenance_mut::<[u64; 512]>(
        physical_offset.saturating_add(root_table()) as usize,
    );
    // SAFETY: the three tables are low pages owned by the startup code and the kernel root is mapped through the physical window.
    unsafe {
        let (root, kernel) = (&mut *root, &*kernel);
        root.fill(0);
        root[256..].copy_from_slice(&kernel[256..]);
        root[0] = base.saturating_add(2 * PAGE) | PRESENT_WRITABLE;
        *directory_pointers = [0; 512];
        (*directory_pointers)[0] = base.saturating_add(3 * PAGE) | PRESENT_WRITABLE;
        *directory = [0; 512];
        (*directory)[0] = HUGE | PRESENT_WRITABLE;
    }
    Ok(())
}

#[expect(
    clippy::indexing_slicing,
    reason = "every parameter lies inside the page"
)]
fn put(code: &mut [u8; PAGE as usize], offset: u64, value: u64) {
    let offset = PARAMETERS.saturating_add(offset) as usize;
    code[offset..offset.saturating_add(8)].copy_from_slice(&value.to_le_bytes());
}

/// Starts the processors `others` at the page `base`, waits until all are ready or the limit
/// passes, and returns how many are. One that comes later halts.
fn wake(others: &[u32], base: u64) -> usize {
    let send = |command| others.iter().for_each(|&id| apic::send(id, command));
    let startup = apic::STARTUP | (base / PAGE) as u32;
    send(apic::INIT);
    wait(INIT_TICKS, || false);
    send(startup);
    if !wait(STARTUP_TICKS, || {
        NEXT.load(Ordering::Acquire) > others.len()
    }) {
        send(startup);
    }
    wait(ALL_READY_TICKS, || {
        READY.load(Ordering::Acquire) == others.len()
    });
    READY.swap(CLOSED, Ordering::AcqRel)
}

fn wait(ticks: u64, done: impl Fn() -> bool) -> bool {
    let start = apic::ticks();
    loop {
        if done() {
            return true;
        }
        if apic::ticks().saturating_sub(start) >= ticks {
            return false;
        }
        apic::wait_for_interrupt();
    }
}

/// Brings up an application processor. One that cannot turn on its
/// protections halts before it is ready, so the boot processor counts it
/// missing.
extern "sysv64" fn processor_main(cpu: usize) -> ! {
    gdt::load(cpu);
    interrupts::install();
    super::user::set_syscall_entry(cpu);
    write_msr(CPU_INDEX, cpu as u64);
    if !super::protect() {
        super::halt();
    }
    apic::start_local_timer();
    crate::stop::halt_if_another_stops();
    while apic::cpu_ticks(cpu) < apic::READY_TICKS {
        apic::wait_for_interrupt();
    }
    if READY.fetch_add(1, Ordering::AcqRel) >= CLOSED {
        super::halt();
    }
    loop {
        crate::scheduler::yield_now();
    }
}
