//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

use adkos_kernel::{Cause, Fault, Killed, logged, say};
use core::arch::{asm, global_asm};
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::gdt::{FAULT_STACK, KERNEL_CODE, Pointer};
use crate::console::{Addresses, Serial};
use crate::stop;

const EXCEPTIONS: usize = 32;
const STUB_SIZE: u64 = 16;
const PAGE_FAULT: u64 = 14;
/// The hardware failed, whatever ran: no program is to blame.
const MACHINE_CHECK: u64 = 18;
const INTERRUPT_GATE: u64 = 0x8e;
const USER_GATE: u64 = 0xee;
const SYSCALL_VECTOR: u8 = 0x80;

const NAMES: [&str; EXCEPTIONS] = [
    "divide-error",
    "debug",
    "non-maskable-interrupt",
    "breakpoint",
    "overflow",
    "bound-range",
    "invalid-opcode",
    "device-not-available",
    "double-fault",
    "coprocessor-segment-overrun",
    "invalid-tss",
    "segment-not-present",
    "stack-fault",
    "general-protection",
    "page-fault",
    "reserved",
    "x87-floating-point",
    "alignment-check",
    "machine-check",
    "simd-floating-point",
    "virtualization",
    "control-protection",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "hypervisor-injection",
    "vmm-communication",
    "security",
    "reserved",
];

/// What a program did to raise the exception `vector`. General protection is
/// none of them, as it stands both for memory and for instructions.
const fn cause(vector: u64) -> Cause {
    match vector {
        0 | 4 | 16 | 19 => Cause::Arithmetic,
        6 | 7 => Cause::Instruction,
        12 | PAGE_FAULT | 17 => Cause::Memory,
        21 => Cause::ControlFlow,
        _ => Cause::Other,
    }
}

#[repr(C)]
struct Frame {
    vector: u64,
    error_code: u64,
    instruction: u64,
    code_segment: u64,
    flags: u64,
    stack: u64,
    stack_segment: u64,
}

global_asm!(
    ".macro exception_stub vector, error_code",
    ".p2align 4",
    ".if \\error_code == 0",
    "push 0",
    ".endif",
    "push \\vector",
    "jmp 3f",
    ".endm",
    ".section .text.user_entry, \"ax\"",
    ".p2align 4",
    ".global adkos_exception_stubs",
    "adkos_exception_stubs:",
    ".irp vector, 0,1,2,3,4,5,6,7",
    "exception_stub \\vector, 0",
    ".endr",
    "exception_stub 8, 1",
    "exception_stub 9, 0",
    ".irp vector, 10,11,12,13,14",
    "exception_stub \\vector, 1",
    ".endr",
    ".irp vector, 15,16",
    "exception_stub \\vector, 0",
    ".endr",
    "exception_stub 17, 1",
    ".irp vector, 18,19,20",
    "exception_stub \\vector, 0",
    ".endr",
    "exception_stub 21, 1",
    ".irp vector, 22,23,24,25,26,27,28",
    "exception_stub \\vector, 0",
    ".endr",
    "exception_stub 29, 1",
    "exception_stub 30, 1",
    "exception_stub 31, 0",
    "3:",
    super::trampoline::leave_fault_stack!(),
    super::speculation::clear_flags!(),
    super::speculation::barriers!(),
    "lfence",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {report}",
    "ud2",
    ".global adkos_nmi_in_entry",
    "adkos_nmi_in_entry:",
    "test rdi, rdi",
    "jz 2f",
    "mov cr3, rdi",
    "2:",
    "xor esp, esp",
    "int 2",
    "ud2",
    report = sym report,
    entry = sym super::speculation::ENTRY_WORK,
    kernel_spec = sym super::speculation::KERNEL_SPEC_CTRL,
);

global_asm!(
    ".macro take register",
    "pop \\register",
    "mov qword ptr [rsp - 8], 0",
    ".endm",
    ".section .text.user_entry, \"ax\"",
    ".global adkos_timer_stub",
    "adkos_timer_stub:",
    super::trampoline::enter_from_user!("8"),
    super::speculation::entry_barrier!("8"),
    "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
    "push r8", "push r9", "push r10", "push r11",
    "mov rdi, rsp",
    "call {tick}",
    "call {wipe}",
    "take r11", "take r10", "take r9", "take r8",
    "take rdi", "take rsi", "take rdx", "take rcx", "take rax",
    super::trampoline::return_to_user!(),
    ".macro device_stub vector",
    ".p2align 4",
    "push rax",
    "mov eax, \\vector",
    "jmp 4f",
    ".endm",
    ".p2align 4",
    ".global adkos_device_stubs",
    "adkos_device_stubs:",
    ".irp vector, 48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64",
    "device_stub \\vector",
    ".endr",
    "4:",
    super::trampoline::enter_from_user!("16"),
    super::speculation::entry_barrier!("16"),
    "push rcx", "push rdx", "push rsi", "push rdi",
    "push r8", "push r9", "push r10", "push r11",
    "mov edi, eax",
    "call {device}",
    "call {wipe}",
    "take r11", "take r10", "take r9", "take r8",
    "take rdi", "take rsi", "take rdx", "take rcx", "take rax",
    super::trampoline::return_to_user!(),
    ".global adkos_spurious_stub",
    "adkos_spurious_stub:",
    super::speculation::exit_barrier!(),
    "iretq",
    tick = sym super::apic::tick,
    device = sym device,
    wipe = sym wipe_handler_stack,
    clear = sym super::speculation::CLEAR_BUFFERS,
    entry = sym super::speculation::ENTRY_WORK,
    kernel_spec = sym super::speculation::KERNEL_SPEC_CTRL,
    selector = sym super::speculation::DATA_SELECTOR,
    user_spec = sym super::speculation::USER_SPEC_CTRL,
);

unsafe extern "C" {
    static adkos_exception_stubs: u8;
    static adkos_timer_stub: u8;
    static adkos_spurious_stub: u8;
    static adkos_device_stubs: u8;
    /// Raises an NMI as if it landed on the first instruction of an entry
    /// from user mode: in the kernel, but still on the root of user mode, if
    /// there is one, and on a stack the program chose.
    pub(super) fn adkos_nmi_in_entry(user_root: u64) -> !;
}

pub const TIMER_VECTOR: u8 = 32;
pub const SPURIOUS_VECTOR: u8 = 255;
const FIRST_DEVICE: u8 = 48;
const DEVICES: usize = 16;
/// Sent by `apic::kick` to a halted CPU when a thread becomes ready; its
/// stub follows the device stubs.
pub const RESCHEDULE_VECTOR: u8 = FIRST_DEVICE + DEVICES as u8;
const _: () = assert!(
    RESCHEDULE_VECTOR == 64,
    "the device stubs' list ends with 64"
);

static OWNERS: [AtomicU32; DEVICES] = [const { AtomicU32::new(0) }; DEVICES];
static PENDING: [AtomicBool; DEVICES] = [const { AtomicBool::new(false) }; DEVICES];

pub fn claim(owner: u32) -> Option<u8> {
    let slot = OWNERS.iter().position(|slot| {
        slot.compare_exchange(0, owner, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    })?;
    Some(FIRST_DEVICE.saturating_add(slot as u8))
}

/// Gives back `vector`, claimed for an interrupt that could not be set up,
/// so that it can be claimed again. No line was routed and no message given
/// out for it; a remapping entry a failed submission left behind names only
/// the device whose setup failed, which at most wakes the next owner.
pub fn unclaim(vector: u8) {
    let slot = usize::from(vector.wrapping_sub(FIRST_DEVICE));
    if let (Some(pending), Some(owner)) = (PENDING.get(slot), OWNERS.get(slot)) {
        pending.store(false, Ordering::Release);
        owner.store(0, Ordering::Release);
    }
}

/// Whether device interrupt `vector` arrived since the last call, clearing it.
pub fn take(vector: u32) -> bool {
    PENDING
        .get(vector.wrapping_sub(u32::from(FIRST_DEVICE)) as usize)
        .is_some_and(|pending| pending.swap(false, Ordering::AcqRel))
}

/// Wipes the stack the interrupt's handler used, where it kept registers of
/// the program it interrupted, which may hold parts of a key. The stub wipes
/// those it pushed itself.
extern "sysv64" fn wipe_handler_stack() {
    adkos_kernel::wipe_stack::<{ 512 * crate::STACK_SCALE }>();
}

extern "sysv64" fn device(vector: u32) {
    if vector == u32::from(RESCHEDULE_VECTOR) {
        super::apic::end_of_interrupt();
        crate::scheduler::run_if_idle();
        return;
    }
    let slot = vector.wrapping_sub(u32::from(FIRST_DEVICE)) as usize;
    if let (Some(pending), Some(owner)) = (PENDING.get(slot), OWNERS.get(slot)) {
        pending.store(true, Ordering::Release);
        super::apic::end_of_interrupt();
        let owner = owner.load(Ordering::Acquire);
        if owner != 0 {
            crate::scheduler::wake(owner);
            crate::scheduler::kick_halted();
            crate::scheduler::run_if_idle();
        }
    } else {
        super::apic::end_of_interrupt();
    }
}

#[unsafe(link_section = ".bss.user_entry")]
static TABLE: [[AtomicU64; 2]; 256] = [const { [const { AtomicU64::new(0) }; 2] }; 256];

const fn gate(handler: u64, stack: u8, kind: u64) -> [u64; 2] {
    [
        (handler & 0xffff)
            | (KERNEL_CODE as u64) << 16
            | (stack as u64) << 32
            | kind << 40
            | ((handler >> 16) & 0xffff) << 48,
        handler >> 32,
    ]
}

pub fn load() {
    let stubs = (&raw const adkos_exception_stubs).addr() as u64;
    for (index, vector) in (0..=u8::MAX).take(EXCEPTIONS).enumerate() {
        set(
            vector,
            gate(stub(stubs, index), FAULT_STACK, INTERRUPT_GATE),
        );
    }
    let timer = (&raw const adkos_timer_stub).addr() as u64;
    set(TIMER_VECTOR, gate(timer, 0, INTERRUPT_GATE));
    let spurious = (&raw const adkos_spurious_stub).addr() as u64;
    set(SPURIOUS_VECTOR, gate(spurious, 0, INTERRUPT_GATE));
    let devices = (&raw const adkos_device_stubs).addr() as u64;
    for (slot, vector) in (FIRST_DEVICE..=RESCHEDULE_VECTOR).enumerate() {
        set(vector, gate(stub(devices, slot), 0, INTERRUPT_GATE));
    }
    install();
}

/// Lets programs call the kernel by interrupt too, so that test mode times
/// both entries in one boot.
pub fn open_interrupt_calls() {
    let stub = (&raw const super::user::adkos_interrupt_call_stub).addr() as u64;
    set(SYSCALL_VECTOR, gate(stub, 0, USER_GATE));
}

/// Writes the gate of `vector`, which every vector fits. Only `load` and
/// `open_interrupt_calls` write the table, before any CPU turns interrupts on.
fn set(vector: u8, gate: [u64; 2]) {
    if let Some(entry) = TABLE.get(usize::from(vector)) {
        for (word, value) in entry.iter().zip(gate) {
            word.store(value, Ordering::Relaxed);
        }
    }
}

/// The address of stub `index` in the run of stubs at `first`.
const fn stub(first: u64, index: usize) -> u64 {
    first.saturating_add((index as u64).saturating_mul(STUB_SIZE))
}

pub fn install() {
    use_table(&TABLE);
}

/// Raises an exception with no table of handlers, nor one for the faults that
/// follow: the CPU shuts down, and the machine restarts.
pub fn triple_fault() -> ! {
    use_table(&[]);
    super::inject(Fault::NullDereference)
}

/// Loads `table`, whose gates only [`set`] writes; without gates no exception has a handler.
fn use_table(table: &'static [[AtomicU64; 2]]) {
    let pointer = Pointer {
        limit: size_of_val(table).saturating_sub(1) as u16,
        base: table.as_ptr().addr() as u64,
    };
    // SAFETY: the table is static, and its gates, if it has any, are fully built before it is loaded.
    unsafe {
        asm!("lidt [{}]", in(reg) &raw const pointer, options(readonly, nostack, preserves_flags));
    }
}

extern "sysv64" fn report(frame: &Frame) -> ! {
    stop::halt_if_another_stops();
    debug_assert!(super::flags_are_clean());
    let name = usize::try_from(frame.vector)
        .ok()
        .and_then(|vector| NAMES.get(vector))
        .unwrap_or(&"unknown");
    let address = (frame.vector == PAGE_FAULT).then(super::fault_address);
    if frame.code_segment & 3 == 3 && frame.vector != MACHINE_CHECK {
        crate::user::kill(Killed {
            cause: cause(frame.vector),
            fault: name,
            code: frame.error_code,
            at: Some(frame.instruction),
            address,
        });
    }
    stop::after(|| {
        let mut serial = Serial::console();
        logged(write!(
            serial,
            "adkos: exception {name} code={:#x}",
            frame.error_code
        ));
        let mut addresses = Addresses;
        logged(write!(
            addresses,
            " rip={:#x} rsp={:#x}",
            frame.instruction, frame.stack
        ));
        if let Some(address) = address {
            logged(write!(addresses, " address={address:#x}"));
        }
        say!(serial);
    })
}
