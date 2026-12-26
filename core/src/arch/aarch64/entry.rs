//! The kernel's first instructions on `AArch64`: a stack, a vector table, then
//! [`crate::start`] with the boot information whose address the loader put in `x0`.
//!
//! Attack: none, drives the processor state it set up itself

use adkos_bootinfo::BootInfo;

const STACK_SIZE: usize = 64 * 1024;

#[repr(C, align(16))]
struct Stack([u8; STACK_SIZE]);

#[unsafe(link_section = ".stack")]
static mut BOOT_STACK: Stack = Stack([0; STACK_SIZE]);

// The loader enters at EL1 with the MMU on and interrupts masked (`boot/src/aarch64.rs`).
// Every exception parks the CPU: nothing is handled yet, and an exception
// the kernel cannot report must not run on.
core::arch::global_asm!(
    ".section .text.entry, \"ax\"",
    ".global _start",
    "_start:",
    // The kernel's code uses the floating-point and SIMD registers: let EL1 use them, as UEFI
    // already does, rather than count on it.
    "mov x9, #(3 << 20)",
    "msr cpacr_el1, x9",
    "isb",
    "adrp x9, {stack}",
    "add x9, x9, :lo12:{stack}",
    "add x9, x9, #{size}",
    "mov sp, x9",
    "adrp x9, .Lvectors",
    "add x9, x9, :lo12:.Lvectors",
    "msr vbar_el1, x9",
    "isb",
    "mov x29, xzr",
    "bl {start}",
    "0: wfe",
    "b 0b",
    ".balign 2048",
    ".Lvectors:",
    ".rept 16",
    "msr daifset, #0xf",
    "1: wfe",
    "b 1b",
    ".balign 128",
    ".endr",
    stack = sym BOOT_STACK,
    size = const STACK_SIZE,
    start = sym enter,
);

/// Takes the boot information from the loader's pointer to it.
extern "C" fn enter(boot_info: *const BootInfo) -> ! {
    // SAFETY: the loader puts in `x0` its pointer to the boot information, which it keeps for
    // the kernel, or null (`boot/src/aarch64.rs`, `enter`).
    crate::start(unsafe { boot_info.as_ref() })
}
