//! Attack: none, drives the processor or firmware state it set up itself

use core::arch::global_asm;

use super::Arch;
use super::trampoline::{thread_top_slot, top};
use super::user::{adkos_enter_user, adkos_leave_user};
use crate::arch::Context;

global_asm!(
    ".section .text",
    ".global adkos_switch",
    "adkos_switch:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rdi], rsp",
    "mov rsp, rsi",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
    ".global adkos_thread_start",
    "adkos_thread_start:",
    "mov rdi, r12",
    "call {main}",
    "ud2",
    main = sym crate::scheduler::thread_main,
);

unsafe extern "sysv64" {
    fn adkos_switch(from: *mut u64, to: u64);
    static adkos_thread_start: u8;
}

const SAVED: usize = 6;
const R12: usize = 3;

impl Context for Arch {
    type Frame = [u64; SAVED + 1];

    fn initial_frame(top: u64, argument: u64) -> (Self::Frame, u64) {
        let mut frame = [0; SAVED + 1];
        frame[R12] = argument;
        frame[SAVED] = (&raw const adkos_thread_start).addr() as u64;
        (frame, top.saturating_sub(size_of_val(&frame) as u64))
    }

    unsafe fn switch(from: *mut u64, to: u64) {
        // SAFETY: the caller guarantees that `from` is writable and `to` was saved by a switch or built by `initial_frame`.
        unsafe { adkos_switch(from, to) }
    }

    unsafe fn enter_user(saved: *mut u64, entry: u64, stack: u64, argument: u64) {
        let slot = thread_top_slot(super::cpu());
        // SAFETY: the caller keeps interrupts disabled, loads the process root and keeps `saved` alive until `leave_user`.
        unsafe { adkos_enter_user(saved, slot, entry, stack, argument) }
    }

    unsafe fn leave_user(saved: u64) -> ! {
        // SAFETY: the caller passes the stack saved by `enter_user` on this thread, which is still live below the user entry.
        unsafe { adkos_leave_user(saved) }
    }

    /// Also points the word 8 bytes below the stack's 16-byte aligned top
    /// at this CPU's header, so that `return_to_user!` leaves through this
    /// CPU's entry stack even if the thread last entered on another one.
    unsafe fn set_kernel_stack(stack_top: u64) {
        if stack_top == 0 {
            return;
        }
        let cpu = super::cpu();
        let header_word = (stack_top & !15).saturating_sub(8) as *mut u64;
        // SAFETY: the caller passes a saved stack top, and `adkos_enter_user` reserved this word below it.
        unsafe {
            thread_top_slot(cpu).write(stack_top);
            header_word.write(top(cpu));
        }
    }
}

/// Enables interrupts; their handlers are installed before any thread runs.
pub(super) fn enable_interrupts() {
    super::restore_interrupts(true);
}
