//! The `x86_64` system call instruction, and the faults the `fault` test
//! program raises on purpose.
//!
//! Attack: none, the system call instruction, with the kernel's numbers

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

use super::Fault;

/// The architecture's name, as a report gives it.
pub const NAME: &str = "x86_64";

/// Makes every write to `_bytes` before it reach the device before any
/// later write, a doorbell included. DMA is cache coherent on `x86_64` and
/// stores leave the CPU in order, also to device registers, so only the
/// compiler has to keep them so.
pub(crate) fn hand_to_device(_bytes: *const [u8]) {
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
}

/// Makes every read of `_bytes` after it happen after the reads before it,
/// of which one said that the device is done. Loads happen in order on
/// `x86_64`, so only the compiler has to keep them so.
pub(crate) fn take_from_device(_bytes: *const [u8]) {
    core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
}

/// Whether calls enter by interrupt 0x80, as before `syscall`.
static BY_INTERRUPT: AtomicBool = AtomicBool::new(false);

/// Makes this program's calls enter by interrupt from now on, or no longer.
/// Only a kernel in test mode takes them, to time both entries in one boot.
pub fn call_by_interrupt(on: bool) {
    BY_INTERRUPT.store(on, Ordering::Relaxed);
}

/// Enters the kernel with system call `number` and its four arguments.
pub(crate) fn enter(number: u64, [first, second, third, fourth]: [u64; 4]) -> u64 {
    let result;
    let by_interrupt = BY_INTERRUPT.load(Ordering::Relaxed);
    // SAFETY: the kernel checks every argument and only touches memory of this process that it validated first.
    unsafe {
        if by_interrupt {
            asm!("int 0x80", inlateout("rax") number => result, in("rdi") first, in("rsi") second, in("rdx") third, in("r10") fourth, options(nostack));
        } else {
            asm!("syscall", inlateout("rax") number => result, in("rdi") first, in("rsi") second, in("rdx") third, in("r10") fourth, out("rcx") _, out("r11") _, options(nostack));
        }
    }
    result
}

/// Raises `kind` on purpose, which kills this process, except
/// [`Fault::Segments`], which returns unless it finds a selector.
pub fn fault(kind: Fault) {
    // SAFETY: each case but `Segments` faults in user mode on purpose: a read of the kernel half, the privileged `cli` with the alignment and direction flags set, which the kernel must not take over, `rdpmc` while CR4.PCE is clear (as the kernel keeps it), a write to this process's own read-only code, an SSE or x87 instruction while the kernel keeps them off or `sysenter`, which it keeps off too, all of which fault before they change any register, an interrupt no program may raise, or a system call that does not exist made with the trap flag set. `Segments` loads the data selector that `ss` holds where 64-bit code ignores it or nothing uses it, and faults only if it finds a selector there. The kernel kills a process that faults instead of running it.
    unsafe {
        match kind {
            Fault::ReadKernel => asm!(
                "mov {0}, 0xffff800000000000",
                "mov {0}, qword ptr [{0}]",
                out(reg) _,
                options(nostack, readonly),
            ),
            Fault::Privileged => {
                asm!(
                    "pushfq",
                    "or qword ptr [rsp], {alignment_and_direction}",
                    "popfq",
                    "cli",
                    "cld",
                    alignment_and_direction = const 0x40400,
                );
            }
            Fault::ReadCounter => {
                asm!("rdpmc", in("ecx") 0, out("eax") _, out("edx") _, options(nomem, nostack));
            }
            Fault::WriteCode => {
                asm!("lea {0}, [rip]", "mov byte ptr [{0}], 0", out(reg) _, options(nostack));
            }
            Fault::Vector => asm!("xorps xmm0, xmm0", options(nomem, nostack)),
            Fault::FloatingPoint => asm!("fninit", options(nomem, nostack)),
            Fault::Segments => asm!(
                "mov {found:e}, ds",
                "mov {other:e}, es",
                "or {found:e}, {other:e}",
                "mov {other:e}, fs",
                "or {found:e}, {other:e}",
                "mov {other:e}, gs",
                "or {found:e}, {other:e}",
                "jz 2f",
                "ud2",
                "2:",
                "mov {other:e}, ss",
                "mov ds, {other:x}",
                "mov es, {other:x}",
                "mov fs, {other:x}",
                "mov gs, {other:x}",
                found = out(reg) _,
                other = out(reg) _,
                options(nomem, nostack),
            ),
            Fault::OldEntry => asm!("int 0x80", options(nomem, nostack)),
            Fault::Sysenter => asm!("sysenter", options(nomem, nostack)),
            Fault::SteppedCall => asm!(
                "pushfq",
                "or qword ptr [rsp], 0x100",
                "popfq",
                "syscall",
                inout("rax") u64::MAX => _,
                out("rcx") _,
                out("r11") _,
            ),
        }
    }
}

/// The CPU's time stamp counter, which counts at a constant rate on the
/// CPUs whose report says `invariant-tsc`.
#[must_use]
pub fn cycles() -> Option<u64> {
    // SAFETY: RDTSC has no side effects, and the kernel leaves it allowed in user mode.
    Some(unsafe { core::arch::x86_64::_rdtsc() })
}
