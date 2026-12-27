//! The `x86_64` system call instruction, and the faults the `fault` test
//! program raises on purpose.
//!
//! Attack: none, the system call instruction, with the kernel's numbers

use core::arch::asm;

use super::Fault;

/// The architecture's name, as a report gives it.
pub const NAME: &str = "x86_64";

/// Orders a driver's memory accesses against its device's DMA: every write
/// before it reaches memory before the device can see a later doorbell or
/// descriptor, and every read after it sees what the device wrote before
/// the status the driver just read. On `x86_64` DMA is cache coherent, so a
/// full fence is enough; another architecture puts its own DMA barrier here.
pub fn barrier() {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Enters the kernel with system call `number` and its four arguments.
pub(crate) fn enter(number: u64, [first, second, third, fourth]: [u64; 4]) -> u64 {
    let result;
    // SAFETY: the kernel checks every argument and only touches memory of this process that it validated first.
    unsafe {
        asm!("syscall", inlateout("rax") number => result, in("rdi") first, in("rsi") second, in("rdx") third, in("r10") fourth, out("rcx") _, out("r11") _, options(nostack));
    }
    result
}

/// Raises `kind` on purpose, which kills this process.
pub fn fault(kind: Fault) {
    // SAFETY: each case faults in user mode on purpose: a read of the kernel half, the privileged `cli` with the alignment and direction flags set, which the kernel must not take over, `rdpmc` while CR4.PCE is clear (as the kernel keeps it), a write to this process's own read-only code, an SSE or x87 instruction while the kernel keeps them off, which faults before it changes any register, an interrupt no program may raise, or a system call that does not exist made with the trap flag set. The kernel kills this process instead of running it.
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
            Fault::OldEntry => asm!("int 0x80", options(nomem, nostack)),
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
