//! The `x86_64` system call instruction, and the faults the `fault` test
//! program raises on purpose.
//!
//! Attack: none, the system call instruction, with the kernel's numbers

use core::arch::asm;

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
        asm!("int 0x80", inlateout("rax") number => result, in("rdi") first, in("rsi") second, in("rdx") third, in("r10") fourth, options(nostack));
    }
    result
}

/// Reads the first byte of the kernel half, which kills this process.
#[must_use]
pub fn read_kernel() -> u64 {
    let value;
    // SAFETY: the read targets kernel memory on purpose; the kernel kills this process instead.
    unsafe {
        asm!(
            "mov {value}, 0xffff800000000000",
            "mov {value}, qword ptr [{value}]",
            value = out(reg) value,
            options(nostack, readonly),
        );
    }
    value
}

/// Runs a privileged instruction, which kills this process.
pub fn privileged() {
    // SAFETY: `cli` is privileged; the kernel kills this process instead of running it.
    unsafe { asm!("cli", options(nomem, nostack)) };
}

/// Reads the first performance counter, which kills this process: the
/// kernel keeps counters and energy readings out of reach of programs.
pub fn read_counter() {
    // SAFETY: `rdpmc` faults in user mode while CR4.PCE is clear, as the kernel keeps it; the kernel kills this process instead.
    unsafe { asm!("rdpmc", in("ecx") 0, out("eax") _, out("edx") _, options(nomem, nostack)) };
}

/// Writes to this process's own code, which kills it.
pub fn write_code() {
    // SAFETY: the write targets this process's own read-only code on purpose; the kernel kills it instead.
    unsafe { asm!("lea {0}, [rip]", "mov byte ptr [{0}], 0", out(reg) _, options(nostack)) };
}

/// The CPU's time stamp counter, which counts at a constant rate on the
/// CPUs whose report says `invariant-tsc`.
#[must_use]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same function gives None on architectures without a counter"
)]
pub fn cycles() -> Option<u64> {
    // SAFETY: RDTSC has no side effects, and the kernel leaves it allowed in user mode.
    Some(unsafe { core::arch::x86_64::_rdtsc() })
}
