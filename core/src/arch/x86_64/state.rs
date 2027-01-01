//! The state of a CPU that a program could use, read or be affected by, and
//! what the kernel makes of it. Everything the firmware may leave set, or one
//! process to the next, belongs in this list:
//!
//! - **Set whole on every CPU at boot**, never from what it held: [`STATE`],
//!   and the descriptor tables and segments, in [`super::gdt::load`] and
//!   [`super::interrupts::load`].
//! - **Changed with the process**: the page tables and the segment registers,
//!   in [`super::user::set_root`]; the general registers and flags, on every
//!   entry and exit, in [`super::user`] and [`super::interrupts`]; the branch
//!   predictors and buffers, in [`mod@super::speculation`].
//! - **Off, so neither saved nor cleared**: x87, MMX, SSE, AVX, protection
//!   keys, the instructions that write the segment bases, `rdpmc`,
//!   `sysenter` and breakpoints. Their other registers are out of reach.
//! - **Left as it was**: the memory types (MTRR), which describe the machine;
//!   the time stamp counter and AMD's frequency counters, which a program can
//!   read, a row of Known debt; and `IA32_DEBUGCTL` and
//!   `IA32_UMWAIT_CONTROL`, which only change how a program's own trap flag
//!   and waits behave.
//!
//! Attack: none, writes constants to registers and reads them back

use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicU32, Ordering};

use super::{
    CR4_MCE, CR4_PAE, CR4_SMAP, CR4_SMEP, CR4_UMIP, EFER, NO_EXECUTE_ENABLE, PAGE_ATTRIBUTE_TABLE,
    PAGE_ATTRIBUTES, WRITE_PROTECT, read_msr, speculation, user, write_msr,
};

/// EFER.LME and EFER.LMA, which 64-bit code needs.
const LONG_MODE_ACTIVE: u64 = 1 << 8 | 1 << 10;
/// EFER.SCE: programs call the kernel with `syscall`.
const SYSTEM_CALLS: u64 = 1;
/// CR0.EM: x87, MMX and SSE instructions fault, since no register state
/// of them is saved or cleared between processes.
const EMULATE_FLOATING_POINT: u64 = 1 << 2;
/// All of CR0: paging, its write protection and protected mode, CR0.NE (x87
/// errors as exceptions), CR0.ET, which is always set, and no FPU.
const CR0_KERNEL: u64 = 1 << 31 | WRITE_PROTECT | 1 << 5 | 1 << 4 | EMULATE_FLOATING_POINT | 1;
/// DR7 with every breakpoint off.
const NO_BREAKPOINTS: u64 = 1 << 10;
/// The code segment `sysenter` loads; 0 makes it fault.
const SYSENTER_SEGMENT: u32 = 0x174;
/// `IA32_STAR`, the segments that `syscall` and `sysretq` load.
const CALL_SEGMENTS: u32 = 0xc000_0081;
/// `IA32_LSTAR`, where `syscall` enters the kernel.
const CALL_ENTRY: u32 = 0xc000_0082;
/// `IA32_CSTAR`, where a `syscall` of 32-bit code would enter it on AMD CPUs;
/// no segment holds such code.
const CALL_ENTRY_32: u32 = 0xc000_0083;
/// `IA32_FMASK`, the flags that `syscall` clears.
const CALL_FLAGS: u32 = 0xc000_0084;
const FS_BASE: u32 = 0xc000_0100;
const GS_BASE: u32 = 0xc000_0101;
/// What `rdtscp`, beside the counter, and `rdpid` give a program.
const COUNTER_AUXILIARY: u32 = 0xc000_0103;
const EXTENDED: u32 = 0x8000_0000;

#[derive(Clone, Copy)]
pub(super) enum Register {
    Cr0,
    Cr4,
    Dr7,
    Msr(u32),
}

/// A register that the kernel sets whole on every CPU.
struct State {
    name: &'static str,
    register: Register,
    /// What it holds from then on, or `None` if this CPU lacks it.
    value: fn() -> Option<u64>,
    /// Harmless bits that the images of the boot scenarios turn over first,
    /// so that they show the kernel sets it.
    other: u64,
}

/// CR4 comes before CR0: it drops what needs the write protection of CR0.
/// Where and how `syscall` enters comes before EFER, which opens it.
static STATE: [State; 14] = [
    State {
        name: "cr4",
        register: Register::Cr4,
        value: || Some(control_4()),
        other: 1 << 3,
    },
    State {
        name: "cr0",
        register: Register::Cr0,
        value: || Some(CR0_KERNEL),
        other: 1 << 18,
    },
    State {
        name: "dr7",
        register: Register::Dr7,
        value: || Some(NO_BREAKPOINTS),
        other: 0b11 << 8,
    },
    State {
        name: "call-segments",
        register: Register::Msr(CALL_SEGMENTS),
        value: || Some(user::CALL_SEGMENTS),
        other: 1 << 40,
    },
    State {
        name: "call-entry",
        register: Register::Msr(CALL_ENTRY),
        value: || Some(user::syscall_entry()),
        other: 1,
    },
    State {
        name: "call-entry-32",
        register: Register::Msr(CALL_ENTRY_32),
        value: || Some(user::syscall_entry()),
        other: 1,
    },
    State {
        name: "call-flags",
        register: Register::Msr(CALL_FLAGS),
        value: || Some(user::CLEARED_FLAGS),
        other: 1,
    },
    State {
        name: "efer",
        register: Register::Msr(EFER),
        value: || {
            let kept = LONG_MODE_ACTIVE | NO_EXECUTE_ENABLE | SYSTEM_CALLS;
            Some(kept | speculation::extended_features())
        },
        other: SYSTEM_CALLS,
    },
    State {
        name: "sysenter",
        register: Register::Msr(SYSENTER_SEGMENT),
        value: || Some(0),
        other: super::gdt::KERNEL_CODE as u64,
    },
    State {
        name: "page-attributes",
        register: Register::Msr(PAGE_ATTRIBUTE_TABLE),
        value: || Some(PAGE_ATTRIBUTES),
        other: 0b110 << 32,
    },
    State {
        name: "speculation-control",
        register: Register::Msr(speculation::SPEC_CTRL),
        value: speculation::control,
        other: 1,
    },
    State {
        name: "fs-base",
        register: Register::Msr(FS_BASE),
        value: || Some(0),
        other: 1 << 12,
    },
    State {
        name: "gs-base",
        register: Register::Msr(GS_BASE),
        value: || Some(0),
        other: 1 << 12,
    },
    State {
        name: "counter-auxiliary",
        register: Register::Msr(COUNTER_AUXILIARY),
        value: || has_counter_auxiliary().then_some(0),
        other: 1,
    },
];

/// The entries of [`STATE`] that did not hold their value on some CPU.
static LEFT: AtomicU32 = AtomicU32::new(0);

/// Sets all of [`STATE`] on this CPU, whatever it held, and reads it back.
pub(super) fn set() {
    for (index, state) in STATE.iter().enumerate() {
        let Some(value) = (state.value)() else {
            continue;
        };
        let mut kept = true;
        if cfg!(feature = "scenarios") {
            state.register.write(value ^ state.other);
            kept = state.register.read() != value;
        }
        state.register.write(value);
        if !kept || state.register.read() != value {
            LEFT.fetch_or(1 << index, Ordering::Relaxed);
        }
    }
}

/// The registers that some CPU did not keep as [`set`] left them.
pub fn state_left() -> impl Iterator<Item = &'static str> {
    let left = LEFT.load(Ordering::Relaxed);
    STATE
        .iter()
        .enumerate()
        .filter(move |(index, _)| left & 1 << index != 0)
        .map(|(_, state)| state.name)
}

fn control_4() -> u64 {
    let leaf = __cpuid_count(7, 0);
    let has_leaf = __cpuid(0).eax >= 7;
    [
        (has_leaf && leaf.ebx & 1 << 7 != 0, CR4_SMEP),
        (has_leaf && leaf.ebx & 1 << 20 != 0, CR4_SMAP),
        (has_leaf && leaf.ecx & 1 << 2 != 0, CR4_UMIP),
        (__cpuid(1).edx & 1 << 7 != 0, CR4_MCE),
    ]
    .iter()
    .filter(|(has, _)| *has)
    .fold(CR4_PAE, |flags, (_, flag)| flags | flag)
}

/// Whether this CPU has `rdpid` or `rdtscp`.
fn has_counter_auxiliary() -> bool {
    (__cpuid(0).eax >= 7 && __cpuid_count(7, 0).ecx & 1 << 22 != 0)
        || __cpuid(EXTENDED).eax > EXTENDED && __cpuid(EXTENDED + 1).edx & 1 << 27 != 0
}

impl Register {
    pub(super) fn read(self) -> u64 {
        let value: u64;
        // SAFETY: reading a control or debug register has no side effects.
        unsafe {
            match self {
                Self::Cr0 => {
                    asm!("mov {}, cr0", out(reg) value, options(nomem, nostack, preserves_flags));
                }
                Self::Cr4 => {
                    asm!("mov {}, cr4", out(reg) value, options(nomem, nostack, preserves_flags));
                }
                Self::Dr7 => {
                    asm!("mov {}, dr7", out(reg) value, options(nomem, nostack, preserves_flags));
                }
                Self::Msr(msr) => value = read_msr(msr),
            }
        }
        value
    }

    /// Only [`set`] calls this, with the values of [`STATE`].
    fn write(self, value: u64) {
        // SAFETY: every value in `STATE` keeps paging, its write protection and 64-bit mode on, asks only for features that the CPU reports or always has, and arms no breakpoint; the kernel never touches user pages through user addresses, the loader refuses 5-level paging, which could not be turned off here, no firmware hands over a CPU that still runs virtual machines, and the kernel is built without x87, MMX or SSE code and uses no global page, no PCID and none of the other features of CR4.
        unsafe {
            match self {
                Self::Cr0 => {
                    asm!("mov cr0, {}", in(reg) value, options(nomem, nostack, preserves_flags));
                }
                Self::Cr4 => {
                    asm!("mov cr4, {}", in(reg) value, options(nomem, nostack, preserves_flags));
                }
                Self::Dr7 => {
                    asm!("mov dr7, {}", in(reg) value, options(nomem, nostack, preserves_flags));
                }
                Self::Msr(msr) => write_msr(msr, value),
            }
        }
    }
}
