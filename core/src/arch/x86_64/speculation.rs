//! Attack: none, drives the processor or firmware state it set up itself

use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use adkos_bytes::le;
use adkos_kernel::speculation::{
    BranchHistory, BranchRestriction, Buffers, CpuReport, Exposure, Mitigations, PredictorBarrier,
    ReturnPredictions, TSA_FAMILY,
};
use adkos_report::Spread;
use adkos_report::records::Switches;

use super::gdt::KERNEL_DATA;
use super::{AMD_VENDOR, EFER, HYPERVISOR, INTEL_VENDOR, MAX_CPUS, read_msr, write_msr};

pub(super) const SPEC_CTRL: u32 = 0x48;
const PRED_CMD: u32 = 0x49;
const ARCH_CAPABILITIES: u32 = 0x10a;
const PRED_CMD_IBPB: u64 = 1;
const EFER_AUTOMATIC_IBRS: u64 = 1 << 21;
const EXTENDED: u32 = 0x8000_0000;
const DE_CFG: u32 = 0xc001_1029;
const DE_CFG_LFENCE_SERIALIZE: u64 = 1 << 1;
/// The hypervisor's CPUID leaf, and the signature of QEMU's emulator in it.
const HYPERVISOR_LEAF: u32 = 0x4000_0000;
const TCG_SIGNATURE: [u32; 3] = [le::u32(*b"TCGT"), le::u32(*b"CGTC"), le::u32(*b"GTCG")];
/// The AMD microcode patch level, present on every AMD CPU of `TSA_FAMILY`.
const PATCH_LEVEL: u32 = 0x8b;
/// Bits of `ENTRY_WORK`, written as literals in `entry_barrier!` and
/// `exit_barrier!`.
const ENTRY_IBPB: u8 = 1;
const ENTRY_CLEAR_HISTORY: u8 = 2;
const ENTRY_IBRS: u8 = 4;

/// When the interrupt frame at `rsp` returns to user mode, writes the user
/// value of `IA32_SPEC_CTRL` if IBRS is set on entry, and clears CPU buffers
/// with VERW if the CPU needs it. Keeps every register, leaves none on the
/// stack and changes only the flags, which the return restores. The
/// `global_asm!` that uses it passes `entry`, `user_spec`, `clear` and
/// `selector`.
macro_rules! exit_barrier {
    () => {
        concat!(
            "test byte ptr [rsp + 8], 3\n",
            "jz 9f\n",
            "test byte ptr [rip + {entry}], 4\n",
            "jz 10f\n",
            "push rax\n",
            "push rcx\n",
            "push rdx\n",
            "mov ecx, 0x48\n",
            "mov eax, dword ptr [rip + {user_spec}]\n",
            "mov edx, dword ptr [rip + {user_spec} + 4]\n",
            "wrmsr\n",
            "pop rdx\n",
            "pop rcx\n",
            "pop rax\n",
            "mov qword ptr [rsp - 8], 0\n",
            "mov qword ptr [rsp - 16], 0\n",
            "mov qword ptr [rsp - 24], 0\n",
            "10:\n",
            "cmp byte ptr [rip + {clear}], 0\n",
            "je 9f\n",
            "verw word ptr [rip + {selector}]\n",
            "9:",
        )
    };
}
pub(super) use exit_barrier;

/// Clears the flags a program may have chosen: with its direction flag the
/// kernel's copies would run backwards, and its alignment flag turns SMAP
/// off. It needs a stack.
macro_rules! clear_flags {
    () => {
        "push 2\npopfq\n"
    };
}
pub(super) use clear_flags;

/// Clears the flags. Then, when the interrupt frame whose code segment sits `$cs` bytes
/// above `rsp` came from user mode, runs what `ENTRY_WORK` asks for: the
/// kernel value of `IA32_SPEC_CTRL` before the first indirect branch, IBPB
/// before the first return, and the branch history clear. The LFENCE keeps a
/// mispredicted user mode check from running ahead without them. Keeps every
/// register and changes only the flags. The `global_asm!` that uses it passes
/// `entry` and `kernel_spec`.
macro_rules! entry_barrier {
    ($cs:literal) => {
        concat!(
            super::speculation::clear_flags!(),
            "cmp byte ptr [rip + {entry}], 0\n",
            "je 8f\n",
            "test byte ptr [rsp + ",
            $cs,
            "], 3\n",
            "jz 7f\n",
            super::speculation::barriers!(),
            "\n7:\n",
            "lfence\n",
            "8:",
        )
    };
}
pub(super) use entry_barrier;

/// What `entry_barrier!` runs, without its checks, for an entry that may have
/// landed before those of the one it interrupted: every part of it that
/// `ENTRY_WORK` asks for. It needs a stack and the kernel root, and an LFENCE
/// after it.
macro_rules! barriers {
    () => {
        concat!(
            "push rax\n",
            "push rcx\n",
            "push rdx\n",
            "test byte ptr [rip + {entry}], 4\n",
            "jz 11f\n",
            "mov ecx, 0x48\n",
            "mov eax, dword ptr [rip + {kernel_spec}]\n",
            "mov edx, dword ptr [rip + {kernel_spec} + 4]\n",
            "wrmsr\n",
            "11:\n",
            "test byte ptr [rip + {entry}], 1\n",
            "jz 6f\n",
            "mov ecx, 0x49\n",
            "mov eax, 1\n",
            "xor edx, edx\n",
            "wrmsr\n",
            "6:\n",
            "test byte ptr [rip + {entry}], 2\n",
            "jz 5f\n",
            "call adkos_clear_branch_history\n",
            "5:\n",
            "pop rdx\n",
            "pop rcx\n",
            "pop rax",
        )
    };
}
pub(super) use barriers;

/// Read by `entry_barrier!` and `exit_barrier!`: `ENTRY_IBPB`,
/// `ENTRY_CLEAR_HISTORY` and `ENTRY_IBRS`. The
/// history clear, `adkos_clear_branch_history`, is Intel's sequence against
/// branch history injection: twelve rounds of seven taken branches between
/// calls 64 bytes apart, ended by the LFENCE of `entry_barrier!`. It is the
/// long form Alder Lake and later need, since a hypervisor may hide their
/// `BHI_CTRL`; older CPUs need only five rounds of five. It clobbers `rax`
/// and `rcx`.
#[unsafe(link_section = ".data.user_entry")]
pub(super) static ENTRY_WORK: AtomicU8 = AtomicU8::new(0);

global_asm!(
    ".section .text",
    ".p2align 6",
    ".global adkos_clear_branch_history",
    "adkos_clear_branch_history:",
    "mov ecx, 12",
    "call 1f",
    "ret",
    ".p2align 6, 0xcc",
    "1:",
    "call 2f",
    "ret",
    ".p2align 6, 0xcc",
    "2:",
    "mov eax, 7",
    "3:",
    "jmp 4f",
    "nop",
    "4:",
    "sub eax, 1",
    "jnz 3b",
    "sub ecx, 1",
    "jnz 1b",
    "ret",
);

/// `IA32_SPEC_CTRL` while the kernel runs.
pub(super) static KERNEL_SPEC_CTRL: AtomicU64 = AtomicU64::new(0);
/// `IA32_SPEC_CTRL` while user code runs.
#[unsafe(link_section = ".data.user_entry")]
pub(super) static USER_SPEC_CTRL: AtomicU64 = AtomicU64::new(0);

/// Read by `exit_barrier!`.
#[unsafe(link_section = ".data.user_entry")]
pub(super) static CLEAR_BUFFERS: AtomicBool = AtomicBool::new(false);
/// The VERW operand: any valid, writable data selector.
#[unsafe(link_section = ".data.user_entry")]
pub(super) static DATA_SELECTOR: u16 = KERNEL_DATA;

static BRANCH_RESTRICTION: AtomicU8 = AtomicU8::new(0);
static BRANCH_HISTORY: AtomicU8 = AtomicU8::new(0);
static PREDICTOR_BARRIER: AtomicBool = AtomicBool::new(false);
static SERIALIZE_LFENCE: AtomicBool = AtomicBool::new(false);
/// Whether user code can steer the kernel's returns: 0 no, 1 IBPB on entry
/// prevents it, 2 yes.
static RETURNS: AtomicU8 = AtomicU8::new(0);

/// Decides on the boot processor what every CPU applies, so all of them agree.
pub(super) fn detect() {
    let mitigations = Mitigations::for_cpu(report());
    let restriction = match mitigations.branch_restriction {
        BranchRestriction::Missing => 0,
        BranchRestriction::Enhanced => 1,
        BranchRestriction::Automatic => 2,
        BranchRestriction::OnEntry => 3,
    };
    BRANCH_RESTRICTION.store(restriction, Ordering::Relaxed);
    let history = match mitigations.branch_history {
        BranchHistory::Unaffected => 0,
        BranchHistory::Disabled => 1,
        BranchHistory::Cleared => 2,
    };
    BRANCH_HISTORY.store(history, Ordering::Relaxed);
    KERNEL_SPEC_CTRL.store(mitigations.spec_ctrl(), Ordering::Relaxed);
    USER_SPEC_CTRL.store(mitigations.user_spec_ctrl(), Ordering::Relaxed);
    PREDICTOR_BARRIER.store(
        mitigations.predictor_barrier != PredictorBarrier::Missing,
        Ordering::Relaxed,
    );
    CLEAR_BUFFERS.store(mitigations.buffers == Buffers::Cleared, Ordering::Relaxed);
    let serializing = !mitigations.serialize_lfence || serialize_lfence();
    SERIALIZE_LFENCE.store(
        mitigations.serialize_lfence && serializing,
        Ordering::Relaxed,
    );
    let ibpb = mitigations.predictor_barrier == PredictorBarrier::OnSwitchAndEntry && serializing;
    let clear_history = mitigations.branch_history == BranchHistory::Cleared;
    let mut work = 0;
    if ibpb {
        work |= ENTRY_IBPB;
    }
    if clear_history {
        work |= ENTRY_CLEAR_HISTORY;
    }
    if mitigations.branch_restriction == BranchRestriction::OnEntry {
        work |= ENTRY_IBRS;
    }
    ENTRY_WORK.store(work, Ordering::Relaxed);
    if mitigations.isolate_page_tables {
        super::isolation::enable();
    }
    let returns = match mitigations.return_predictions {
        ReturnPredictions::Unaffected => 0,
        ReturnPredictions::ClearedOnEntry if ibpb => 1,
        _ => 2,
    };
    RETURNS.store(returns, Ordering::Relaxed);
}

/// What user code could still use to read the kernel on this machine, if
/// anything; the kernel must then run no user code.
pub fn left_open() -> Option<Exposure> {
    let report = report();
    let entry_ibpb = ENTRY_WORK.load(Ordering::Relaxed) & ENTRY_IBPB != 0;
    if report.emulated {
        None
    } else {
        Mitigations::for_cpu(report).left_open(entry_ibpb)
    }
}

/// Makes LFENCE dispatch serializing and says whether the CPU kept the bit.
/// Without it a mispredicted check could skip the entry barrier, so a CPU
/// that keeps the bit clear gets no entry IBPB.
fn serialize_lfence() -> bool {
    let value = read_msr(DE_CFG);
    if value & DE_CFG_LFENCE_SERIALIZE == 0 {
        write_msr(DE_CFG, value | DE_CFG_LFENCE_SERIALIZE);
    }
    read_msr(DE_CFG) & DE_CFG_LFENCE_SERIALIZE != 0
}

fn report() -> CpuReport {
    let leaf_0 = __cpuid(0);
    let basic = leaf_0.eax;
    let extended = __cpuid(EXTENDED).eax;
    let leaf_1 = __cpuid(1);
    let leaf_7 = (basic >= 7).then(|| __cpuid_count(7, 0));
    let mut report = CpuReport {
        intel: leaf_0.ebx == INTEL_VENDOR,
        leaf_1_eax: leaf_1.eax,
        leaf_7_edx: leaf_7.map_or(0, |leaf| leaf.edx),
        leaf_7_2_edx: leaf_7
            .filter(|leaf| leaf.eax >= 2)
            .map_or(0, |_| __cpuid_count(7, 2).edx),
        extended_8_ebx: if extended >= EXTENDED + 8 {
            __cpuid(EXTENDED + 8).ebx
        } else {
            0
        },
        extended_21_eax: if extended >= EXTENDED + 0x21 {
            __cpuid(EXTENDED + 0x21).eax
        } else {
            0
        },
        capabilities: 0,
        microcode: 0,
        emulated: false,
    };
    let bare_metal = leaf_1.ecx & HYPERVISOR == 0;
    if !bare_metal {
        let leaf = __cpuid(HYPERVISOR_LEAF);
        report.emulated = [leaf.ebx, leaf.ecx, leaf.edx] == TCG_SIGNATURE;
    }
    if leaf_0.ebx == AMD_VENDOR && report.family() == TSA_FAMILY && bare_metal {
        report.microcode = read_msr(PATCH_LEVEL) as u32;
    }
    if report.has_capabilities() {
        report.capabilities = read_msr(ARCH_CAPABILITIES);
    }
    report
}

/// The bits of EFER that `detect` chose.
pub(super) fn extended_features() -> u64 {
    if BRANCH_RESTRICTION.load(Ordering::Relaxed) == 2 {
        EFER_AUTOMATIC_IBRS
    } else {
        0
    }
}

/// What `detect` chose for `IA32_SPEC_CTRL`, zero included, unless this CPU
/// lacks it.
pub(super) fn control() -> Option<u64> {
    const INTEL_IBRS: u32 = 1 << 26;
    const AMD_IBRS_STIBP_OR_SSBD: u32 = 1 << 14 | 1 << 15 | 1 << 24;
    let chosen = KERNEL_SPEC_CTRL.load(Ordering::Relaxed);
    let report = report();
    (chosen != 0
        || report.leaf_7_edx & INTEL_IBRS != 0
        || report.extended_8_ebx & AMD_IBRS_STIBP_OR_SSBD != 0)
        .then_some(chosen)
}

/// Makes LFENCE serializing on this CPU if `detect` chose it. False if the
/// CPU cannot, since the entry barrier relies on it, so it must not run user
/// code.
#[must_use]
pub(super) fn apply() -> bool {
    !SERIALIZE_LFENCE.load(Ordering::Relaxed) || serialize_lfence()
}

/// Keeps branch predictions made by one address space from steering the next:
/// IBPB, then 32 calls whose returns are never taken, since not every CPU
/// clears return predictions on IBPB. Called with interrupts disabled, right
/// after another address space is loaded. False on a CPU without IBPB.
pub(super) fn barrier() -> bool {
    if !PREDICTOR_BARRIER.load(Ordering::Relaxed) {
        return false;
    }
    write_msr(PRED_CMD, PRED_CMD_IBPB);
    // SAFETY: the calls push 256 bytes below the stack pointer, which the final add removes, and no return address is used.
    unsafe {
        asm!(
            "mov {count:e}, 32",
            "2:",
            "call 3f",
            "int3",
            "3:",
            "dec {count:e}",
            "jnz 2b",
            "add rsp, 256",
            "lfence",
            count = out(reg) _,
        );
    }
    true
}

/// What each CPU noted at its switches to a program's memory.
struct Noted {
    switches: AtomicU64,
    cleared: AtomicU64,
    /// Whether a protection register once read back changed.
    changed: AtomicBool,
}

static NOTED: [Noted; MAX_CPUS] = [const {
    Noted {
        switches: AtomicU64::new(0),
        cleared: AtomicU64::new(0),
        changed: AtomicBool::new(false),
    }
}; MAX_CPUS];

/// A CPU reads its protection registers back at one in this many switches,
/// so that reading them does not weigh on what test mode times.
const SWITCHES_PER_CHECK: u64 = 16;

/// Notes, in a `selftest` boot, a switch of this CPU to a program's memory
/// and whether [`barrier`] ran IBPB, that first: [`switches`] reads them the
/// other way around, so it never misses an IBPB of a switch it counted.
/// Called with interrupts disabled.
pub(super) fn note_switch(cleared: bool) {
    if !crate::heap::COUNTING.load(Ordering::Relaxed) {
        return;
    }
    let Some(noted) = NOTED.get(super::cpu()) else {
        return;
    };
    noted
        .cleared
        .fetch_add(u64::from(cleared), Ordering::Relaxed);
    let before = noted.switches.fetch_add(1, Ordering::Release);
    if before % SWITCHES_PER_CHECK == 0 && !registers_kept() {
        noted.changed.store(true, Ordering::Relaxed);
    }
}

/// Whether the mitigations that `detect` turned on in registers still are.
fn registers_kept() -> bool {
    let spec_ctrl = KERNEL_SPEC_CTRL.load(Ordering::Relaxed);
    let automatic = BRANCH_RESTRICTION.load(Ordering::Relaxed) == 2;
    (spec_ctrl == 0 || read_msr(SPEC_CTRL) == spec_ctrl)
        && (!automatic || read_msr(EFER) & EFER_AUTOMATIC_IBRS != 0)
}

/// What the CPUs noted so far, for test mode's report.
pub fn switches() -> Switches {
    let total = |count: fn(&Noted) -> &AtomicU64| {
        NOTED
            .iter()
            .map(|noted| count(noted).load(Ordering::Acquire))
            .sum()
    };
    let switched = |noted: &&Noted| noted.switches.load(Ordering::Relaxed) > 0;
    let set = KERNEL_SPEC_CTRL.load(Ordering::Relaxed) != 0
        || BRANCH_RESTRICTION.load(Ordering::Relaxed) == 2;
    let kept = !NOTED
        .iter()
        .any(|noted| noted.changed.load(Ordering::Relaxed));
    Switches {
        cpus: NOTED.iter().filter(switched).count(),
        count: total(|noted| &noted.switches),
        cleared: PREDICTOR_BARRIER
            .load(Ordering::Relaxed)
            .then(|| total(|noted| &noted.cleared)),
        registers: set.then_some(kept),
    }
}

/// The mitigations in use, for the boot line.
pub fn report_line() -> [(&'static str, &'static str); 7] {
    let on = |flag: &AtomicBool| {
        if flag.load(Ordering::Relaxed) {
            "on"
        } else {
            "off"
        }
    };
    let entry_ibpb = if ENTRY_WORK.load(Ordering::Relaxed) & ENTRY_IBPB != 0 {
        "on"
    } else {
        "off"
    };
    let bhi = match BRANCH_HISTORY.load(Ordering::Relaxed) {
        1 => "dis-s",
        2 => "loop",
        _ => "off",
    };
    let kpti = if super::isolation::enabled() {
        "on"
    } else {
        "off"
    };
    let returns = match RETURNS.load(Ordering::Relaxed) {
        0 => "unaffected",
        1 => "ibpb",
        _ => "open",
    };
    let ibrs = match BRANCH_RESTRICTION.load(Ordering::Relaxed) {
        1 => "enhanced",
        2 => "automatic",
        3 => "on-entry",
        _ => "off",
    };
    [
        ("ibrs", ibrs),
        ("bhi", bhi),
        ("ibpb", on(&PREDICTOR_BARRIER)),
        ("verw", on(&CLEAR_BUFFERS)),
        ("entry-ibpb", entry_ibpb),
        ("kpti", kpti),
        ("returns", returns),
    ]
}

/// How many times [`barrier_costs`] times each barrier.
const TIMED: usize = 1000;

/// How the time stamp counter cycles that each barrier the kernel may run
/// on entry, exit or a switch takes spread over [`TIMED`] tries: IBPB
/// (`None` on a CPU without it), VERW, and reloading CR3 with the current
/// root, which empties the TLB but for global pages, and the branch history
/// clear (`adkos_clear_branch_history`). For test mode's report.
pub fn barrier_costs() -> [(&'static str, Option<Spread>); 4] {
    let ibpb = if PREDICTOR_BARRIER.load(Ordering::Relaxed) {
        spread_of_cycles(|| write_msr(PRED_CMD, PRED_CMD_IBPB))
    } else {
        None
    };
    let verw = spread_of_cycles(|| {
        // SAFETY: VERW only reads the descriptor of a valid selector and, on CPUs that need it, clears CPU buffers.
        unsafe {
            asm!("verw word ptr [rip + {selector}]", selector = sym DATA_SELECTOR, options(nostack, readonly));
        }
    });
    let cr3 = spread_of_cycles(super::reload_root);
    let bhi = spread_of_cycles(|| {
        // SAFETY: the history clear only runs its own branches and calls, which push return addresses below the stack pointer, and changes rax, rcx and flags alone.
        unsafe {
            asm!("call adkos_clear_branch_history", out("rax") _, out("rcx") _, options(nomem));
        }
    });
    [("ibpb", ibpb), ("verw", verw), ("cr3", cr3), ("bhi", bhi)]
}

fn spread_of_cycles(mut operation: impl FnMut()) -> Option<Spread> {
    let mut samples = [0; TIMED];
    for sample in &mut samples {
        let start = super::timestamp();
        operation();
        *sample = super::timestamp().wrapping_sub(start);
    }
    Spread::of(&mut samples)
}
