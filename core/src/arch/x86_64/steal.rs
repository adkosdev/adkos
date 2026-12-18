//! The time KVM ran other work while a CPU of this machine was ready to run: KVM writes it
//! to an area of 64 bytes per CPU that the CPU names in an MSR, and
//! [`super::usage::tick`] counts it apart from the CPU's own work.
//!
//! Attack: none, reads a counter the hypervisor writes, which already controls the
//! machine's CPUs; a wrong value only moves time between busy and stolen in the CPU
//! statistics, and a read that never settles gives up after `READ_TRIES`
//!
//! Size: at most 60 code lines

use core::arch::x86_64::__cpuid;
use core::sync::atomic::{AtomicU64, Ordering};

use super::gdt::MAX_CPUS;
use super::{HYPERVISOR, PAGE, cpu, physical_window, write_msr};

/// Where a hypervisor's CPUID leaves start; KVM moves its own up by `LEAF_STEP` steps when it
/// also shows Hyper-V's.
const FIRST_LEAF: u32 = 0x4000_0000;
const LEAF_STEP: u32 = 0x100;
const LAST_LEAF: u32 = 0x4001_0000;
const KVM_SIGNATURE: [u32; 3] = [
    u32::from_le_bytes(*b"KVMK"),
    u32::from_le_bytes(*b"VMKV"),
    u32::from_le_bytes(*b"M\0\0\0"),
];
/// In EAX of KVM's features leaf, the leaf after its signature.
const STEAL_TIME_FEATURE: u32 = 1 << 5;
const STEAL_TIME_MSR: u32 = 0x4b56_4d03;
const ENABLED: u64 = 1;
/// The size and alignment of one CPU's area; one frame holds those of `MAX_CPUS` CPUs.
const AREA: u64 = 64;
const _: () = assert!(AREA * MAX_CPUS as u64 <= PAGE);
const VERSION_OFFSET: u64 = 8;
/// How many times a read tries again while KVM is writing the area.
const READ_TRIES: u32 = 16;

/// The frame of the CPUs' areas, zero while KVM reports no stolen time.
static AREAS: AtomicU64 = AtomicU64::new(0);

/// Asks KVM to report the time it steals from each CPU into a frame `allocate` gives;
/// each CPU names its area with [`start_this_cpu`]. False when the machine does not run under KVM or KVM does not report it.
pub fn start(allocate: impl FnOnce() -> Option<u64>) -> bool {
    let Some(features) = kvm_features() else {
        return false;
    };
    if features & STEAL_TIME_FEATURE == 0 {
        return false;
    }
    let Some(frame) = allocate() else {
        return false;
    };
    super::clear_frame(frame);
    AREAS.store(frame, Ordering::Release);
    true
}

/// Names this CPU's area to KVM, once [`start`] found it.
pub fn start_this_cpu() {
    let areas = AREAS.load(Ordering::Acquire);
    if areas != 0 {
        write_msr(STEAL_TIME_MSR, area(areas, cpu()) | ENABLED);
    }
}

/// The nanoseconds KVM has stolen from this CPU so far, or 0 without [`start`] or while
/// KVM keeps writing its area.
pub fn stolen() -> u64 {
    let areas = AREAS.load(Ordering::Acquire);
    if areas == 0 {
        return 0;
    }
    let steal = core::ptr::with_exposed_provenance::<u64>(physical_window(area(areas, cpu())));
    let version = steal
        .wrapping_byte_add(VERSION_OFFSET as usize)
        .cast::<u32>();
    for _ in 0..READ_TRIES {
        // SAFETY: both fields lie in this CPU's area of the frame, mapped through the physical window; KVM writes them, so they are read as volatile, and an odd or changed version means a write was under way.
        let (before, value, after) = unsafe {
            let before = version.read_volatile();
            core::sync::atomic::fence(Ordering::Acquire);
            let value = steal.read_volatile();
            core::sync::atomic::fence(Ordering::Acquire);
            (before, value, version.read_volatile())
        };
        if before % 2 == 0 && before == after {
            return value;
        }
    }
    0
}

fn area(areas: u64, cpu: usize) -> u64 {
    areas.saturating_add((cpu as u64).saturating_mul(AREA))
}

/// The EAX of KVM's features leaf, when CPUID names KVM as the hypervisor. Old KVM hosts
/// leave the highest leaf at 0, which means the features leaf.
fn kvm_features() -> Option<u32> {
    if __cpuid(1).ecx & HYPERVISOR == 0 {
        return None;
    }
    (FIRST_LEAF..LAST_LEAF)
        .step_by(LEAF_STEP as usize)
        .find_map(|leaf| {
            let found = __cpuid(leaf);
            let named = [found.ebx, found.ecx, found.edx] == KVM_SIGNATURE;
            (named && (found.eax == 0 || found.eax > leaf))
                .then(|| __cpuid(leaf.saturating_add(1)).eax)
        })
}
