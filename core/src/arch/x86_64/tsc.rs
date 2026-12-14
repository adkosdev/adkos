//! Whether the time stamp counter keeps one rate, and the rate the hypervisor or the processor
//! reports for it.
//!
//! Attack: none, reads the processor's own registers

use core::arch::x86_64::__cpuid;

use adkos_kernel::speculation::family;
use adkos_kernel::tsc::{
    CRYSTAL_LEAF, HARDWARE_CONFIGURATION, HYPERVISOR_TIMING_LEAF, P0_DEFINITION, Reported,
    from_amd_p0, from_crystal, from_hypervisor,
};

use super::{AMD_VENDOR, HYGON_VENDOR, HYPERVISOR, read_msr};

const EXTENDED_POWER: u32 = 0x8000_0007;
const INVARIANT_TSC: u32 = 1 << 8;
const HYPERVISOR_LEAVES: u32 = 0x4000_0000;
const BASE_FREQUENCY_LEAF: u32 = 0x16;

/// The counter keeps one rate: the CPU says its TSC is invariant, or a hypervisor runs it.
pub fn steady() -> bool {
    under_hypervisor()
        || __cpuid(0x8000_0000).eax >= EXTENDED_POWER
            && __cpuid(EXTENDED_POWER).edx & INVARIANT_TSC != 0
}

/// The rate the hypervisor's timing leaf, Intel's crystal leaves or, on bare AMD hardware, the
/// P0 state give, in that order. A guest reads no model-specific register, which a hypervisor
/// may not emulate.
pub fn reported() -> Option<Reported> {
    if under_hypervisor() {
        let max_leaf = __cpuid(HYPERVISOR_LEAVES).eax;
        let timing = (max_leaf >= HYPERVISOR_TIMING_LEAF).then(|| __cpuid(HYPERVISOR_TIMING_LEAF));
        timing
            .and_then(|leaf| from_hypervisor(max_leaf, leaf.eax))
            .or_else(crystal)
    } else {
        crystal().or_else(amd_p0)
    }
}

fn under_hypervisor() -> bool {
    __cpuid(1).ecx & HYPERVISOR != 0
}

fn crystal() -> Option<Reported> {
    let max_leaf = __cpuid(0).eax;
    if max_leaf < CRYSTAL_LEAF {
        return None;
    }
    let leaf = __cpuid(CRYSTAL_LEAF);
    let base_mhz = if max_leaf >= BASE_FREQUENCY_LEAF {
        __cpuid(BASE_FREQUENCY_LEAF).eax & 0xffff
    } else {
        0
    };
    from_crystal(leaf.eax, leaf.ebx, leaf.ecx, base_mhz)
}

/// The P0 rate on AMD and Hygon families 17h to 1Ah, which define both registers it reads.
fn amd_p0() -> Option<Reported> {
    let vendor = __cpuid(0).ebx;
    let family = family(__cpuid(1).eax);
    if vendor != AMD_VENDOR && vendor != HYGON_VENDOR || !(0x17..=0x1a).contains(&family) {
        return None;
    }
    from_amd_p0(
        family,
        read_msr(HARDWARE_CONFIGURATION),
        read_msr(P0_DEFINITION),
    )
}
