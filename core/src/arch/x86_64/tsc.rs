//! The rate the hypervisor or the processor reports for the time stamp counter.
//!
//! Attack: none, reads the processor's own registers
//!
//! Size: at most 54 code lines

use core::arch::x86_64::__cpuid;

use adkos_kernel::speculation::family;
use adkos_kernel::tsc::{Frequency, Rate, from_amd_p0, from_crystal, from_hypervisor};

use super::{AMD_VENDOR, HYGON_VENDOR, HYPERVISOR, read_msr};

const HYPERVISOR_LEAVES: u32 = 0x4000_0000;
/// `VMware`'s timing leaf, whose EAX gives the TSC rate in kHz.
const HYPERVISOR_TIMING_LEAF: u32 = 0x4000_0010;
/// Intel's core crystal leaf: the TSC's ratio to the crystal, and the crystal's rate.
const CRYSTAL_LEAF: u32 = 0x15;
const BASE_FREQUENCY_LEAF: u32 = 0x16;
/// AMD's hardware configuration register, which says whether the TSC runs at the P0 rate.
const HARDWARE_CONFIGURATION: u32 = 0xc001_0015;
/// AMD's definition of the P0 state.
const P0_DEFINITION: u32 = 0xc001_0064;

/// What is known of the counter's rate when it keeps one: the rate the hardware reports, the
/// loader's measure (`measured`, in Hz) and the one of them to use; `None` when its rate can
/// change.
pub fn rate(measured: Option<u64>) -> Option<Rate> {
    let measured = measured.map(|hz| Frequency {
        hz,
        source: "loader",
    });
    super::clock::steady().then(|| Rate::new(reported(), measured))
}

/// The rate the hypervisor's timing leaf, Intel's crystal leaves or, on bare AMD hardware, the
/// P0 state give, in that order. A guest reads no model-specific register, which a hypervisor
/// may not emulate; a leaf past a hypervisor's highest returns what the CPU makes of it, which
/// `from_hypervisor` ignores.
fn reported() -> Option<Frequency> {
    if under_hypervisor() {
        let leaf = __cpuid(HYPERVISOR_LEAVES);
        let timing = __cpuid(HYPERVISOR_TIMING_LEAF).eax;
        from_hypervisor([leaf.ebx, leaf.ecx, leaf.edx], leaf.eax, timing).or_else(crystal)
    } else {
        crystal().or_else(amd_p0)
    }
}

fn under_hypervisor() -> bool {
    __cpuid(1).ecx & HYPERVISOR != 0
}

fn crystal() -> Option<Frequency> {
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
fn amd_p0() -> Option<Frequency> {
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
