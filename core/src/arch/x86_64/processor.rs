//! The processor's raw description for the boot log: the CPUID registers a
//! report decodes and, on bare metal with an Intel or AMD processor, the
//! microcode revision and what the firmware did to virtualization. No
//! register that differs between two units of one model is logged.

use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::fmt;

use super::{read_msr, write_msr};

const EXTENDED: u32 = 0x8000_0000;
const INTEL: [u32; 3] = [0x756e_6547, 0x4965_6e69, 0x6c65_746e];
const AMD: [u32; 3] = [0x6874_7541, 0x6974_6e65, 0x444d_4163];
const HYGON: [u32; 3] = [0x6f67_7948, 0x6e65_476e, 0x656e_6975];
/// CPUID leaf 1, ECX.
const VMX: u32 = 1 << 5;
const HYPERVISOR: u32 = 1 << 31;
/// CPUID leaf `0x8000_0001`, ECX.
const SVM: u32 = 1 << 2;
/// `IA32_BIOS_SIGN_ID` on Intel, `PATCH_LEVEL` on AMD.
const MICROCODE: u32 = 0x8b;
/// `IA32_FEATURE_CONTROL`: locked, with VMX outside SMX allowed or not.
const FEATURE_CONTROL: u32 = 0x3a;
const FEATURE_CONTROL_LOCKED: u64 = 1;
const VMX_OUTSIDE_SMX: u64 = 1 << 2;
/// `IA32_VMX_PROCBASED_CTLS` and `IA32_VMX_PROCBASED_CTLS2`; the high half
/// says which controls may be set.
const VMX_PROCESSOR_CONTROLS: u32 = 0x482;
const VMX_SECONDARY_CONTROLS: u32 = 0x48b;
const SECONDARY_CONTROLS: u64 = 1 << 63;
/// AMD's `VM_CR`, with SVM turned off by the firmware.
const VM_CR: u32 = 0xc001_0114;
const SVM_DISABLED: u64 = 1 << 4;

/// This processor's description, as `x86_64` and `<leaf>=<registers>`
/// words in hexadecimal, then `msr=<microcode>,<virtualization off>,<VMX
/// secondary controls>` on bare metal or `msr=none`.
pub fn processor() -> impl fmt::Display {
    Processor
}

struct Processor;

impl fmt::Display for Processor {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let leaf_0 = __cpuid(0);
        let leaf_1 = __cpuid(1);
        let leaf_7 = (leaf_0.eax >= 7).then(|| __cpuid_count(7, 0));
        let highest = __cpuid(EXTENDED).eax;
        let extended = |leaf: u32| (highest >= leaf).then(|| __cpuid(leaf));
        let extended_1 = extended(0x8000_0001);
        let words = [
            ("0", [leaf_0.ebx, leaf_0.edx, leaf_0.ecx]),
            ("1", [leaf_1.eax, leaf_1.ecx, 0]),
            (
                "7",
                leaf_7.map_or([0; 3], |leaf| [leaf.ebx, leaf.ecx, leaf.edx]),
            ),
            (
                "80000001",
                extended_1.map_or([0; 3], |leaf| [leaf.ecx, leaf.edx, 0]),
            ),
            (
                "80000007",
                [extended(0x8000_0007).map_or(0, |leaf| leaf.edx), 0, 0],
            ),
            (
                "8000000a",
                [extended(0x8000_000a).map_or(0, |leaf| leaf.edx), 0, 0],
            ),
        ];
        out.write_str("x86_64")?;
        for (leaf, [first, second, third]) in words {
            write!(out, " {leaf}={first:#x},{second:#x},{third:#x}")?;
        }
        let vendor = [leaf_0.ebx, leaf_0.edx, leaf_0.ecx];
        let bare_metal = leaf_1.ecx & HYPERVISOR == 0;
        let svm = extended_1.is_some_and(|leaf| leaf.ecx & SVM != 0);
        let metal = match vendor {
            INTEL if bare_metal => Some(intel(leaf_1.ecx & VMX != 0)),
            AMD | HYGON if bare_metal => Some(amd(svm)),
            _ => None,
        };
        match metal {
            Some([microcode, off, secondary]) => {
                write!(out, " msr={microcode:#x},{off:#x},{secondary:#x}")
            }
            None => out.write_str(" msr=none"),
        }
    }
}

/// Intel's microcode revision is in the high half of `IA32_BIOS_SIGN_ID`
/// once it is cleared and CPUID leaf 1 runs, as the SDM describes.
fn intel(vmx: bool) -> [u64; 3] {
    write_msr(MICROCODE, 0);
    let _ = __cpuid(1);
    let microcode = read_msr(MICROCODE) >> 32;
    if !vmx {
        return [microcode, 0, 0];
    }
    let control = read_msr(FEATURE_CONTROL);
    let off = control & FEATURE_CONTROL_LOCKED != 0 && control & VMX_OUTSIDE_SMX == 0;
    let secondary = if read_msr(VMX_PROCESSOR_CONTROLS) & SECONDARY_CONTROLS == 0 {
        0
    } else {
        read_msr(VMX_SECONDARY_CONTROLS) >> 32
    };
    [microcode, u64::from(off), secondary]
}

fn amd(svm: bool) -> [u64; 3] {
    let off = svm && read_msr(VM_CR) & SVM_DISABLED != 0;
    [read_msr(MICROCODE) & u64::from(u32::MAX), u64::from(off), 0]
}
