//! The processor's raw description for the boot log: the CPUID registers a
//! report decodes and, on bare metal with an Intel or AMD processor, the
//! microcode revision and what the firmware did to virtualization. No
//! register that differs between two units of one model is logged.
//!
//! Attack: none, drives the processor or firmware state it set up itself
//!
//! Size: at most 78 code lines

use core::arch::x86_64::{__cpuid, __cpuid_count, CpuidResult};
use core::fmt;

use super::{AMD_VENDOR, HYGON_VENDOR, HYPERVISOR, INTEL_VENDOR, read_msr, write_msr};

const EXTENDED: u32 = 0x8000_0000;
/// CPUID leaf 1, ECX.
const VMX: u32 = 1 << 5;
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

/// Picks the registers to log from a CPUID leaf.
type Pick = fn(CpuidResult) -> [u32; 3];

/// The CPUID leaves logged, each with the registers a report decodes, in
/// that order: the vendor string; the signature and features; structured
/// features; extended features; invariant TSC; SVM features. A leaf above
/// the highest of its range, which leaf 0 or `0x8000_0000` gives, is zeros.
const LEAVES: [(u32, Pick); 6] = [
    (0, |leaf| [leaf.ebx, leaf.edx, leaf.ecx]),
    (1, |leaf| [leaf.eax, leaf.ecx, 0]),
    (7, |leaf| [leaf.ebx, leaf.ecx, leaf.edx]),
    (EXTENDED + 1, |leaf| [leaf.ecx, leaf.edx, 0]),
    (EXTENDED + 7, |leaf| [leaf.edx, 0, 0]),
    (EXTENDED + 0xa, |leaf| [leaf.edx, 0, 0]),
];

/// This processor's description, as `x86_64` and `<leaf>=<registers>`
/// words in hexadecimal, zeros for a leaf it lacks, then `msr=<microcode>,
/// <virtualization off>,<VMX secondary controls>` on bare metal or
/// `msr=none`. Run on the boot processor only.
pub fn processor() -> impl fmt::Display {
    let registers = LEAVES.map(|(leaf, pick)| {
        let present = __cpuid(leaf & EXTENDED).eax >= leaf;
        let words = present.then(|| pick(__cpuid_count(leaf, 0)));
        (leaf, words.unwrap_or_default())
    });
    let [(_, leaf_0), (_, leaf_1), _, (_, extended_1), ..] = registers;
    let [vendor, features, extended] = [leaf_0[0], leaf_1[1], extended_1[0]];
    let bare_metal = features & HYPERVISOR == 0;
    let msr = match vendor {
        INTEL_VENDOR if bare_metal => Some(intel(features & VMX != 0)),
        AMD_VENDOR | HYGON_VENDOR if bare_metal => Some(amd(extended & SVM != 0)),
        _ => None,
    };
    Processor { registers, msr }
}

struct Processor {
    registers: [(u32, [u32; 3]); 6],
    msr: Option<[u64; 3]>,
}

impl fmt::Display for Processor {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("x86_64")?;
        for (leaf, [first, second, third]) in self.registers {
            write!(out, " {leaf:x}={first:#x},{second:#x},{third:#x}")?;
        }
        match self.msr {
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
