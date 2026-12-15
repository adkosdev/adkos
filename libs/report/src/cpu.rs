//! The processor that the kernel describes in a boot log. The kernel's
//! architecture layer logs its raw registers after `adkos: processor` and
//! the architecture's name; this decodes them into the same keys for every
//! architecture, each `unknown` when no decoder or register tells it.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::string::String;
use alloc::vec::Vec;

/// The keys of the processor section.
pub const CPU_KEYS: [&str; 8] = [
    "vendor",
    "family",
    "model",
    "stepping",
    "microcode",
    "features",
    "protections",
    "virt",
];

/// The kernel's line that describes the processor, before its architecture.
const LINE: &str = "adkos: processor ";

/// The processor's vendor, model, microcode and what it offers, from the
/// kernel's own line in `log`, with every key of `CPU_KEYS`, each `unknown`
/// when the log has no such line. Lines that programs wrote are never read,
/// since they start with `adkos: process`.
#[must_use]
pub fn cpu(log: &str) -> Vec<(&'static str, String)> {
    let line = log.lines().find_map(|line| line.strip_prefix(LINE));
    let mut words = line.unwrap_or_default().split(' ');
    let decoded = match words.next() {
        Some("x86_64") => x86_64::decode(&Registers::read(words)),
        _ => Vec::new(),
    };
    CPU_KEYS
        .iter()
        .map(|&key| {
            let value = decoded.iter().find(|(known, _)| *known == key);
            (
                key,
                value.map_or_else(|| String::from("unknown"), |(_, value)| value.clone()),
            )
        })
        .collect()
}

/// The `<name>=<number>,<number>,…` words of a line, numbers in
/// hexadecimal; a word that does not read leaves its name out.
struct Registers<'a>(Vec<(&'a str, Vec<u64>)>);

impl<'a> Registers<'a> {
    fn read(words: impl Iterator<Item = &'a str>) -> Self {
        Self(
            words
                .filter_map(|word| {
                    let (name, numbers) = word.split_once('=')?;
                    let numbers = numbers.split(',').map(hex).collect::<Option<_>>()?;
                    Some((name, numbers))
                })
                .collect(),
        )
    }

    /// Number `index` of `name`, if the line has it.
    fn get(&self, name: &str, index: usize) -> Option<u64> {
        let (_, numbers) = self.0.iter().find(|(known, _)| *known == name)?;
        numbers.get(index).copied()
    }

    /// Number `index` of `name` as a 32-bit register, zero without it.
    fn register(&self, name: &str, index: usize) -> u32 {
        self.get(name, index)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(0)
    }
}

fn hex(text: &str) -> Option<u64> {
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

/// The names in `table` whose flag is set, joined by commas, or `none`.
fn names(table: &[(&str, bool)]) -> String {
    let present: Vec<&str> = table
        .iter()
        .filter_map(|&(name, set)| set.then_some(name))
        .collect();
    if present.is_empty() {
        String::from("none")
    } else {
        present.join(",")
    }
}

mod x86_64 {
    //! CPUID leaves 0, 1, 7, `0x8000_0001`, `0x8000_0007` and
    //! `0x8000_000a`, and the bare-metal `msr` word.

    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    use super::{Registers, names};

    const VENDORS: [(&[u8; 12], &str); 3] = [
        (b"GenuineIntel", "intel"),
        (b"AuthenticAMD", "amd"),
        (b"HygonGenuine", "hygon"),
    ];

    const fn bit(register: u32, index: u32) -> bool {
        register & (1 << index) != 0
    }

    pub(super) fn decode(registers: &Registers<'_>) -> Vec<(&'static str, String)> {
        let signature = registers.register("1", 0);
        let (family, model) = family_and_model(signature);
        let mut fields = alloc::vec![
            ("vendor", String::from(vendor(registers))),
            ("family", format!("{family:#x}")),
            ("model", format!("{model:#x}")),
            ("stepping", format!("{:#x}", signature & 0xf)),
            ("features", features(registers)),
            ("protections", protections(registers)),
            ("virt", virtualization(registers)),
        ];
        if let Some(microcode) = registers.get("msr", 0) {
            fields.push(("microcode", format!("{microcode:#x}")));
        }
        fields
    }

    fn vendor(registers: &Registers<'_>) -> &'static str {
        let mut string = [0; 12];
        for (bytes, index) in string.chunks_mut(4).zip(0..) {
            bytes.copy_from_slice(&registers.register("0", index).to_le_bytes());
        }
        VENDORS
            .iter()
            .find(|(known, _)| **known == string)
            .map_or("other", |&(_, name)| name)
    }

    /// The family and model of a CPUID signature, with the extended family
    /// and model where the SDM and AMD's manual add them.
    fn family_and_model(signature: u32) -> (u32, u32) {
        let base_family = (signature >> 8) & 0xf;
        let mut family = base_family;
        let mut model = (signature >> 4) & 0xf;
        if base_family == 0xf {
            family = family.saturating_add((signature >> 20) & 0xff);
        }
        if base_family == 0x6 || base_family == 0xf {
            model |= ((signature >> 16) & 0xf) << 4;
        }
        (family, model)
    }

    fn features(registers: &Registers<'_>) -> String {
        let leaf_1 = registers.register("1", 1);
        let [ebx, ecx] = [0, 1].map(|index| registers.register("7", index));
        names(&[
            ("x2apic", bit(leaf_1, 21)),
            ("invariant-tsc", bit(registers.register("80000007", 0), 8)),
            ("aes-ni", bit(leaf_1, 25)),
            ("vaes", bit(ecx, 9)),
            ("sha", bit(ebx, 29)),
            ("avx2", bit(ebx, 5)),
            ("avx512f", bit(ebx, 16)),
            ("la57", bit(ecx, 16)),
        ])
    }

    fn protections(registers: &Registers<'_>) -> String {
        let [ebx, ecx, edx] = [0, 1, 2].map(|index| registers.register("7", index));
        names(&[
            ("nx", bit(registers.register("80000001", 1), 20)),
            ("smep", bit(ebx, 7)),
            ("smap", bit(ebx, 20)),
            ("umip", bit(ecx, 2)),
            ("pku", bit(ecx, 3)),
            ("cet-ss", bit(ecx, 7)),
            ("cet-ibt", bit(edx, 20)),
            ("rdrand", bit(registers.register("1", 1), 30)),
            ("rdseed", bit(ebx, 18)),
        ])
    }

    /// Intel's VMX with EPT and APIC virtualization (APIC-register
    /// virtualization and virtual-interrupt delivery), or AMD's SVM with nested paging and AVIC,
    /// and `firmware-off` when the firmware turned it off. EPT, APIC
    /// virtualization and `firmware-off` need the bare-metal registers.
    fn virtualization(registers: &Registers<'_>) -> String {
        let vmx = bit(registers.register("1", 1), 5);
        let svm = bit(registers.register("80000001", 0), 2);
        let amd_virtualization = registers.register("8000000a", 0);
        let off = registers.get("msr", 1) == Some(1);
        let secondary = registers.register("msr", 2);
        names(&[
            ("vmx", vmx),
            ("ept", vmx && bit(secondary, 1)),
            ("apicv", vmx && bit(secondary, 8) && bit(secondary, 9)),
            ("svm", svm),
            ("npt", svm && bit(amd_virtualization, 0)),
            ("avic", svm && bit(amd_virtualization, 13)),
            ("firmware-off", (vmx || svm) && off),
        ])
    }
}
