//! Whether the machine meets the base's minimums, for the `strict` install
//! mode and for `no-iommu`, and how to fix each one it misses, from the
//! kernel's own lines in a boot log and what the TPM answered. Lines that
//! programs wrote are never read, since they start with `adkos: process`.
//! A CPU whose microcode leaves the kernel open never gets this far: the
//! kernel stops before any program runs.

use alloc::string::String;
use alloc::vec::Vec;

/// The keys of the verdict section: whether each install mode would work,
/// then each minimum the machine misses, with how to fix it.
pub const VERDICT_KEYS: [&str; 6] = [
    "strict",
    "no-iommu",
    "nx",
    "iommu",
    "interrupt-remapping",
    "tpm",
];

/// A minimum the machine misses, how to fix it in at most 96 bytes, a
/// report value's limit, and whether `no-iommu` still allows it.
struct Miss {
    key: &'static str,
    fix: &'static str,
    no_iommu_allows: bool,
}

const NX: Miss = Miss {
    key: "nx",
    fix: "turn on Execute Disable (XD or NX) in the firmware settings",
    no_iommu_allows: false,
};
const IOMMU: Miss = Miss {
    key: "iommu",
    fix: "turn on the IOMMU (VT-d or AMD-Vi) in the firmware settings, or install in no-iommu mode",
    no_iommu_allows: true,
};
const REMAPPING: Miss = Miss {
    key: "interrupt-remapping",
    fix: "turn on interrupt remapping (x2APIC) in the firmware settings, or install in no-iommu mode",
    no_iommu_allows: true,
};
const NO_TPM: Miss = Miss {
    key: "tpm",
    fix: "turn on the TPM 2.0 (fTPM, PTT or a discrete TPM) in the firmware settings",
    no_iommu_allows: false,
};
const TPM_NOT_STARTED: Miss = Miss {
    key: "tpm",
    fix: "the firmware did not start the TPM: update the firmware, or turn the TPM off and on again",
    no_iommu_allows: false,
};
const TPM_SILENT: Miss = Miss {
    key: "tpm",
    fix: "the TPM did not answer: update the firmware",
    no_iommu_allows: false,
};

/// The verdict for the boot `log`, with `tpm_started` the TPM's answer to
/// whether the firmware started it (`None` when it gave none): `strict` and
/// `no-iommu` as `yes` or `no`, then each minimum missed with its fix.
#[must_use]
pub fn verdict(log: &str, tpm_started: Option<bool>) -> Vec<(&'static str, String)> {
    let misses = misses(log, tpm_started);
    let fits = |no_iommu: bool| {
        let fits = misses.iter().all(|miss| no_iommu && miss.no_iommu_allows);
        String::from(if fits { "yes" } else { "no" })
    };
    let mut fields = Vec::from([("strict", fits(false)), ("no-iommu", fits(true))]);
    fields.extend(misses.iter().map(|miss| (miss.key, String::from(miss.fix))));
    fields
}

/// The minimums the machine misses, in the order of [`VERDICT_KEYS`].
fn misses(log: &str, tpm_started: Option<bool>) -> Vec<&'static Miss> {
    let iommu = kernel_line(log, "adkos: iommu units=")
        .is_some_and(|line| line.split(' ').any(|word| word == "active=yes"));
    let tpm = match (crate::tpm_interface(log).as_deref(), tpm_started) {
        (None | Some("none"), _) => Some(&NO_TPM),
        (_, Some(true)) => None,
        (_, Some(false)) => Some(&TPM_NOT_STARTED),
        (_, None) => Some(&TPM_SILENT),
    };
    let checks = [
        (!says(log, "adkos: protections", "nx=on"), &NX),
        (!iommu, &IOMMU),
        (!says(log, "adkos: interrupt remapping=", "yes"), &REMAPPING),
    ];
    checks
        .into_iter()
        .filter_map(|(missed, miss)| missed.then_some(miss))
        .chain(tpm)
        .collect()
}

/// Whether the first of the kernel's lines starting with `prefix` has the
/// word `word` after it.
fn says(log: &str, prefix: &str, word: &str) -> bool {
    kernel_line(log, prefix).is_some_and(|line| line.split(' ').any(|found| found == word))
}

/// What follows `prefix` on the first line of `log` that starts with it.
fn kernel_line<'a>(log: &'a str, prefix: &str) -> Option<&'a str> {
    log.lines().find_map(|line| line.strip_prefix(prefix))
}
