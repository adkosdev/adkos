//! Whether the machine meets the minimums of the `strict` install mode and
//! of `no-iommu`, as the installer checks them, and how to fix each one it
//! misses, and the devices that `strict` leaves without DMA, from the kernel's own lines in a boot log and what the TPM
//! answered. Lines that programs wrote are never read, since they start
//! with `adkos: process`. Two minimums never reach a verdict: the loader
//! refuses a CPU without no-execute pages, and the kernel stops before any
//! program runs on a CPU whose microcode leaves it open.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// The keys of the verdict section: whether each install mode would work,
/// then each minimum the machine misses, with how to fix it.
pub const VERDICT_KEYS: [&str; 6] = [
    "strict",
    "no-iommu",
    "iommu",
    "interrupt-remapping",
    "tpm",
    "dma-refused",
];

/// Why the devices under `dma-refused` get no DMA outside test mode.
const SHARED_GROUP: &str = ": no DMA outside test mode (shared IOMMU group)";

/// The most bytes of device addresses `dma-refused` names before it
/// counts the rest, so that its value fits a report's 96 bytes.
const LISTED: usize = 32;

/// A minimum the machine misses, and how to fix it in at most 96 bytes, a
/// report value's limit.
struct Miss {
    key: &'static str,
    fix: &'static str,
}

const NO_IOMMU: Miss = Miss {
    key: "iommu",
    fix: "turn on the IOMMU (VT-d, AMD-Vi or SMMU) in the firmware settings, or install in no-iommu mode",
};
const IOMMU_STOPPED: Miss = Miss {
    key: "iommu",
    fix: "the firmware lists an IOMMU the kernel could not start: update the firmware",
};
const REMAPPING: Miss = Miss {
    key: "interrupt-remapping",
    fix: "turn on interrupt remapping in the firmware's IOMMU settings, or update the firmware",
};
const NO_TPM: Miss = Miss {
    key: "tpm",
    fix: "turn on the TPM 2.0 (fTPM, PTT or a discrete TPM) in the firmware settings",
};
const TPM_NOT_STARTED: Miss = Miss {
    key: "tpm",
    fix: "the firmware did not start the TPM: update the firmware, or turn the TPM off and on again",
};
const TPM_SILENT: Miss = Miss {
    key: "tpm",
    fix: "the TPM did not answer: update the firmware",
};

/// The verdict for the boot `log`, with `tpm_started` the TPM's answer to
/// whether the firmware started it (`None` when it gave none): `strict` and
/// `no-iommu` as `yes` or `no`, then each minimum missed with its fix, then
/// under `dma-refused` the devices only test mode gave DMA, which `strict`
/// leaves without it (their drivers then cannot start).
/// `no-iommu` needs a machine whose firmware lists no IOMMU, as the
/// installer refuses it on one that does.
#[must_use]
pub fn verdict(log: &str, tpm_started: Option<bool>) -> Vec<(&'static str, String)> {
    let iommu = kernel_line(log, "adkos: iommu units=");
    let listed = iommu.is_none_or(|line| !line.starts_with("0 "));
    let active = iommu.is_some_and(|line| has(line, "active=yes"));
    let remapping = kernel_line(log, "adkos: interrupt remapping=") == Some("yes");
    let iommu_miss = match (listed, active, remapping) {
        (false, _, _) => Some(&NO_IOMMU),
        (true, false, _) => Some(&IOMMU_STOPPED),
        (true, true, false) => Some(&REMAPPING),
        (true, true, true) => None,
    };
    let tpm_miss = tpm_miss(log, tpm_started);
    let answer = |yes: bool| String::from(if yes { "yes" } else { "no" });
    let strict = iommu_miss.is_none() && tpm_miss.is_none();
    let no_iommu = !listed && tpm_miss.is_none();
    let mut fields = Vec::from([("strict", answer(strict)), ("no-iommu", answer(no_iommu))]);
    fields.extend(
        iommu_miss
            .into_iter()
            .chain(tpm_miss)
            .map(|miss| (miss.key, String::from(miss.fix))),
    );
    fields.extend(dma_refused(log).map(|devices| ("dma-refused", devices)));
    fields
}

/// The devices of the kernel's `adkos: dma only in test mode for` lines, as
/// `00:14.0,03:00.3: why`, or `None` when there are none.
fn dma_refused(log: &str) -> Option<String> {
    let mut devices = log
        .lines()
        .filter_map(|line| line.strip_prefix("adkos: dma only in test mode for "));
    let mut listed = String::from(devices.next()?);
    let mut more = 0_usize;
    for device in devices {
        if listed.len().saturating_add(device.len()) < LISTED {
            listed.push(',');
            listed.push_str(device);
        } else {
            more = more.saturating_add(1);
        }
    }
    if more > 0 {
        let _ = write!(listed, " and {more} more");
    }
    listed.push_str(SHARED_GROUP);
    Some(listed)
}

/// What the machine misses for its TPM: an interface the kernel kept, which
/// answered that the firmware started it.
fn tpm_miss(log: &str, started: Option<bool>) -> Option<&'static Miss> {
    match (crate::tpm_interface(log).as_deref(), started) {
        (None | Some("none"), _) => Some(&NO_TPM),
        (_, Some(true)) => None,
        (_, Some(false)) => Some(&TPM_NOT_STARTED),
        (_, None) => Some(&TPM_SILENT),
    }
}

/// Whether `line` has the space-separated word `word`.
fn has(line: &str, word: &str) -> bool {
    line.split(' ').any(|found| found == word)
}

/// What follows `prefix` on the first line of `log` that starts with it.
fn kernel_line<'a>(log: &'a str, prefix: &str) -> Option<&'a str> {
    log.lines().find_map(|line| line.strip_prefix(prefix))
}
