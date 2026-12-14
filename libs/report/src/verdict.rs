//! Whether the machine meets the minimums of the `strict` install mode and
//! of `no-iommu`, as the installer checks them, and the devices that
//! `strict` leaves without DMA, from the kernel's own lines in a boot log and
//! what the TPM answered. Lines that programs wrote are never read, since
//! they start with `adkos: process`. Two minimums never reach a verdict: the
//! loader refuses a CPU without no-execute pages, and the kernel stops
//! before any program runs on a CPU whose microcode leaves it open.
//!
//! This module only decides; [`text`] says it, with how to fix each miss,
//! within a report value's limit.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::string::String;
use alloc::vec::Vec;

mod text;

pub use text::VERDICT_KEYS;

/// A minimum the machine misses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Miss {
    /// The firmware lists no IOMMU.
    NoIommu,
    /// The firmware lists an IOMMU the kernel could not start.
    IommuStopped,
    /// The IOMMU does not remap interrupts.
    NoRemapping,
    /// The kernel kept no TPM interface.
    NoTpm,
    /// The TPM said the firmware did not start it.
    TpmNotStarted,
    /// The TPM gave no answer.
    TpmSilent,
}

/// What the boot shows about the install modes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verdict<'a> {
    pub strict: bool,
    pub no_iommu: bool,
    /// The IOMMU's miss, then the TPM's.
    pub misses: Vec<Miss>,
    /// The devices only test mode gave DMA, as they share an IOMMU group,
    /// so `strict` leaves them without it; listed only when the IOMMU
    /// misses nothing.
    pub dma_refused: Vec<&'a str>,
}

/// The verdict for the boot `log`, with `tpm_started` the TPM's answer to
/// whether the firmware started it (`None` when it gave none), as a
/// report's `[verdict]` fields: `strict` and `no-iommu` as `yes` or `no`,
/// then each minimum missed with its fix, then, when the IOMMU misses none,
/// under `dma-refused` the devices whose drivers cannot start in `strict`.
#[must_use]
pub fn verdict(log: &str, tpm_started: Option<bool>) -> Vec<(&'static str, String)> {
    text::fields(&decide(log, tpm_started))
}

/// Decides the verdict. `no-iommu` needs a machine whose firmware lists no
/// IOMMU, as the installer refuses it on one that does.
pub(crate) fn decide(log: &str, tpm_started: Option<bool>) -> Verdict<'_> {
    let iommu = kernel_line(log, "adkos: iommu units=");
    let listed = iommu.is_none_or(|line| !line.starts_with("0 "));
    let active = iommu.is_some_and(|line| has(line, "active=yes"));
    let remapping = kernel_line(log, "adkos: interrupt remapping=") == Some("yes");
    let iommu_miss = match (listed, active, remapping) {
        (false, _, _) => Some(Miss::NoIommu),
        (true, false, _) => Some(Miss::IommuStopped),
        (true, true, false) => Some(Miss::NoRemapping),
        (true, true, true) => None,
    };
    let tpm_miss = tpm_miss(log, tpm_started);
    let dma_refused = if iommu_miss.is_none() {
        log.lines()
            .filter_map(|line| line.strip_prefix("adkos: dma only in test mode for "))
            .collect()
    } else {
        Vec::new()
    };
    Verdict {
        strict: iommu_miss.is_none() && tpm_miss.is_none(),
        no_iommu: !listed && tpm_miss.is_none(),
        misses: iommu_miss.into_iter().chain(tpm_miss).collect(),
        dma_refused,
    }
}

/// What the machine misses for its TPM: an interface the kernel kept, which
/// answered that the firmware started it.
fn tpm_miss(log: &str, started: Option<bool>) -> Option<Miss> {
    match (crate::tpm_interface(log).as_deref(), started) {
        (None | Some("none"), _) => Some(Miss::NoTpm),
        (_, Some(true)) => None,
        (_, Some(false)) => Some(Miss::TpmNotStarted),
        (_, None) => Some(Miss::TpmSilent),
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
