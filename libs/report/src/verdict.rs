//! Whether the machine meets the minimums of the `strict` install mode and
//! of `no-iommu`, as the installer checks them, and the devices that
//! `strict` leaves without DMA, from the kernel's records in a boot log (see
//! [`records`]) and what the TPM answered. Two minimums never reach a verdict: the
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

use crate::records::{self, DmaOnlyInTestMode, Function, Iommu, Remapping, Tpm, TpmInterface};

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
pub(crate) struct Verdict {
    pub strict: bool,
    pub no_iommu: bool,
    /// The IOMMU's miss, then the TPM's.
    pub misses: Vec<Miss>,
    /// The devices only test mode gave DMA, as they share an IOMMU group,
    /// so `strict` leaves them without it; listed only when the IOMMU
    /// misses nothing.
    pub dma_refused: Vec<Function>,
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
/// IOMMU, as the installer refuses it on one that does. Without the IOMMU
/// record, the IOMMU counts as listed but not started, so `strict` fails
/// and `no-iommu` is not offered: the verdict fails closed.
pub(crate) fn decide(log: &str, tpm_started: Option<bool>) -> Verdict {
    let (listed, active) = match records::first::<Iommu>(log) {
        Some(iommu) => (iommu.units != 0, iommu.active),
        None => (true, false),
    };
    let remapping = records::first::<Remapping>(log).is_some_and(|record| record.on);
    let iommu_miss = match (listed, active, remapping) {
        (false, _, _) => Some(Miss::NoIommu),
        (true, false, _) => Some(Miss::IommuStopped),
        (true, true, false) => Some(Miss::NoRemapping),
        (true, true, true) => None,
    };
    let tpm_miss = tpm_miss(log, tpm_started);
    let dma_refused = if iommu_miss.is_none() {
        records::all::<DmaOnlyInTestMode>(log)
            .map(|record| record.device)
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
    let kept = records::last::<Tpm>(log).is_some_and(|tpm| tpm.interface != TpmInterface::None);
    match (kept, started) {
        (false, _) => Some(Miss::NoTpm),
        (true, Some(true)) => None,
        (true, Some(false)) => Some(Miss::TpmNotStarted),
        (true, None) => Some(Miss::TpmSilent),
    }
}
