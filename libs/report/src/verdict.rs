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
    /// The TPM may be a chip of its own and did not prove it is genuine
    /// with a certificate its maker's CA signs, checked by proved code.
    TpmUnproven,
}

/// What the boot shows about the install modes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub strict: bool,
    pub no_iommu: bool,
    pub unproven_tpm: bool,
    /// The IOMMU's miss, then the TPM's.
    pub misses: Vec<Miss>,
    /// The devices only test mode gave DMA, as they share an IOMMU group,
    /// so `strict` leaves them without it; listed only when the IOMMU
    /// misses nothing.
    pub dma_refused: Vec<Function>,
}

/// The verdict for the boot `log`, with `tpm_started` the TPM's answer to
/// whether the firmware started it (`None` when it gave none) and
/// `tpm_proven` whether it proved it is genuine or needs not, being inside
/// the processor, as a
/// report's `[verdict]` fields: `strict`, `no-iommu` and `unproven-tpm` as
/// `yes` or `no`,
/// then each minimum missed with its fix, then, when the IOMMU misses none,
/// under `dma-refused` the devices whose drivers cannot start in `strict`.
#[must_use]
pub fn verdict(
    log: &str,
    tpm_started: Option<bool>,
    tpm_proven: bool,
) -> Vec<(&'static str, String)> {
    text::fields(&decide(log, tpm_started, tpm_proven))
}

/// Decides the verdict. `no-iommu` needs a machine whose firmware lists no
/// IOMMU, as the installer refuses it on one that does. Without the IOMMU
/// record, the IOMMU counts as listed but not started, so `strict` fails
/// and `no-iommu` is not offered: the verdict fails closed. A TPM that may
/// be a chip and is not proven fails only `strict`, as the other modes seal
/// with it and say so; `unproven-tpm` needs what `strict` needs of the
/// IOMMU.
pub(crate) fn decide(log: &str, tpm_started: Option<bool>, tpm_proven: bool) -> Verdict {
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
    let tpm_miss = tpm_miss(log, tpm_started, tpm_proven);
    let dma_refused = if iommu_miss.is_none() {
        records::all::<DmaOnlyInTestMode>(log)
            .map(|record| record.device)
            .collect()
    } else {
        Vec::new()
    };
    let tpm_unproven_at_most = tpm_miss.is_none_or(|miss| miss == Miss::TpmUnproven);
    Verdict {
        strict: iommu_miss.is_none() && tpm_miss.is_none(),
        no_iommu: !listed && tpm_unproven_at_most,
        unproven_tpm: iommu_miss.is_none() && tpm_unproven_at_most,
        misses: iommu_miss.into_iter().chain(tpm_miss).collect(),
        dma_refused,
    }
}

/// What the machine misses for its TPM: an interface the kernel kept, which
/// answered that the firmware started it and is `proven` genuine.
fn tpm_miss(log: &str, started: Option<bool>, proven: bool) -> Option<Miss> {
    let kept = records::last::<Tpm>(log).is_some_and(|tpm| tpm.interface != TpmInterface::None);
    match (kept, started, proven) {
        (false, _, _) => Some(Miss::NoTpm),
        (true, Some(true), true) => None,
        (true, Some(true), false) => Some(Miss::TpmUnproven),
        (true, Some(false), _) => Some(Miss::TpmNotStarted),
        (true, None, _) => Some(Miss::TpmSilent),
    }
}
