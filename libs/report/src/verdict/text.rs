//! How a verdict reads in a report: `strict`, `no-iommu` and
//! `unproven-tpm` as `yes` or `no`, then each minimum missed with how to
//! fix it, then the devices `strict` leaves without DMA, each value within
//! a report value's 96 bytes.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use super::{Miss, Verdict};
use crate::records::Function;

/// The keys of the verdict section: whether each install mode would work,
/// then each minimum the machine misses, with how to fix it.
pub const VERDICT_KEYS: &[&str] = &[
    "strict",
    "no-iommu",
    "unproven-tpm",
    "iommu",
    "interrupt-remapping",
    "tpm",
    "dma-refused",
];

/// Why the devices under `dma-refused` get no DMA outside test mode: the
/// IOMMU cannot hold them apart, as in a group the hardware cannot split,
/// or at all, as a legacy virtio device that bypasses it.
const NOT_ISOLATED: &str = ": DMA only in test mode, not isolated";

/// The most bytes of device addresses `dma-refused` names before it
/// counts the rest, so that its value fits a report's 96 bytes.
const LISTED: usize = 23;

/// The longest count of the devices `dma-refused` does not name.
const MOST_UNLISTED: &str = " and 18446744073709551615 more";

const _: () = assert!(LISTED + MOST_UNLISTED.len() + NOT_ISOLATED.len() <= crate::MAX_VALUE);

/// The key a miss goes under, and how to fix it.
const fn fix(miss: Miss) -> (&'static str, &'static str) {
    match miss {
        Miss::NoIommu => (
            "iommu",
            "turn on the IOMMU (VT-d, AMD-Vi or SMMU) in the firmware settings, or install in no-iommu mode",
        ),
        Miss::IommuStopped => (
            "iommu",
            "the firmware lists an IOMMU the kernel could not start: update the firmware",
        ),
        Miss::NoRemapping => (
            "interrupt-remapping",
            "turn on interrupt remapping in the firmware's IOMMU settings, or update the firmware",
        ),
        Miss::NoTpm => (
            "tpm",
            "turn on the TPM 2.0 (fTPM, PTT or a discrete TPM) in the firmware settings",
        ),
        Miss::TpmNotStarted => (
            "tpm",
            "the firmware did not start the TPM: update the firmware, or turn the TPM off and on again",
        ),
        Miss::TpmSilent => ("tpm", "the TPM did not answer: update the firmware"),
        Miss::TpmUnproven => (
            "tpm",
            "TPM may be a chip and proves no maker (see ek-chain): only no-iommu and unproven-tpm take it",
        ),
    }
}

/// The `[verdict]` fields of `verdict`.
pub(super) fn fields(verdict: &Verdict) -> Vec<(&'static str, String)> {
    let answer = |yes: bool| String::from(if yes { "yes" } else { "no" });
    let mut fields = Vec::from([
        ("strict", answer(verdict.strict)),
        ("no-iommu", answer(verdict.no_iommu)),
        ("unproven-tpm", answer(verdict.unproven_tpm)),
    ]);
    fields.extend(verdict.misses.iter().map(|&miss| {
        let (key, fix) = fix(miss);
        (key, String::from(fix))
    }));
    let refused = dma_refused(&verdict.dma_refused);
    fields.extend(refused.map(|devices| ("dma-refused", devices)));
    fields
}

/// `devices` as `00:14.0,03:00.3: why`, or `None` when there are none.
/// Devices past `LISTED` bytes are only counted.
fn dma_refused(devices: &[Function]) -> Option<String> {
    let mut listed = String::new();
    let mut unlisted = 0_usize;
    for device in devices.iter().map(Function::to_string) {
        let comma = usize::from(!listed.is_empty());
        let length = listed
            .len()
            .saturating_add(comma)
            .saturating_add(device.len());
        if length <= LISTED {
            if comma == 1 {
                listed.push(',');
            }
            listed.push_str(&device);
        } else {
            unlisted = unlisted.saturating_add(1);
        }
    }
    let mut value = with_unlisted(listed, unlisted)?;
    value.push_str(NOT_ISOLATED);
    Some(value)
}

/// The `listed` devices followed by how many were `unlisted`, or `None`
/// when there are no devices at all.
fn with_unlisted(mut listed: String, unlisted: usize) -> Option<String> {
    match (listed.is_empty(), unlisted) {
        (true, 0) => return None,
        (true, _) => listed = alloc::format!("{unlisted} devices"),
        (false, 0) => {}
        (false, _) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing to a `String` never fails"
            )]
            let _ = write!(listed, " and {unlisted} more");
        }
    }
    Some(listed)
}
