//! The warnings the kernel shows at the start of a boot that is not a
//! normal one: test mode, an install mode besides `strict`, or an unknown
//! one.
//!
//! Attack: none, fixed text the kernel prints

/// Shown at the start of a boot in test mode, which is for diagnosis only.
pub(crate) const TEST_MODE_WARNING: &str = "adkos: test mode, not secure: for diagnosis only; \
disks and accounts stay closed";
/// Shown at the start of every boot of a disk installed in `no-iommu` mode,
/// and of an install image on a machine without an IOMMU.
pub(crate) const NO_IOMMU_WARNING: &str =
    "adkos: no-iommu mode, not secure: any device or its driver can reach all memory";
/// Shown at the start of every boot of a disk installed in `unproven-tpm`
/// mode.
pub(crate) const UNPROVEN_TPM_WARNING: &str = "adkos: unproven-tpm mode, not fully secure: the TPM need not \
prove it is genuine, so a device on its bus could have read the disk's secret at install, \
or can block its writes so that an older release boots";
/// Shown at the start of a boot whose disk names an unknown install mode.
pub(crate) const UNKNOWN_MODE_WARNING: &str =
    "adkos: unknown install mode: disks and accounts stay closed";
