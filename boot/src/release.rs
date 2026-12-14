//! The key list version and security floor that `users` keeps in the TPM's
//! release index, which the loader reads, enforces and measures (see
//! [TPM hardening](../../docs/tpm.md#rollback)).
//!
//! Attack: pending COB-4, fuzz the boot handoff and the release index

use adkos_bootinfo::Release;

use crate::uefi::{Firmware, Status};

/// The PCR the loader extends with the values it read from the index.
pub const PCR: u32 = 14;
/// What the loader measures when it finds no index it can read.
const NO_INDEX: &[u8] = b"none";

/// The values in the index, or `None` without a TPM, without the index, or
/// with an answer that is not a successful read of it. The read uses the
/// owner's empty password and is not authenticated: the seal checks the
/// index inside the TPM.
pub fn read(firmware: &Firmware) -> Option<Release> {
    let mut buffer = [0; 64];
    Release::from_tpm(firmware.tpm(&Release::TPM_READ, &mut buffer)?)
}

/// Extends [`PCR`] with the values read from the index, or with
/// [`NO_INDEX`], so a seal made for other values does not open: `Ok(false)`
/// without TCG2.
pub fn measure(firmware: &Firmware, index: Option<Release>) -> Result<bool, Status> {
    match index {
        Some(release) => firmware.measure(PCR, &release.to_bytes(), b"adkos release index"),
        None => firmware.measure(PCR, NO_INDEX, b"adkos release index"),
    }
}
