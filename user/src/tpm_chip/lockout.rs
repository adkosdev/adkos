//! The TPM's count of wrong auth values, and the auth value of the lockout
//! hierarchy that resets it.
//!
//! Attack: `fuzz tpm_responses`, `mutants user/src/tpm_chip/lockout.rs`

use adkos_tpm::Hash;
use adkos_vault::header::Secret32;

use super::{Failure, SessionKind, TpmChip};
use crate::tpm::Device;
use crate::volume_desk::{Machine, report_lockout};

/// Wrong auth values the TPM takes before it refuses: enough for typing
/// mistakes and for the boots after a power loss, which the TPM counts as
/// one each.
pub(super) const MAX_TRIES: u32 = 32;
/// Seconds of TPM uptime after which one wrong auth value is forgiven.
const FORGIVE_AFTER: u32 = 600;
/// Seconds the lockout hierarchy waits after a wrong auth value of its own.
const LOCKOUT_RECOVERY: u32 = 86_400;

impl<D: Device, S: Machine> TpmChip<D, S> {
    /// Whether the lockout hierarchy has an auth value.
    pub(super) fn lockout_owned(&mut self) -> Result<bool, Failure> {
        let answer = self.call(&adkos_tpm::permanent())?;
        adkos_tpm::lockout_owned(&answer).map_err(|_| "unreadable")
    }

    /// Gives the lockout hierarchy `auth` through an HMAC session salted to
    /// the primary that `blob`, the volume's seal, pins, so the value never
    /// crosses the bus in clear. The change is taken as done only with the
    /// TPM's HMAC over its answer.
    pub(super) fn set_lockout_auth(&mut self, blob: &[u8], auth: &Secret32) -> Result<(), Failure> {
        let sealed = adkos_tpm::unpin(blob).ok_or("corrupt seal")?;
        let primary = self.primary(sealed.profile)?;
        let changed = if sealed.pinned == primary.name {
            self.change_lockout_auth(&primary, sealed.profile.hash, auth.expose())
        } else {
            Err("tpm key changed")
        };
        self.device.flush(primary.handle);
        changed
    }

    fn change_lockout_auth(
        &mut self,
        primary: &adkos_tpm::Primary,
        hash: Hash,
        auth: &[u8],
    ) -> Result<(), Failure> {
        let nonce = self.nonce(hash)?;
        let session = self.start_session(primary, hash, SessionKind::Hmac)?;
        let answer = self.call(&adkos_tpm::change_lockout_auth(&session, &nonce, auth));
        let proved = adkos_tpm::with_auth(&session, auth);
        let changed = answer.and_then(|answer| {
            adkos_tpm::lockout_changed(&answer, &proved, &nonce).map_err(|_| "refused")
        });
        if changed.is_err() {
            self.device.flush(session.handle);
        }
        changed
    }

    /// Limits wrong auth values with [`Self::limit_attempts`] on every seal
    /// and every release, and tells the console when that fails.
    pub(super) fn keep_attempts_limited(&mut self) {
        if let Err(failure) = self.limit_attempts() {
            report_lockout(&self.system, failure);
        }
    }

    /// Makes the TPM count wrong auth values: [`MAX_TRIES`] before it
    /// refuses, one forgiven every [`FORGIVE_AFTER`] seconds. A TPM whose
    /// lockout hierarchy has an auth value is left as it is; one without is
    /// given the value the volume header keeps.
    fn limit_attempts(&mut self) -> Result<(), Failure> {
        if self.lockout_owned()? {
            return Ok(());
        }
        let limits = adkos_tpm::lockout_parameters(MAX_TRIES, FORGIVE_AFTER, LOCKOUT_RECOVERY);
        adkos_tpm::done(&self.call(&limits)?).map_err(|_| "refused")
    }
}
