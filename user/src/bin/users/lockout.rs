//! The TPM's lockout auth that the volume header keeps in record 11 under
//! the machine secret ([the final volume](../../../../docs/volume.md#the-tpms-lockout-auth)):
//! taken when the lockout hierarchy has none, once the disk stored the
//! header that keeps it, and set again when the TPM lost it.
//!
//! Attack: `fuzz tpm_responses`

#![forbid(unsafe_code)]

use core::fmt::Write;

use alloc::vec::Vec;

use adkos_vault::header::lockout::{Lockout, on_open};
use adkos_vault::header::{Header, Kind, Proved, SECRET, Secret32};
use adkos_vault::{Key, NONCE};

use super::{Failure, MachineSecret, Service, SessionKind, Text, Tpm};

impl Tpm {
    /// Whether the lockout hierarchy has an auth value.
    pub(super) fn lockout_owned(&mut self) -> Result<bool, Failure> {
        let answer = self.call(&adkos_tpm::permanent())?;
        adkos_tpm::lockout_owned(&answer).map_err(|_| "unreadable")
    }

    /// Gives the lockout hierarchy `auth` through an HMAC session salted to
    /// the primary that `blob`, the volume's seal, pins, so the value never
    /// crosses the bus in clear. The change is taken as done only with the
    /// TPM's HMAC over its answer.
    fn set_lockout_auth(&mut self, blob: &[u8], auth: &Secret32) -> Result<(), Failure> {
        let sealed = adkos_tpm::unpin(blob).ok_or("corrupt seal")?;
        let primary = self.primary(sealed.profile)?;
        let changed = if sealed.pinned == primary.name {
            self.change_lockout_auth(&primary, sealed.profile.hash, auth.expose())
        } else {
            Err("tpm key changed")
        };
        let _ = self.call(&adkos_tpm::flush(primary.handle));
        changed
    }

    fn change_lockout_auth(
        &mut self,
        primary: &adkos_tpm::Primary,
        hash: adkos_tpm::Hash,
        auth: &[u8],
    ) -> Result<(), Failure> {
        let nonce = Self::nonce(hash)?;
        let session = self.start_session(primary, hash, SessionKind::Hmac)?;
        let answer = self.call(&adkos_tpm::change_lockout_auth(&session, &nonce, auth));
        let proved = adkos_tpm::with_auth(&session, auth);
        let changed = answer.and_then(|answer| {
            adkos_tpm::lockout_changed(&answer, &proved, &nonce).map_err(|_| "refused")
        });
        if changed.is_err() {
            let _ = self.call(&adkos_tpm::flush(session.handle));
        }
        changed
    }
}

impl Service {
    /// The lockout auth to set once the disk stores `header`, of a volume
    /// open with the `machine` secret: a new one written into `header` when
    /// neither the TPM nor the header has one, or the header's when the TPM
    /// lost it. `None` when the TPM keeps a value or cannot say, which the
    /// console is told.
    pub(super) fn lockout_to_set(
        &mut self,
        header: &mut Header,
        machine: &MachineSecret,
    ) -> Option<Secret32> {
        let owned = self
            .tpm
            .as_mut()?
            .lockout_owned()
            .inspect_err(|failure| report(failure));
        let recorded = header.lockout_auth(machine);
        match on_open(recorded.is_some(), owned.ok()?) {
            Lockout::Keep => None,
            Lockout::SetAgain => recorded,
            Lockout::Take => {
                let auth = self
                    .random_secret::<SECRET>()
                    .inspect_err(|failure| report(failure));
                let nonce = self
                    .random_secret::<NONCE>()
                    .inspect_err(|failure| report(failure));
                let (auth, nonce) = (auth.ok()?, nonce.ok()?);
                header.set_lockout_auth(&auth, machine, nonce.expose());
                Some(auth)
            }
        }
    }

    /// The lockout auth to set once the disk accepts the opened volume's
    /// `header`, as [`Self::lockout_to_set`] answers it, and whether it was
    /// written: a new value goes into `header` and the copy `stored` for the
    /// disk to store, and is set only if the disk stores it; when the header
    /// has no room left for it, into neither, which the console is told.
    pub(super) fn lockout_on_open(
        &mut self,
        header: &mut Header,
        stored: &mut Option<(usize, Vec<u8>)>,
        proved: &Proved<'_>,
        key: &Key,
        machine: &MachineSecret,
    ) -> Option<(Secret32, bool)> {
        let mut taken = header.clone();
        let auth = self.lockout_to_set(&mut taken, machine)?;
        let kept = |header: &Header| header.record(Kind::LockoutAuth, 0).map(Vec::from);
        let written = kept(&taken) != kept(header);
        if written {
            let replaced = proved.replace(&taken, key);
            *stored = Some(replaced.or_else(|| {
                report("header full");
                None
            })?);
            *header = taken;
        }
        Some((auth, written))
    }

    /// Sets `auth` as the TPM's lockout auth, with the volume's seal `blob`,
    /// and tells the console whether it did.
    pub(super) fn set_lockout(&mut self, blob: &[u8], auth: Option<Secret32>) {
        let (Some(tpm), Some(auth)) = (self.tpm.as_mut(), auth) else {
            return;
        };
        match tpm.set_lockout_auth(blob, &auth) {
            Ok(()) => super::report("users lockout set"),
            Err(failure) => report(failure),
        }
    }
}

/// Tells the console why the lockout hierarchy did not get its limits or the
/// value the header keeps.
pub(super) fn report(failure: Failure) {
    let mut line = Text::<64>::new();
    let _ = write!(line, "users lockout open reason={failure}");
    super::report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
}
