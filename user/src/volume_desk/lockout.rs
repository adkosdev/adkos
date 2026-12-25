//! The TPM's lockout auth that the volume header keeps in record 11 under
//! the machine secret ([the final volume](../../../docs/volume.md#the-tpms-lockout-auth)):
//! taken when the lockout hierarchy has none, once the disk stored the
//! header that keeps it, and set again when the TPM lost it.
//!
//! Attack: `mutants user/src/volume_desk/lockout.rs`

use alloc::vec::Vec;

use adkos_vault::header::lockout::{Lockout, on_open};
use adkos_vault::header::{Header, Kind, Proved, SECRET, Secret32};
use adkos_vault::{Key, NONCE};

use super::{Failure, Machine, Storage, VolumeDesk};
use crate::account_desk::System;
use crate::chip::{Chip, MachineSecret};

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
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
            .inspect_err(|failure| report(&self.desk.system, failure));
        let recorded = header.lockout_auth(machine);
        match on_open(recorded.is_some(), owned.ok()?) {
            Lockout::Keep => {
                if recorded.is_none() {
                    report(&self.desk.system, "held by another value");
                }
                None
            }
            Lockout::SetAgain => recorded,
            Lockout::Take => {
                let auth = self
                    .random_secret::<SECRET>()
                    .inspect_err(|failure| report(&self.desk.system, failure));
                let nonce = self
                    .random_secret::<NONCE>()
                    .inspect_err(|failure| report(&self.desk.system, failure));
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
                report(&self.desk.system, "header full");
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
            Ok(()) => self.desk.system.say(format_args!("users lockout set")),
            Err(failure) => report(&self.desk.system, failure),
        }
    }
}

/// Tells the console why the lockout hierarchy did not get its limits or the
/// value the header keeps.
pub fn report(system: &impl System, failure: Failure) {
    system.say(format_args!("users lockout open reason={failure}"));
}
