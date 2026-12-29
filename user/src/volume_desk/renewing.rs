//! A new password for the open disk. The header with it is on the disk, read
//! back and proved, before the TPM forgets what the password before needs, so
//! a power loss at any point leaves the disk with one of the two and always
//! with its recovery code.
//!
//! Attack: `mutants user/src/volume_desk/renewing.rs`

use adkos_vault::Key;
use adkos_vault::header::{Header, Kind as RecordKind, Slot};

use super::{
    Answer, Disk, Failure, Machine, MachineSecret, NO_STORAGE, OldSeal, Revocation, Storage,
    Stored, VolumeDesk, is_password, owner_key, sealing,
};
use crate::chip::{Chip, Pinned};
use crate::refusal::NOT_HELD;

/// The disk may hold a header that `users` did not see it store: nothing
/// changes it again until the next boot, which finds out.
const IN_DOUBT: Failure = "disk header in doubt";

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// Replaces the password of the open disk with `password`, once `proof`
    /// is the one it has or the recovery code. With a TPM, the seal of the new
    /// one needs a new revocation index, and the index before is deleted, so
    /// no copy of the header from before opens with the old password. Without
    /// a TPM such a copy still does.
    pub(super) fn renew_disk(&mut self, proof: &str, password: &str) -> Result<Answer, Failure> {
        let machine = self.machine()?;
        let Disk::Open(header) = &self.disk else {
            return Err(NO_STORAGE);
        };
        if !is_password(password) {
            return Err("weak password");
        }
        if self.header_in_doubt {
            return Err(IN_DOUBT);
        }
        let header = header.clone();
        let system = &self.desk.system;
        let key = owner_key(system, &header, &mut self.disk_attempts, proof, &machine)?;
        let changed = self.with_password(&header, key.expose(), machine, password)?;
        self.store_changed(&header, &changed, key.expose())?;
        self.remove_old_revocation();
        self.anchor_soon();
        Ok(Answer::Done)
    }

    /// The open volume's `header` with `password` in place of the one it has,
    /// sealed to what the TPM opened its seal to on this boot, and to nothing
    /// else, whatever a device on the TPM's bus answers now.
    fn with_password(
        &mut self,
        header: &Header,
        key: &Key,
        machine: MachineSecret,
        password: &str,
    ) -> Result<Header, Failure> {
        let typed = self.new_secret(password.as_bytes())?;
        let seal = if self.tpm.is_none() {
            self.fresh(machine, &[], header, None)?
        } else {
            let (slot, profile) = (header.disk_slot(), header.tpm_profile());
            let sealed = sealing::kept(slot.as_ref(), profile.as_ref());
            let record = |kind| header.record(kind, 0).ok_or("tampered");
            let old = OldSeal {
                sealed: &sealed,
                writer: record(RecordKind::Writer)?,
                key: record(RecordKind::WriterKey)?,
                boot: None,
            };
            let writer = self.kept_writer(&old)?.ok_or(NOT_HELD)?;
            if self.desk.system.enforced_release() != Some(writer.values) {
                return Err(super::NOT_RAISED);
            }
            let kept = slot.as_ref().and_then(Slot::sealed).ok_or("tampered")?;
            let revocation = Revocation::of(header, &profile.ok_or("tampered")?);
            let required = revocation.required(&writer.name, writer.values, kept.bit);
            let proved = Pinned::of(&sealed).ok_or("tampered")?;
            let tpm = self.tpm.as_mut().ok_or("gone")?;
            let boot = tpm.sealable(Some(proved.profile.hash), true)?;
            if !boot.is_sealed_by(&kept.branches, required) {
                return Err("tampered");
            }
            let auth = typed.factor.auth();
            self.seal_with((machine, auth.expose()), boot, header, writer, &proved)?
        };
        let mut changed = header.clone();
        self.fill_header(&mut changed, key, &typed, &seal)?;
        Ok(changed)
    }

    /// Has `files` put `changed` in place of `header` on the disk, and checks
    /// that the disk then holds it.
    fn store_changed(
        &mut self,
        header: &Header,
        changed: &Header,
        key: &Key,
    ) -> Result<(), Failure> {
        let held = self.held()?;
        let copies = held.read()?;
        let proved = copies
            .prove_ready(key)
            .filter(|proved| proved.header().says_the_same(header))
            .ok_or("tampered")?;
        let (place, bytes) = proved.replace(changed, key).ok_or("too large")?;
        let place = u8::from(place != 0);
        self.header_in_doubt = true;
        self.desk.files.replace_header(place, &bytes)?;
        let held = self.held()?;
        let copies = held.read()?;
        let stored = copies
            .prove_ready(key)
            .map(|proved| proved.header())
            .filter(|stored| stored.says_the_same(changed))
            .ok_or(IN_DOUBT)?;
        self.disk = Disk::Open(stored.clone());
        self.header_in_doubt = false;
        Ok(())
    }

    fn held(&self) -> Result<Stored, Failure> {
        let (copies, partition) = self.desk.files.headers()?;
        Ok(Stored { copies, partition })
    }
}
