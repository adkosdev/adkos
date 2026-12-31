//! A new password or recovery code for the open disk. The header with it is
//! on the disk, read back and proved, before the TPM forgets what the password
//! before needs, so a power loss at any point leaves the disk with one of the
//! two and always with a recovery code the person has: a new one replaces the
//! one before only once they typed its end back.
//!
//! Attack: `mutants user/src/volume_desk/renewing.rs`

use adkos_crypto::Secret;
use adkos_vault::Key;
use adkos_vault::disk_secret::{CODE, code_text, parse_code};
use adkos_vault::header::{Header, Kind as RecordKind, Slot};

use super::setup::{WRONG_CODE, is_end};
use super::{
    Answer, Disk, Failure, Machine, MachineSecret, NO_STORAGE, OldSeal, Revocation, Storage,
    Stored, VolumeDesk, check_password, owner_key, sealing, shown,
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
        self.desk.check_writable()?;
        let machine = self.machine()?;
        check_password(password, self.tpm.is_some())?;
        let (header, key) = self.prove_change(proof)?;
        let changed = self.with_password(&header, key.expose(), machine, password)?;
        self.store_changed(&header, &changed, key.expose())?;
        self.remove_old_revocation();
        self.anchor_soon();
        Ok(Answer::Done)
    }

    /// Makes a new recovery code for the open disk, once `proof` is its
    /// password or the code it has, and answers it. The disk does not change
    /// until [`Self::confirm_disk_code`].
    pub(super) fn new_disk_code(&mut self, proof: &str) -> Result<Answer, Failure> {
        self.desk.check_writable()?;
        self.prove_change(proof)?;
        let code = self.random_secret::<CODE>()?;
        let code = shown(code_text(code.expose()).expose())?;
        self.new_code = Some(Secret::new(code.expose().clone()));
        Ok(Answer::DiskCode(code))
    }

    /// Puts the recovery code last made in place of the one of the open disk,
    /// once `end` is its last group and `proof` still proves the owner; an
    /// empty `end` forgets it.
    pub(super) fn confirm_disk_code(&mut self, proof: &str, end: &str) -> Result<Answer, Failure> {
        if end.is_empty() {
            self.new_code = None;
            return Ok(Answer::Done);
        }
        let code = self.new_code.as_ref().ok_or("bad request")?.expose();
        if !is_end(end, code) {
            return Err(WRONG_CODE);
        }
        let code = parse_code(code.as_bytes()).ok_or("bad request")?;
        let (header, key) = self.prove_change(proof)?;
        let mut changed = header.clone();
        changed.remove_recovery_slots();
        self.add_recovery(&mut changed, key.expose(), code.expose())?;
        self.store_changed(&header, &changed, key.expose())?;
        self.new_code = None;
        self.anchor_soon();
        Ok(Answer::Done)
    }

    /// What [`Self::prove_open`] answers, unless the header may not be changed.
    fn prove_change(&mut self, proof: &str) -> Result<(Header, Secret<Key>), Failure> {
        if self.header_in_doubt {
            return Err(IN_DOUBT);
        }
        self.prove_open(proof)
    }

    /// The header of the open disk and its volume key, once `proof` is its
    /// password or its recovery code. On a boot that has no machine secret, as
    /// one the recovery code opened, only the code is.
    pub(super) fn prove_open(&mut self, proof: &str) -> Result<(Header, Secret<Key>), Failure> {
        let Disk::Open(header) = &self.disk else {
            return Err(NO_STORAGE);
        };
        let header = header.clone();
        let key = match self.machine() {
            Err(_) if parse_code(proof.as_bytes()).is_some() => {
                self.open_by_code(|code| header.recover(code), proof)?
            }
            machine => {
                let (system, attempts) = (&self.desk.system, &mut self.disk_attempts);
                owner_key(system, &header, attempts, proof, &machine?)?
            }
        };
        Ok((header, key))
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
