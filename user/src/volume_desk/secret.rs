//! The machine secret: sealed to the TPM and this boot, or kept by the seal a
//! volume has, with the Secure Boot key that writes the release index the
//! seal requires.
//!
//! Attack: `mutants user/src/volume_desk/secret.rs`

use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_gpt::installed::Mode;
use adkos_tpm::Hash;
use adkos_vault::header::{Header, Kind as RecordKind, SECRET};

use super::{
    Disk, Failure, Machine, OldSeal, Revocation, Seal, Storage, VolumeDesk, Writer, sealing,
};
use crate::chip::{Chip, MachineSecret, Pinned, Sealable, SealedBlob, WriterKey};
use crate::refusal::NOT_HELD;

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// The release index's writer the open volume's header records, with
    /// the key's blob the header holds when it is that key's. The header
    /// was authenticated when the volume opened, and the TPM checks the
    /// blob when it loads it.
    pub(super) fn writer_key(&self) -> Result<WriterKey, Failure> {
        let Disk::Open(header) = &self.disk else {
            return Err("disk closed");
        };
        let writer = header.record(RecordKind::Writer, 0).ok_or("no writer")?;
        let blob = header.record(RecordKind::WriterKey, 0);
        WriterKey::new(writer, blob, self.pinned.as_ref()).ok_or("not the release writer")
    }

    /// The mode this boot measured, `strict` without a TPM.
    pub(super) fn boot_mode(&mut self) -> Result<Mode, Failure> {
        let Some(tpm) = self.tpm.as_mut() else {
            return Ok(Mode::Strict);
        };
        tpm.mode()
    }

    /// A new machine secret for a seal: random with a TPM, and all zeros
    /// without one, where nothing seals it.
    pub(super) fn new_machine_secret(&mut self) -> Result<MachineSecret, Failure> {
        if self.tpm.is_none() {
            return Ok(Secret::new([0; SECRET]));
        }
        self.random_secret::<SECRET>()
    }

    /// The `machine` secret of the volume with `header`, sealed with `auth` to
    /// a new [revocation index](Self::define_revocation) and to the release
    /// index (see [TPM hardening](../../../docs/tpm.md#rollback)): the one the
    /// `old` seal's writer writes, as it stands, when this TPM holds it, or
    /// else one a [new writer](Self::new_writer) writes. When `old` names the
    /// boot it must be made on, a device on the TPM's bus that answers another
    /// one gets no seal.
    pub(super) fn fresh(
        &mut self,
        machine: MachineSecret,
        auth: &[u8],
        header: &Header,
        old: Option<OldSeal<'_>>,
    ) -> Result<Seal, Failure> {
        if self.tpm.is_none() {
            return Ok(Seal {
                machine,
                sealed: SealedBlob::default(),
                writer: None,
                revocation: 0,
                boot: None,
            });
        }
        let same_boot = old.as_ref().and_then(|old| old.boot);
        let kept = match old {
            Some(old) => self
                .kept_writer(&old)?
                .map(|kept| (kept, Pinned::of(old.sealed))),
            None => None,
        };
        if let Some((kept, _)) = &kept {
            self.release_lags = self.desk.system.enforced_release() != Some(kept.values);
        }
        let bank = kept.as_ref().and_then(|(_, pinned)| pinned.as_ref());
        let bank = bank.map(|pinned| pinned.profile.hash);
        let boot = self.tpm.as_mut().ok_or("gone")?.sealable(bank, false)?;
        if same_boot.is_some_and(|recorded| !boot.may_be(recorded)) {
            return Err("tampered");
        }
        let (writer, proved) = match kept {
            Some((kept, pinned)) => (kept, pinned.ok_or(NOT_HELD)?),
            None => self.proved_writer(boot.hash, boot.mode)?,
        };
        self.seal_with((machine, auth), boot, header, writer, &proved)
    }

    /// The `machine` secret of the volume with `header`, sealed with `auth` to
    /// `boot`, to the release index that `writer` writes and to a new
    /// [revocation index](Self::define_revocation), under the `proved` primary.
    pub(super) fn seal_with(
        &mut self,
        (machine, auth): (MachineSecret, &[u8]),
        boot: Sealable,
        header: &Header,
        writer: Writer,
        proved: &Pinned,
    ) -> Result<Seal, Failure> {
        let revocation = self.define_revocation(header, &writer, proved)?;
        let required = revocation.required(&writer.name, writer.values, 0);
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let sealed = tpm.seal((&machine, auth), &boot, required, None, proved)?;
        self.pinned = Pinned::of(&sealed.blob);
        Ok(Seal {
            machine,
            sealed,
            writer: Some(writer),
            revocation: revocation.number,
            boot: Some(boot),
        })
    }

    /// The writer the `old` seal's header records and the values its
    /// release index holds, while this TPM holds that index; `None` when it
    /// does not (see [`Chip::writer_release`]), so a new writer replaces it.
    /// Any other failure is answered, so the reseal fails and can be tried
    /// again rather than drop the key the firmware may trust.
    pub(super) fn kept_writer(&mut self, old: &OldSeal<'_>) -> Result<Option<Writer>, Failure> {
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        match tpm.writer_release(old.sealed, old.writer) {
            Ok(values) => Ok(Some(Writer {
                name: Vec::from(old.writer),
                blob: Vec::from(old.key),
                values,
            })),
            Err(NOT_HELD) => Ok(None),
            Err(failure) => Err(failure),
        }
    }

    /// A [new writer](Self::new_writer) under the storage primary of a seal
    /// on `hash`, once the TPM proves that it holds that primary beside its
    /// endorsement key, and the primary as proved: a first seal goes to no
    /// other.
    fn proved_writer(&mut self, hash: Hash, mode: Mode) -> Result<(Writer, Pinned), Failure> {
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let proved = tpm.proved_primary(hash, mode)?;
        Ok((self.new_writer(&proved)?, proved))
    }

    /// A new Secure Boot key, whose auth value is derived from the volume
    /// key, which the volume header keeps, created under the `proved`
    /// primary; it defines the release index again, writes it the values
    /// the loader enforced and is made persistent in place of any object at
    /// its handle.
    fn new_writer(&mut self, proved: &Pinned) -> Result<Writer, Failure> {
        let values = self
            .desk
            .system
            .enforced_release()
            .ok_or("release unknown")?;
        let auth = self.signing_auth.as_ref().ok_or("no signing auth")?;
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let blob = tpm.create_signing_key(auth.expose(), proved)?;
        let name = adkos_tpm::unpin(&blob).ok_or("corrupt signing key")?.name;
        let key = WriterKey::new(&name, Some(&blob), None).ok_or("corrupt signing key")?;
        tpm.define_release(&key, auth.expose(), values)?;
        Ok(Writer { name, blob, values })
    }

    /// Whether the TPM can release `sealed` once its auth value is known; a
    /// machine without a TPM always can.
    pub(super) fn ready(&mut self, sealed: &[u8]) -> Result<(), Failure> {
        self.tpm.as_mut().map_or(Ok(()), |tpm| tpm.ready(sealed))
    }

    pub(super) fn release(&mut self, sealed: &[u8], auth: &[u8]) -> Result<MachineSecret, Failure> {
        if sealed.is_empty() {
            return Ok(Secret::new([0; SECRET]));
        }
        let secret = self
            .tpm
            .as_mut()
            .ok_or("tpm missing")?
            .release(sealed, auth)?;
        self.pinned = Pinned::of(sealed);
        Ok(secret)
    }
}

/// `header` with the object of every password slot of the TPM sealed again
/// to the `values` its `writer` gave the release index, or also to those a
/// raise moves it to, each with its own bit and the auth value that the
/// `machine` secret keeps for it.
pub(super) fn seal_slots(
    tpm: &mut impl Chip,
    header: &Header,
    machine: &MachineSecret,
    writer: &[u8],
    (values, raised): ((u64, u64), Option<(u64, u64)>),
    pinned: &Pinned,
) -> Result<Header, Failure> {
    let boot = tpm.sealable(Some(pinned.profile.hash), false)?;
    let profile = header.tpm_profile().ok_or("tampered")?;
    let revocation = Revocation::of(header, &profile);
    let mut changed = header.clone();
    for slot in header.slots(RecordKind::TpmPassword) {
        let auth = header.slot_auth(slot.id(), machine).ok_or("tampered")?;
        let kept = slot.sealed().ok_or("tampered")?;
        let required = revocation.required(writer, values, kept.bit);
        if !boot.is_sealed_by(&kept.branches, required) {
            return Err("tampered");
        }
        let sealed = tpm.seal((machine, auth.expose()), &boot, required, raised, pinned)?;
        sealing::slot(&sealed.blob, sealed.branches)
            .and_then(|sealed| changed.seal_again(slot.id(), sealed))
            .ok_or("corrupt seal")?;
    }
    Ok(changed)
}

/// The boot counter for a volume sealed again, and whether the volume
/// adopts its value: a counter of a TPM that `is_new` to the volume says
/// nothing about it, not even one a setup cut short left there, and on
/// the volume's own TPM only a counter that is gone is made again. One that
/// is there but cannot be read is not moved on: the volume would not follow
/// it, and would be out of step on every boot after.
pub(super) fn counter_for_reseal(
    tpm: &mut impl Chip,
    pinned: &Pinned,
    is_new: bool,
) -> Result<(u64, bool), Failure> {
    if is_new {
        tpm.define_counter()?;
    } else {
        match tpm.epoch(pinned) {
            Ok(epoch) => return Ok((epoch, false)),
            Err(failure) => {
                if !tpm.define_counter()? {
                    return Err(failure);
                }
            }
        }
    }
    Ok((tpm.advance(pinned)?, true))
}
