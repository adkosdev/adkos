//! The TPM index that a volume's seals need, one for each time the volume is
//! sealed ([the final volume](../../../docs/volume.md#revoking-a-slot)): the
//! index of the seal before is deleted, so an older copy of the header opens
//! no more.
//!
//! Attack: `mutants user/src/volume_desk/revocation.rs`

use adkos_tpm::Requirement;
use adkos_tpm::revocation::{Index, next_handle};
use adkos_vault::header::{Header, TpmProfile};

use super::{Disk, Failure, Machine, Storage, VolumeDesk, Writer};
use crate::chip::{Chip, Pinned, WriterKey};

/// The revocation index of a volume's seals: its handle, its generation and
/// what sets it apart from those of other volumes and generations.
pub(super) struct Revocation {
    pub(super) handle: u32,
    pub(super) generation: u32,
    reference: [u8; 32],
}

impl Revocation {
    /// The index the seals of `header` need, by its `profile`.
    pub(super) fn of(header: &Header, profile: &TpmProfile) -> Self {
        Self::new(
            header,
            profile.revocation_index,
            profile.revocation_generation,
        )
    }

    /// The index to define for new seals of the volume with `header`: of the
    /// next generation, at the handle its own does not take. `None` past the
    /// last generation.
    fn next(header: &Header) -> Option<Self> {
        let (handle, generation) = header.tpm_profile().map_or((0, 0), |profile| {
            (profile.revocation_index, profile.revocation_generation)
        });
        let generation = generation.checked_add(1)?;
        Some(Self::new(header, next_handle(handle), generation))
    }

    fn new(header: &Header, handle: u32, generation: u32) -> Self {
        Self {
            handle,
            generation,
            reference: header.revocation_reference(generation),
        }
    }

    fn index<'a>(&'a self, writer: &'a [u8]) -> Index<'a> {
        Index {
            handle: self.handle,
            writer,
            reference: &self.reference,
        }
    }

    /// What a seal requires: the release index at `values`, and `bit` of this
    /// index clear, both written by the key named `writer`.
    pub(super) fn required<'a>(
        &'a self,
        writer: &'a [u8],
        values: (u64, u64),
        bit: u8,
    ) -> Requirement<'a> {
        Requirement {
            values,
            revocation: self.index(writer),
            bit,
        }
    }
}

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// Defines the index for new seals of the volume with `header`, which the
    /// `writer` under the `pinned` primary writes. The index of the seals it
    /// has stays until [`Self::remove_old_revocation`].
    pub(super) fn define_revocation(
        &mut self,
        header: &Header,
        writer: &Writer,
        pinned: &Pinned,
    ) -> Result<Revocation, Failure> {
        let next = Revocation::next(header).ok_or("sealed too often")?;
        let key = WriterKey::new(&writer.name, Some(&writer.blob), Some(pinned))
            .ok_or("corrupt signing key")?;
        let auth = self.signing_auth.as_ref().ok_or("no signing auth")?;
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        tpm.define_revocation(&key, auth.expose(), &next.index(&writer.name))?;
        Ok(next)
    }

    /// Deletes the index that the open volume's header does not name, once
    /// the volume was accepted: after a reseal, that of the seals replaced.
    pub(super) fn remove_old_revocation(&mut self) {
        let (Some(tpm), Disk::Open(header), Ok(_)) = (&mut self.tpm, &self.disk, &self.machine)
        else {
            return;
        };
        let Some(profile) = header.tpm_profile() else {
            return;
        };
        if let Err(failure) = tpm.remove_revocation(next_handle(profile.revocation_index)) {
            self.desk.system.say(format_args!(
                "users warning replaced seals may still open reason={failure}"
            ));
        }
    }
}
