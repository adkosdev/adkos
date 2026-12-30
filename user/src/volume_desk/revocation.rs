//! The TPM index that a volume's seals need, one for each time the volume is
//! sealed ([the final volume](../../../docs/volume.md#revoking-a-slot)): the
//! index of the seal before is deleted, so an older copy of the header opens
//! no more.
//!
//! Attack: `mutants user/src/volume_desk/revocation.rs`

use adkos_bytes::be;
use adkos_tpm::Requirement;
use adkos_tpm::revocation::{HANDLES, Index, next_handle};
use adkos_vault::header::{Header, TpmProfile};

use super::{Disk, Failure, Machine, Storage, VolumeDesk, Writer};
use crate::chip::{Chip, Pinned, WriterKey};

/// The revocation index of a volume's seals: its handle, its number and what
/// sets it apart from those of other volumes and numbers.
pub(super) struct Revocation {
    handle: u32,
    pub(super) number: u32,
    reference: [u8; 32],
}

impl Revocation {
    /// The index the seals of `header` need, by its `profile`.
    pub(super) fn of(header: &Header, profile: &TpmProfile) -> Self {
        Self::new(header, profile.revocation_index, profile.revocation_number)
    }

    fn new(header: &Header, handle: u32, number: u32) -> Self {
        Self {
            handle,
            number,
            reference: header.revocation_reference(number),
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
    /// `writer` under the `pinned` primary writes. Its random number keeps any
    /// index before it from ever coming back. The index of the seals it has
    /// stays until [`Self::remove_old_revocation`].
    pub(super) fn define_revocation(
        &mut self,
        header: &Header,
        writer: &Writer,
        pinned: &Pinned,
    ) -> Result<Revocation, Failure> {
        let number = be::u32(self.random()?).max(1);
        let own = header.tpm_profile().map(|profile| profile.revocation_index);
        let key = WriterKey::new(&writer.name, Some(&writer.blob), Some(pinned))
            .ok_or("corrupt signing key")?;
        let auth = self.signing_auth.as_ref().ok_or("no signing auth")?;
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let next = Revocation::new(header, handle_for_reseal(tpm, own)?, number);
        tpm.define_revocation(&key, auth.expose(), &next.index(&writer.name))?;
        Ok(next)
    }

    /// [`Self::remove_replaced_revocation`], once the volume was accepted with
    /// its machine secret, to be written too.
    pub(super) fn remove_old_revocation(&mut self) {
        if self.machine.is_ok() && self.desk.check_writable().is_ok() {
            self.remove_replaced_revocation();
        }
    }

    /// Deletes the index that the open volume's header does not name: after a
    /// reseal, that of the seals replaced.
    pub(super) fn remove_replaced_revocation(&mut self) {
        let (Some(tpm), Disk::Open(header)) = (&mut self.tpm, &self.disk) else {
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

/// The handle for the index that follows the one a header has at `own`, or
/// at none: the other one, unless that is taken and `own` is free. Then the
/// header is an older copy, or lost its index, and the one taken may belong to
/// the copy that the disk's owner wants back.
fn handle_for_reseal(tpm: &mut impl Chip, own: Option<u32>) -> Result<u32, Failure> {
    let [first, second] = HANDLES;
    let own = own.filter(|handle| *handle == first).unwrap_or(second);
    let other = next_handle(own);
    let is_older = tpm.revocation_is_taken(other)? && !tpm.revocation_is_taken(own)?;
    Ok(if is_older { own } else { other })
}
