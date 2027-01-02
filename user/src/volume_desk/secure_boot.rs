//! The machine's own Secure Boot key, with what the open volume and the TPM
//! hold of it.
//!
//! Attack: `mutants user/src/volume_desk/secure_boot.rs`

use adkos_tpm::MODULUS;

use super::{Failure, Machine, Storage, VolumeDesk};
use crate::chip::{Chip, WriterKey};
use crate::own_key::{self, OwnKey};

/// The Secure Boot key `writer` in the TPM, used with its auth value.
struct Held<'a, T> {
    tpm: &'a mut T,
    writer: WriterKey,
    auth: &'a [u8],
}

impl<T: Chip> OwnKey for Held<'_, T> {
    fn modulus(&mut self) -> Result<[u8; MODULUS], Failure> {
        self.tpm.modulus(&self.writer)
    }

    fn sign(&mut self, digest: &[u8; 32]) -> Result<[u8; MODULUS], Failure> {
        self.tpm.sign(&self.writer, self.auth, digest)
    }
}

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// [`own_key::warn`], for the open volume.
    pub(super) fn warn_of_secure_boot(&mut self) {
        let writer = self.writer_key();
        own_key::warn(
            &self.desk.system,
            self.tpm.as_mut(),
            writer
                .as_ref()
                .map(|key| &key.name[..])
                .map_err(|failure| *failure),
            self.staging_key.as_ref().map(|key| &key.expose()[..]),
        );
    }

    /// [`own_key::certify_and_stage`] with the key the volume header names. Its auth
    /// value is derived from the volume key, which a reseal keeps, so the
    /// key outlives the machine secret on an encrypted volume. A volume that is
    /// only read keeps the certificate it has, and the disk what was staged.
    pub(super) fn certify_and_stage(&mut self) {
        let writer = self.writer_key();
        let (Some(tpm), Some(auth)) = (&mut self.tpm, self.signing_auth.as_ref()) else {
            return;
        };
        let auth = &auth.expose()[..];
        own_key::certify_and_stage(
            self.machine.is_ok() && self.desk.check_writable().is_ok(),
            &self.desk.system,
            &self.desk.files,
            writer.map(|writer| Held { tpm, writer, auth }),
            self.staging_key.as_ref().map(|key| &key.expose()[..]),
        );
    }

    /// [`own_key::under_staged_keys`]; no boot without a TPM is.
    pub(super) fn boot_under_staged_keys(
        &mut self,
        recorded: Option<&[u8]>,
        writer: &[u8],
        staging_key: Option<&[u8]>,
    ) -> bool {
        self.tpm.as_mut().is_some_and(|tpm| {
            own_key::under_staged_keys(&self.desk.system, tpm, recorded, writer, staging_key)
        })
    }
}
