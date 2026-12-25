//! The proof that the TPM is the one its endorsement key names, and that a
//! manufacturer made it.
//!
//! Attack: `fuzz tpm_responses`, `mutants user/src/tpm_chip/genuine.rs`

use alloc::vec::Vec;

use adkos_gpt::installed::Mode;
use adkos_tpm::{Hash, endorsement, genuine, manufacturers};

use super::{Failure, TpmChip};
use crate::chip::Pinned;
use crate::tpm::{self, Device};
use crate::volume_desk::Machine;

/// The TPM did not give back a credential made for its endorsement key and
/// the storage primary, so the primary is not the one in that TPM.
const NOT_GENUINE: Failure = "tpm not genuine";
/// The TPM refused to create its endorsement key, or answered another one.
const NO_ENDORSEMENT_KEY: Failure = "no endorsement key";
/// A TPM that may be a chip of its own did not show, in `strict`, that its
/// endorsement key is a manufacturer's (see [`tpm::verdict`]).
const UNPROVEN_TPM: Failure = "tpm unproven";

impl<D: Device, S: Machine> TpmChip<D, S> {
    /// The storage primary of the profile a seal on `hash` takes, once the
    /// TPM proves that it holds it beside its endorsement key (see
    /// [`Self::prove_with_endorsement`]), in the boot's `mode`.
    pub(super) fn proved_primary(&mut self, hash: Hash, mode: Mode) -> Result<Pinned, Failure> {
        let profile = self.profile(hash)?;
        let primary = self.primary(profile)?;
        let proved = self.prove_with_endorsement(&primary, mode);
        self.device.flush(primary.handle);
        proved.map(|()| Pinned {
            profile,
            name: primary.name,
        })
    }

    /// Proves that `primary` lives in the TPM that holds the endorsement
    /// key, and, for a TPM that may be a chip of its own, that the key is a
    /// manufacturer's, as [`tpm::verdict`] requires in `mode`. A firmware
    /// TPM, which has no bus to answer for it on, is not asked for the key's
    /// certificate; one of either kind that makes no endorsement key is
    /// judged as `tpm::verdict` says.
    fn prove_with_endorsement(
        &mut self,
        primary: &adkos_tpm::Primary,
        mode: Mode,
    ) -> Result<(), Failure> {
        let answer = self.call(&endorsement::endorsement_key())?;
        let Ok(handle) = adkos_tpm::handle(&answer) else {
            return self.judge(mode, Err(NO_ENDORSEMENT_KEY));
        };
        let proved = match endorsement::endorsement_primary(&answer) {
            Ok(key) => self
                .check_endorsement(&key, mode)
                .and_then(|()| self.activate(primary, &key)),
            Err(_) => self.judge(mode, Err(NO_ENDORSEMENT_KEY)),
        };
        self.device.flush(handle);
        proved
    }

    /// Checks the certificate of the endorsement key `key` against the
    /// manufacturers' CAs, with the code `mode` allows, when the TPM may be
    /// a chip of its own.
    fn check_endorsement(&mut self, key: &adkos_tpm::Primary, mode: Mode) -> Result<(), Failure> {
        if !self.may_be_a_chip {
            return Ok(());
        }
        let shown = tpm::read_certificate(|command| self.call(command))?.and_then(|der| {
            let checks = tpm::certificate_checks(mode);
            genuine::check(&der, &key.point, manufacturers::CAS, &[], checks)
                .map_err(tpm::refusal_reason)
        });
        self.judge(mode, shown)
    }

    /// Whether a seal may go on once the TPM `shown` that its endorsement
    /// key is a manufacturer's, or why not (see [`tpm::verdict`]), and says
    /// why on the console when it is not shown.
    fn judge(&self, mode: Mode, shown: Result<genuine::Proof, Failure>) -> Result<(), Failure> {
        let verdict = tpm::verdict(self.may_be_a_chip, mode, shown);
        let chip = if self.may_be_a_chip { "maybe" } else { "no" };
        match verdict {
            Ok(None) => Ok(()),
            Ok(Some(reason)) => {
                self.system.report(&alloc::format!(
                    "users tpm unverified chip={chip} reason={reason}"
                ));
                Ok(())
            }
            Err(reason) => {
                self.system.report(&alloc::format!(
                    "users tpm refused chip={chip} reason={reason}"
                ));
                Err(UNPROVEN_TPM)
            }
        }
    }

    /// Makes a random credential for the endorsement key `key`, bound to
    /// `primary`'s name, and checks that the TPM gives it back.
    fn activate(
        &mut self,
        primary: &adkos_tpm::Primary,
        key: &adkos_tpm::Primary,
    ) -> Result<(), Failure> {
        let credential = self.fresh_secret::<32>()?;
        let (id_object, secret) = self.make_credential(key, &primary.name, credential.expose())?;
        let nonce = self.nonce(Hash::Sha256)?;
        let session = self.endorsement_session()?;
        let command = endorsement::activate_credential(
            primary.handle,
            (key.handle, session),
            &nonce,
            (&id_object, &secret),
        );
        let answer = self.call(&command);
        self.device.flush(session);
        match endorsement::activated(&answer?, credential.expose()) {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(NOT_GENUINE),
        }
    }

    /// A credential for the endorsement key `key`, drawing the ephemeral
    /// secret again in the rare case that it is not below the group order.
    fn make_credential(
        &self,
        key: &adkos_tpm::Primary,
        name: &[u8],
        credential: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Failure> {
        for _ in 0..4 {
            let ephemeral = self.fresh_secret::<32>()?;
            if let Some(made) =
                endorsement::make_credential(&key.point, ephemeral.expose(), name, credential)
            {
                return Ok(made);
            }
        }
        Err(NOT_GENUINE)
    }

    /// A policy session that has run `PolicySecret` with the endorsement
    /// hierarchy's empty auth value, as the endorsement key's policy needs.
    fn endorsement_session(&mut self) -> Result<u32, Failure> {
        let nonce = self.nonce(Hash::Sha256)?;
        let session = self.handle(&endorsement::endorsement_session(&nonce))?;
        let policy = self.call(&endorsement::policy_endorsement(session));
        let policy = policy.and_then(|answer| adkos_tpm::done(&answer).map_err(|_| NOT_GENUINE));
        if policy.is_err() {
            self.device.flush(session);
        }
        policy.map(|()| session)
    }
}
