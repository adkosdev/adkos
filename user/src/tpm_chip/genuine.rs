//! The proof that the TPM is the one its endorsement key names, and that a
//! manufacturer made it.
//!
//! Attack: `fuzz tpm_responses`, `mutants user/src/tpm_chip/genuine.rs`

use adkos_crypto::Secret;
use adkos_gpt::installed::Mode;
use adkos_tpm::endorsement::{self, Certifier, Creation};
use adkos_tpm::{Hash, genuine, manufacturers};

use super::{Failure, TpmChip};
use crate::chip::Pinned;
use crate::tpm::{self, Device};
use crate::volume_desk::Machine;

/// The TPM did not certify, with a key sent to its endorsement key alone, that
/// it created the storage primary, so the primary may not be in that TPM.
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
        let (primary, answer) = self.created_primary(profile)?;
        let proved = self.prove_with_endorsement(&primary, &answer, mode);
        self.device.flush(primary.handle);
        proved.map(|()| Pinned {
            profile,
            name: primary.name,
        })
    }

    /// Proves that `primary`, which `created` answered, lives in the TPM that holds the endorsement
    /// key, and, for a TPM that may be a chip of its own, that the key is a
    /// manufacturer's, as [`tpm::verdict`] requires in `mode`. A firmware
    /// TPM, which has no bus to answer for it on, is not asked for the key's
    /// certificate; one of either kind that makes no endorsement key is
    /// judged as `tpm::verdict` says.
    fn prove_with_endorsement(
        &mut self,
        primary: &adkos_tpm::Primary,
        created: &[u8],
        mode: Mode,
    ) -> Result<(), Failure> {
        let answer = self.call(&endorsement::endorsement_key())?;
        let Ok(handle) = adkos_tpm::handle(&answer) else {
            return self.judge(mode, Err(NO_ENDORSEMENT_KEY));
        };
        let proved = match endorsement::endorsement_primary(&answer) {
            Ok(key) => self
                .check_endorsement(&key, mode)
                .and_then(|()| self.certify(primary, created, &key)),
            Err(_) => self.judge(mode, Err(NO_ENDORSEMENT_KEY)),
        };
        self.device.flush(handle);
        proved
    }

    /// Checks the certificate of the endorsement key `key` against the
    /// manufacturers' CAs as `mode` asks ([`tpm::endorsement_proof`]), when
    /// the TPM may be a chip of its own.
    fn check_endorsement(&mut self, key: &adkos_tpm::Primary, mode: Mode) -> Result<(), Failure> {
        if !self.may_be_a_chip {
            return Ok(());
        }
        let stores = (manufacturers::CAS, manufacturers::PROCESSOR_CAS);
        let shown = tpm::read_certificate(|command| self.call(command))?
            .and_then(|der| tpm::endorsement_proof(&der, &key.point, stores, mode));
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

    /// Has the TPM certify, with a random key wrapped to the endorsement key
    /// `key`, that it created `primary`, which `created` answered.
    fn certify(
        &mut self,
        primary: &adkos_tpm::Primary,
        created: &[u8],
        key: &adkos_tpm::Primary,
    ) -> Result<(), Failure> {
        let creation = Creation::read(created).map_err(|_| NOT_GENUINE)?;
        let hmac_key = self.fresh_secret::<32>()?;
        let certifier = self.certifier(key, &hmac_key)?;
        let session = self.endorsement_session()?;
        let loaded = self.load_certifier(&certifier, key.handle, session);
        self.device.flush(session);
        let loaded = loaded?;
        let answer = self.call(&creation.certify(loaded, primary.handle));
        self.device.flush(loaded);
        match endorsement::certified(&answer?, hmac_key.expose(), &primary.name) {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(NOT_GENUINE),
        }
    }

    /// `hmac_key` wrapped to the endorsement key `key`, drawing the ephemeral
    /// secret again in the rare case that it is not below the group order.
    fn certifier(
        &self,
        key: &adkos_tpm::Primary,
        hmac_key: &Secret<[u8; 32]>,
    ) -> Result<Certifier, Failure> {
        let blind = self.fresh_secret::<32>()?;
        for _ in 0..4 {
            let ephemeral = self.fresh_secret::<32>()?;
            let certifier = Certifier::new(
                &key.point,
                ephemeral.expose(),
                hmac_key.expose(),
                blind.expose(),
            );
            if let Some(certifier) = certifier {
                return Ok(certifier);
            }
        }
        Err(NOT_GENUINE)
    }

    /// Imports `certifier` under the endorsement key at `key` and loads it,
    /// both through `session`, whose policy each of them uses up.
    fn load_certifier(
        &mut self,
        certifier: &Certifier,
        key: u32,
        session: u32,
    ) -> Result<u32, Failure> {
        let nonce = self.nonce(Hash::Sha256)?;
        self.allow_endorsement(session)?;
        let imported = self.call(&certifier.import(key, session, &nonce))?;
        let load = certifier
            .load(&imported, key, session, &nonce)
            .map_err(|_| NOT_GENUINE)?;
        self.allow_endorsement(session)?;
        adkos_tpm::handle(&self.call(&load)?).map_err(|_| NOT_GENUINE)
    }

    /// A policy session for the endorsement key.
    fn endorsement_session(&mut self) -> Result<u32, Failure> {
        let nonce = self.nonce(Hash::Sha256)?;
        self.handle(&endorsement::endorsement_session(&nonce))
    }

    /// Runs `PolicySecret` with the endorsement hierarchy's empty auth value
    /// in `session`, which the endorsement key's policy needs for each use.
    fn allow_endorsement(&mut self, session: u32) -> Result<(), Failure> {
        let answer = self.call(&endorsement::policy_endorsement(session))?;
        adkos_tpm::done(&answer).map_err(|_| NOT_GENUINE)
    }
}
