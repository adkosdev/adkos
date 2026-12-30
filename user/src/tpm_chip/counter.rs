//! The boot counter, which moves on at every boot and at every anchor of the
//! disk.
//!
//! Attack: `fuzz tpm_responses`, `mutants user/src/tpm_chip/counter.rs`

use alloc::vec::Vec;

use adkos_tpm::Hash;

use super::{Failure, SessionKind, TpmChip};
use crate::chip::Pinned;
use crate::tpm::Device;
use crate::volume_desk::Machine;

impl<D: Device, S: Machine> TpmChip<D, S> {
    /// Defines the boot counter if it is missing; whether it holds no value
    /// yet, as when it was missing or the power went before it was moved on.
    pub(super) fn define_counter(&mut self) -> Result<bool, Failure> {
        match adkos_tpm::done(&self.call(&adkos_tpm::define_counter())?) {
            Ok(()) => Ok(true),
            Err(adkos_tpm::DEFINED) => {
                let public = self.genuine_counter()?;
                adkos_tpm::counter_is_new(&public).map_err(|_| "counter unreadable")
            }
            Err(_) => Err("counter refused"),
        }
    }

    /// The answer with the counter's public area; an index that someone else
    /// defined in its place is refused.
    fn genuine_counter(&mut self) -> Result<Vec<u8>, Failure> {
        let public = self.call(&adkos_tpm::read_counter_public())?;
        match adkos_tpm::counter_is_genuine(&public) {
            Ok(true) => Ok(public),
            _ => Err("counter replaced"),
        }
    }

    /// Reads the boot counter through a session salted to the primary the
    /// seal pins, so that a device answering for the TPM, which cannot derive
    /// the salt without that primary's private key, cannot forge the value.
    fn read_counter(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        let primary = self.primary(pinned.profile)?;
        let value = if primary.name == pinned.name {
            self.read_counter_under(&primary, pinned.profile.hash)
        } else {
            Err("tpm key changed")
        };
        self.device.flush(primary.handle);
        value
    }

    fn read_counter_under(
        &mut self,
        primary: &adkos_tpm::Primary,
        hash: Hash,
    ) -> Result<u64, Failure> {
        let nonce = self.nonce(hash)?;
        let session = self.start_session(primary, hash, SessionKind::Hmac)?;
        let answer = self.call(&adkos_tpm::read_counter(&session, &nonce));
        let value = answer.and_then(|answer| {
            adkos_tpm::counter_value(&answer, &session, &nonce).map_err(|_| "counter unreadable")
        });
        if value.is_err() {
            self.device.flush(session.handle);
        }
        value
    }

    pub(super) fn epoch(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        self.genuine_counter()?;
        self.read_counter(pinned)
    }

    pub(super) fn advance(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        self.genuine_counter()?;
        let answer = self.call(&adkos_tpm::increment_counter())?;
        adkos_tpm::done(&answer).map_err(|_| "counter refused")?;
        self.read_counter(pinned)
    }
}
