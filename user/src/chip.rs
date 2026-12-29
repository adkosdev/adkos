//! The TPM as the disk and the machine's Secure Boot key use it, and what
//! names an object in it.
//!
//! Attack: `mutants user/src/chip.rs`

use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_gpt::installed::Mode;
use adkos_tpm::revocation::Index;
use adkos_tpm::{Hash, MODULUS, Profile, ReleasePolicy, Requirement};
use adkos_vault::header::{SECRET, Secret32};

use crate::own_key::Measured;

type Failure = &'static str;

/// The secret the TPM seals, which accounts and the disk's PIN slot are
/// bound to.
pub type MachineSecret = Secret<[u8; SECRET]>;

/// The storage primary that this boot's seal pins: the profile to create it
/// with and the name it must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    pub profile: Profile,
    pub name: Vec<u8>,
}

impl Pinned {
    /// What `sealed` pins; `None` when it is no blob.
    #[must_use]
    pub fn of(sealed: &[u8]) -> Option<Self> {
        adkos_tpm::unpin(sealed).map(|blob| Self {
            profile: blob.profile,
            name: Vec::from(blob.pinned),
        })
    }
}

/// The release index's writer, the machine's Secure Boot key, as `users`
/// finds it: its name, which the volume header's MAC covers; the storage
/// primary that salts sessions with it, as the seal pins it; and its blob
/// from the header, when it is that key's, to load when the TPM holds no
/// persistent copy (see [`Chip::modulus`]).
#[derive(Debug)]
pub struct WriterKey {
    pub name: Vec<u8>,
    pub salt: Pinned,
    pub blob: Option<Vec<u8>>,
}

impl WriterKey {
    /// The writer named `name`, with `blob` when it is that key's, salted
    /// with `pinned`, or else with the primary the blob pins.
    #[must_use]
    pub fn new(name: &[u8], blob: Option<&[u8]>, pinned: Option<&Pinned>) -> Option<Self> {
        let blob = blob.filter(|blob| adkos_tpm::unpin(blob).is_some_and(|key| key.name == name));
        let salt = pinned.cloned().or_else(|| blob.and_then(Pinned::of))?;
        Some(Self {
            name: Vec::from(name),
            salt,
            blob: blob.map(Vec::from),
        })
    }
}

/// A blob the TPM sealed, and the policy digest of each branch it opens
/// under.
#[derive(Debug, Default)]
pub struct SealedBlob {
    pub blob: Vec<u8>,
    pub branches: Vec<Vec<u8>>,
}

/// A boot that may seal: the bank, PCRs 4, 7 and 12 there and the mode
/// the loader measured into PCR 13.
#[derive(Debug)]
pub struct Sealable {
    pub hash: Hash,
    pub measured: [Vec<u8>; 3],
    pub mode: Mode,
}

impl Sealable {
    /// What the volume's header records of this boot (see
    /// [`adkos_tpm::boot_record`]).
    #[must_use]
    pub fn record(&self) -> Vec<u8> {
        let [manager, secure, _] = &self.measured;
        adkos_tpm::boot_record(self.hash, manager, secure)
    }

    /// Whether this can be the boot `recorded`: its record in another bank
    /// says nothing about it.
    #[must_use]
    pub fn may_be(&self, recorded: &[u8]) -> bool {
        self.record() == recorded
            || adkos_tpm::recorded_manager(recorded).is_some_and(|(hash, _)| hash != self.hash)
    }

    /// Whether a seal to this boot and to what is `required` opens under one
    /// of the `branches` of a seal that the TPM opened before: then every PCR
    /// it was made from is as it was, whatever a device on the TPM's bus
    /// answers now.
    #[must_use]
    pub fn is_sealed_by(&self, branches: &[Vec<u8>], required: Requirement<'_>) -> bool {
        let options = adkos_tpm::options_pcr(self.hash, self.mode.mark());
        ReleasePolicy::new(self.hash, &self.measured, &options, required, None)
            .is_some_and(|policy| branches.contains(&policy.digest))
    }
}

/// The TPM, as `users` uses it.
pub trait Chip: Measured {
    /// Starts the TPM; one the firmware started already is no failure.
    fn startup(&mut self) -> Result<(), Failure>;
    /// Mixes the TPM's randomness into `bytes`.
    fn random(&mut self, bytes: &mut [u8]) -> Result<(), Failure>;
    /// The mode this boot measured; a boot with options is refused.
    fn mode(&mut self) -> Result<Mode, Failure>;
    /// The record of this boot in the bank of `hash` (see
    /// [`adkos_tpm::boot_record`]).
    fn boot_record(&mut self, hash: Hash) -> Result<Vec<u8>, Failure>;
    /// Whether `sealed` can be released on this boot, as far as can be told
    /// without its auth value.
    fn ready(&mut self, sealed: &[u8]) -> Result<(), Failure>;
    /// Releases `sealed` to the auth value `auth`.
    fn release(&mut self, sealed: &[u8], auth: &[u8]) -> Result<MachineSecret, Failure>;
    /// Extends PCR 15, so that `sealed` opens no more until the next boot.
    fn cap(&mut self, sealed: &[u8], auth: &[u8]) -> Result<(), Failure>;
    /// What this boot measured, in the `bank` of a seal it follows or else in
    /// the best one, when it may seal: PCR 15 was extended, by [`Self::cap`],
    /// when `is_capped`, and not when it is not.
    fn sealable(&mut self, bank: Option<Hash>, is_capped: bool) -> Result<Sealable, Failure>;
    /// Seals `secret` with the auth value `auth` to `boot` and `required`, or
    /// also to the values a raise moves the index to, under the `proved`
    /// primary.
    fn seal(
        &mut self,
        secret: (&MachineSecret, &[u8]),
        boot: &Sealable,
        required: Requirement<'_>,
        raised: Option<(u64, u64)>,
        proved: &Pinned,
    ) -> Result<SealedBlob, Failure>;
    /// The primary a seal on `hash` goes under, once the TPM proves that it
    /// holds it beside its endorsement key, in the boot's `mode`.
    fn proved_primary(&mut self, hash: Hash, mode: Mode) -> Result<Pinned, Failure>;
    /// Creates a Secure Boot key used with `auth` under the `proved` primary
    /// and answers its blob.
    fn create_signing_key(&mut self, auth: &[u8], proved: &Pinned) -> Result<Vec<u8>, Failure>;
    /// The modulus of the Secure Boot key `key`, once this TPM holds or
    /// loads it.
    fn modulus(&mut self, key: &WriterKey) -> Result<[u8; MODULUS], Failure>;
    /// Has `key`, used with `auth`, sign the SHA-256 `digest`.
    fn sign(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        digest: &[u8; 32],
    ) -> Result<[u8; MODULUS], Failure>;
    /// The values the release index written with `writer` holds, as the TPM
    /// that made `sealed` answers them; [`NOT_HELD`](crate::refusal::NOT_HELD)
    /// when this TPM is another one or its index another writer's.
    fn writer_release(&mut self, sealed: &[u8], writer: &[u8]) -> Result<(u64, u64), Failure>;
    /// Defines the release index again, written only with the writer `key`
    /// used with `auth`, and writes `values` to it.
    fn define_release(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        values: (u64, u64),
    ) -> Result<(), Failure>;
    /// Raises the release index, written before, to `values`.
    fn raise_release(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        values: (u64, u64),
    ) -> Result<(), Failure>;
    /// Defines the revocation `index` again, written only with the writer
    /// `key` used with `auth`, with every bit clear.
    fn define_revocation(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        index: &Index<'_>,
    ) -> Result<(), Failure>;
    /// Whether an index is at `handle`.
    fn revocation_is_taken(&mut self, handle: u32) -> Result<bool, Failure>;
    /// Deletes the revocation index at `handle`, if there is one: what was
    /// sealed to it opens no more.
    fn remove_revocation(&mut self, handle: u32) -> Result<(), Failure>;
    /// Defines the boot counter if it is missing; whether it holds no value
    /// yet, which moving it on gives it. Another index in its place is
    /// refused.
    fn define_counter(&mut self) -> Result<bool, Failure>;
    /// The value of the boot counter.
    fn epoch(&mut self, pinned: &Pinned) -> Result<u64, Failure>;
    /// Moves the boot counter on and answers its new value.
    fn advance(&mut self, pinned: &Pinned) -> Result<u64, Failure>;
    /// Whether the lockout hierarchy has an auth value.
    fn lockout_owned(&mut self) -> Result<bool, Failure>;
    /// Gives the lockout hierarchy `auth`, through a session salted to the
    /// primary that `sealed` pins.
    fn set_lockout_auth(&mut self, sealed: &[u8], auth: &Secret32) -> Result<(), Failure>;
}

#[cfg(test)]
mod tests;
