//! The TPM as `users` drives it: seals the machine secret and releases it,
//! proves the chip genuine, keeps the Secure Boot key that writes the release
//! index, and counts boots ([TPM hardening](../../docs/tpm.md)).
//!
//! Attack: `fuzz tpm_responses`, `fuzz ek_chain`, `fuzz tpm_event_log`,
//! `mutants user/src/tpm_chip.rs`

use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_gpt::installed::Mode;
use adkos_secure_boot::measured;
use adkos_tpm::{Hash, MODULUS, Profile};
use adkos_vault::header::Secret32;

use crate::chip::{Chip, MachineSecret, Pinned, Sealable, SealedBlob, WriterKey};
use crate::own_key::{Measured, OTHER_KEYS};
use crate::tpm::{self, Device, PATIENCE};
use crate::volume_desk::Machine;

mod counter;
mod genuine;
mod lockout;
mod sealing;
mod writer;

type Failure = &'static str;

/// The TPM on `device`, and whether this boot tried to make the release index's
/// writer persistent already, which it tries once.
#[derive(Debug)]
pub struct TpmChip<D, S> {
    device: D,
    system: S,
    /// Whether the TPM may be a chip of its own ([`tpm::may_be_a_chip`]).
    may_be_a_chip: bool,
    persist_tried: bool,
}

/// The kind of a salted session: a policy session releases a sealed object,
/// an HMAC session authorizes creating one.
#[derive(Clone, Copy)]
enum SessionKind {
    Policy,
    Hmac,
}

impl<D: Device, S: Machine> TpmChip<D, S> {
    /// The TPM on `device` of the machine `system`; whether it `may_be_a_chip`
    /// of its own, [`tpm::may_be_a_chip`] tells.
    pub const fn new(device: D, system: S, may_be_a_chip: bool) -> Self {
        Self {
            device,
            system,
            may_be_a_chip,
            persist_tried: false,
        }
    }

    fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, Failure> {
        self.device.call_within(command, PATIENCE)
    }

    fn call_within(&mut self, command: &[u8], patience: u64) -> Result<Vec<u8>, Failure> {
        self.device.call_within(command, patience)
    }

    fn handle(&mut self, command: &[u8]) -> Result<u32, Failure> {
        adkos_tpm::handle(&self.call(command)?).map_err(|_| "refused")
    }

    fn primary(&mut self, profile: Profile) -> Result<adkos_tpm::Primary, Failure> {
        self.created_primary(profile).map(|(primary, _)| primary)
    }

    /// The storage primary of `profile`, and the TPM's answer that gave it.
    fn created_primary(
        &mut self,
        profile: Profile,
    ) -> Result<(adkos_tpm::Primary, Vec<u8>), Failure> {
        let answer = self.call(&adkos_tpm::primary(profile))?;
        let handle = adkos_tpm::handle(&answer).map_err(|_| "refused")?;
        match adkos_tpm::primary_key(&answer, profile) {
            Ok(primary) => Ok((primary, answer)),
            Err(_) => {
                self.device.flush(handle);
                Err("bad tpm key")
            }
        }
    }

    /// The mode the loader measured into PCR 13 in the `hash` bank; a boot
    /// with options, or with anything else there, is refused.
    fn measured_mode(&mut self, hash: Hash) -> Result<Mode, Failure> {
        let [.., options, _, _] = self.pcrs(hash)?;
        self.installed_mode(hash, &options)
    }

    /// The mode PCR 13 in the `hash` bank holds as `options`, once it is the
    /// mode the kernel says the loader named ([`tpm::installed_mode`]).
    fn installed_mode(&self, hash: Hash, options: &[u8]) -> Result<Mode, Failure> {
        let named = self.system.named_mode();
        let named = named.and_then(|value| u8::try_from(value).ok());
        let measured = tpm::measured_mode(hash, options)?;
        tpm::installed_mode(measured, named.and_then(Mode::from_value))
    }

    /// The primary of `pinned`'s profile, once its name is the pinned one.
    fn pinned_primary(&mut self, pinned: &Pinned) -> Result<adkos_tpm::Primary, Failure> {
        let primary = self.primary(pinned.profile)?;
        if primary.name == pinned.name {
            Ok(primary)
        } else {
            self.device.flush(primary.handle);
            Err("tpm key changed")
        }
    }

    /// The hash of `hash`'s bank and PCRs 4 and 7 there.
    fn boot_record(&mut self, hash: Hash) -> Result<Vec<u8>, Failure> {
        let [manager, secure, ..] = self.pcrs(hash)?;
        Ok(adkos_tpm::boot_record(hash, &manager, &secure))
    }

    /// The modulus of the Secure Boot key whose certificate the event log
    /// shows as `PK`, with Secure Boot on under `staged`, once the log's
    /// PCR 7 entries replay to this TPM's SHA-256 PCR 7 (see
    /// [`measured::enrolled_key`]). [`OTHER_KEYS`] only when the log shows
    /// others.
    fn enrolled_key(
        &mut self,
        staged: &measured::StagedKeys<'_>,
    ) -> Result<[u8; MODULUS], Failure> {
        let [_, secure, ..] = self.pcrs(Hash::Sha256)?;
        let log = self.system.event_log()?;
        match measured::enrolled_key(&log, &secure, staged) {
            Ok(key) => Ok(*key.modulus()),
            Err(measured::NotEnrolled::OtherKeys) => Err(OTHER_KEYS),
            Err(measured::NotEnrolled::Unproven) => Err("event log unproven"),
        }
    }

    fn banks(&mut self) -> Result<Vec<Hash>, Failure> {
        adkos_tpm::banks(&self.call(&adkos_tpm::pcr_banks())?).map_err(|_| "pcr banks")
    }

    fn pcrs(&mut self, hash: Hash) -> Result<[Vec<u8>; 6], Failure> {
        adkos_tpm::pcr_values(&self.call(&adkos_tpm::read_pcrs(hash))?, hash)
            .map_err(|_| "pcr read")
    }

    /// The SHA-384 bank when the TPM has it and the loader's measurement
    /// reached it, otherwise the SHA-256 bank, with the sealed PCRs there.
    fn bank(&mut self) -> Result<(Hash, [Vec<u8>; 6]), Failure> {
        if self.banks()?.contains(&Hash::Sha384) {
            let values = self.pcrs(Hash::Sha384)?;
            if values[2].iter().any(|&byte| byte != 0) {
                return Ok((Hash::Sha384, values));
            }
        }
        Ok((Hash::Sha256, self.pcrs(Hash::Sha256)?))
    }

    /// AES-256 for the primary when the TPM accepts it, otherwise AES-128:
    /// the secret it wraps is one factor of every slot, never the only one.
    fn profile(&mut self, hash: Hash) -> Result<Profile, Failure> {
        let strong = Profile { hash, aes: 256 };
        match adkos_tpm::done(&self.call(&adkos_tpm::test_parms(strong))?) {
            Ok(()) => Ok(strong),
            Err(_) => Ok(Profile { hash, aes: 128 }),
        }
    }

    /// Starts a session of `kind` on `hash`, salted to `primary` with an
    /// ECDH share, so that only the TPM can know its key.
    fn start_session(
        &mut self,
        primary: &adkos_tpm::Primary,
        hash: Hash,
        kind: SessionKind,
    ) -> Result<adkos_tpm::Session, Failure> {
        let nonce = self.nonce(hash)?;
        let (share, salt) = self.share(primary.hash, &primary.point)?;
        let start = match kind {
            SessionKind::Policy => adkos_tpm::session(primary.handle, &nonce, &share, hash),
            SessionKind::Hmac => adkos_tpm::hmac_session(primary.handle, &nonce, &share, hash),
        };
        let started = self.call(&start)?;
        let handle = adkos_tpm::handle(&started).map_err(|_| "refused")?;
        let Ok((_, theirs)) = adkos_tpm::started(&started, hash) else {
            self.device.flush(handle);
            return Err("refused");
        };
        Ok(adkos_tpm::Session {
            handle,
            hash,
            key: adkos_tpm::session_key(hash, salt.expose(), theirs, &nonce),
            nonce: Vec::from(theirs),
        })
    }

    /// Creates an object under `primary` through a salted HMAC session that
    /// hides its sensitive area on the bus, with `command` building the
    /// request; answers the object once the TPM's answer is authenticated.
    fn create(
        &mut self,
        primary: &adkos_tpm::Primary,
        hash: Hash,
        patience: u64,
        command: impl Fn(&adkos_tpm::Authorized<'_>) -> Vec<u8>,
    ) -> Result<Vec<u8>, Failure> {
        let nonce = self.nonce(hash)?;
        let session = self.start_session(primary, hash, SessionKind::Hmac)?;
        let parent = adkos_tpm::Authorized {
            handle: primary.handle,
            name: &primary.name,
            session: &session,
            nonce: &nonce,
        };
        let answer = self.call_within(&command(&parent), patience);
        let created = answer.and_then(|answer| {
            adkos_tpm::created(&answer, &session, &nonce)
                .map(Vec::from)
                .map_err(|_| "create")
        });
        if created.is_err() {
            self.device.flush(session.handle);
        }
        created
    }

    /// A fresh nonce as long as `hash`'s digest.
    fn nonce(&self, hash: Hash) -> Result<Vec<u8>, Failure> {
        let mut nonce = Vec::from(self.fresh::<{ adkos_tpm::NONCE }>()?);
        nonce.truncate(hash.size());
        Ok(nonce)
    }

    fn fresh<const N: usize>(&self) -> Result<[u8; N], Failure> {
        let mut bytes: [u8; N] = core::array::from_fn(|_| 0);
        self.system.entropy(&mut bytes)?;
        Ok(bytes)
    }

    fn fresh_secret<const N: usize>(&self) -> Result<Secret<[u8; N]>, Failure> {
        let mut secret = Secret::unfilled();
        self.system.entropy(secret.expose_mut())?;
        Ok(secret)
    }

    /// An ephemeral ECDH share and its salt, drawing again in the rare case
    /// that the random secret is not below the group order; a point off the
    /// curve fails every draw.
    fn share(&self, hash: Hash, point: &[u8; 64]) -> Result<([u8; 64], Secret<Vec<u8>>), Failure> {
        for _ in 0..4 {
            if let Some(share) = adkos_tpm::salt(hash, self.fresh_secret::<32>()?.expose(), point) {
                return Ok(share);
            }
        }
        Err("bad tpm key")
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), Failure> {
        adkos_tpm::mix_random(out, |command| self.call(command)).map_err(|error| match error {
            adkos_tpm::RandomError::Call(failure) => failure,
            adkos_tpm::RandomError::Answer(_) => "random",
        })
    }
}

impl<D: Device, S: Machine> Measured for TpmChip<D, S> {
    fn loader_pcr(&mut self, hash: Hash) -> Result<Vec<u8>, Failure> {
        self.pcrs(hash).map(|[loader, ..]| loader)
    }

    fn enrolled_key(
        &mut self,
        staged: &measured::StagedKeys<'_>,
    ) -> Result<[u8; MODULUS], Failure> {
        Self::enrolled_key(self, staged)
    }
}

impl<D: Device, S: Machine> Chip for TpmChip<D, S> {
    fn startup(&mut self) -> Result<(), Failure> {
        match adkos_tpm::done(&self.call(&adkos_tpm::startup())?) {
            Ok(()) | Err(adkos_tpm::INITIALIZE) => Ok(()),
            Err(_) => Err("startup"),
        }
    }

    fn random(&mut self, bytes: &mut [u8]) -> Result<(), Failure> {
        Self::random(self, bytes)
    }

    fn mode(&mut self) -> Result<Mode, Failure> {
        let (hash, _) = self.bank()?;
        self.measured_mode(hash)
    }

    fn boot_record(&mut self, hash: Hash) -> Result<Vec<u8>, Failure> {
        Self::boot_record(self, hash)
    }

    fn ready(&mut self, sealed: &[u8]) -> Result<(), Failure> {
        Self::ready(self, sealed)
    }

    fn release(&mut self, sealed: &[u8], auth: &[u8]) -> Result<MachineSecret, Failure> {
        Self::release(self, sealed, auth)
    }

    fn cap(&mut self, sealed: &[u8], auth: &[u8]) -> Result<(), Failure> {
        Self::cap(self, sealed, auth)
    }

    fn sealable(&mut self, bank: Option<Hash>, is_capped: bool) -> Result<Sealable, Failure> {
        Self::sealable(self, bank, is_capped)
    }

    fn seal(
        &mut self,
        secret: (&MachineSecret, &[u8]),
        boot: &Sealable,
        required: adkos_tpm::Requirement<'_>,
        raised: Option<(u64, u64)>,
        proved: &Pinned,
    ) -> Result<SealedBlob, Failure> {
        Self::seal(self, secret, boot, required, raised, proved)
    }

    fn proved_primary(&mut self, hash: Hash, mode: Mode) -> Result<Pinned, Failure> {
        Self::proved_primary(self, hash, mode)
    }

    fn create_signing_key(&mut self, auth: &[u8], proved: &Pinned) -> Result<Vec<u8>, Failure> {
        Self::create_signing_key(self, auth, proved)
    }

    fn modulus(&mut self, key: &WriterKey) -> Result<[u8; MODULUS], Failure> {
        self.writer_modulus(key)
    }

    fn sign(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        digest: &[u8; 32],
    ) -> Result<[u8; MODULUS], Failure> {
        Self::sign(self, key, auth, digest)
    }

    fn writer_release(&mut self, sealed: &[u8], writer: &[u8]) -> Result<(u64, u64), Failure> {
        Self::writer_release(self, sealed, writer)
    }

    fn define_release(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        values: (u64, u64),
    ) -> Result<(), Failure> {
        Self::define_release(self, key, auth, values)
    }

    fn raise_release(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        values: (u64, u64),
    ) -> Result<(), Failure> {
        self.write_index(key, auth, values, true)
    }

    fn define_revocation(
        &mut self,
        key: &WriterKey,
        auth: &[u8],
        index: &adkos_tpm::revocation::Index<'_>,
    ) -> Result<(), Failure> {
        Self::define_revocation(self, key, auth, index)
    }

    fn revocation_is_taken(&mut self, handle: u32) -> Result<bool, Failure> {
        Self::revocation_is_taken(self, handle)
    }

    fn remove_revocation(&mut self, handle: u32) -> Result<(), Failure> {
        Self::remove_revocation(self, handle)
    }

    fn define_counter(&mut self) -> Result<bool, Failure> {
        Self::define_counter(self)
    }

    fn epoch(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        Self::epoch(self, pinned)
    }

    fn advance(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        Self::advance(self, pinned)
    }

    fn lockout_owned(&mut self) -> Result<bool, Failure> {
        Self::lockout_owned(self)
    }

    fn set_lockout_auth(&mut self, sealed: &[u8], auth: &Secret32) -> Result<(), Failure> {
        Self::set_lockout_auth(self, sealed, auth)
    }
}

#[cfg(test)]
mod tests;
