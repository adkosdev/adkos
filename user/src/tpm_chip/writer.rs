//! The Secure Boot key in the TPM, which alone writes the release and
//! revocation indexes.
//!
//! Attack: `fuzz tpm_responses`, `mutants user/src/tpm_chip/writer.rs`

use alloc::vec::Vec;

use adkos_tpm::revocation::{self, Index};
use adkos_tpm::{Format, IndexWrite, MODULUS};

use super::{Failure, SessionKind, TpmChip};
use crate::chip::{Pinned, WriterKey};
use crate::refusal::{self, NOT_HELD};
use crate::tpm::Device;
use crate::volume_desk::Machine;

const REVOCATION: Failure = "revocation index";
/// How long a TPM may take to make an RSA key: tens of seconds on many.
pub(super) const KEY_PATIENCE: u64 = 300_000;

/// The release index's writer in the TPM: its handle and modulus, the
/// primary that salts sessions with it, and whether it was loaded from the
/// blob, and so is flushed after use.
struct ReadyKey {
    handle: u32,
    modulus: [u8; MODULUS],
    primary: adkos_tpm::Primary,
    transient: bool,
}

impl<D: Device, S: Machine> TpmChip<D, S> {
    /// Creates a Secure Boot key used with `auth`, under the `proved`
    /// primary the seal will pin, and answers its blob, pinned to that
    /// primary as a sealed blob is.
    pub(super) fn create_signing_key(
        &mut self,
        auth: &[u8],
        proved: &Pinned,
    ) -> Result<Vec<u8>, Failure> {
        let (profile, hash) = (proved.profile, proved.profile.hash);
        let primary = self.pinned_primary(proved)?;
        let object = self.create(&primary, hash, KEY_PATIENCE, |parent| {
            adkos_tpm::create_signing_key(parent, auth, hash)
        });
        self.device.flush(primary.handle);
        Ok(adkos_tpm::pin(
            profile,
            &object?,
            &primary.name,
            Format::Key,
        ))
    }

    /// Runs `use_key` with the release index's writer `key`, ready as
    /// [`Self::ready_writer`] makes it, then flushes what it loaded.
    fn with_writer<T>(
        &mut self,
        key: &WriterKey,
        use_key: impl FnOnce(&mut Self, &ReadyKey) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let ready = self.ready_writer(key)?;
        let used = use_key(self, &ready);
        if ready.transient {
            self.device.flush(ready.handle);
        }
        self.device.flush(ready.primary.handle);
        used
    }

    /// The writer `key` in the TPM: the persistent object at
    /// [`adkos_tpm::WRITER_HANDLE`] when its public area, read before any
    /// use so a planted object never costs a lockout try, has the writer's
    /// name; otherwise the header's blob, loaded under the primary it pins
    /// and made persistent for the next boots once the release index is
    /// written only with it. The writer is used only on a boot whose seal
    /// released its secret or that makes a new writer, so that may evict
    /// another object at the handle. A TPM that keeps no
    /// persistent copy is told once on the console, and the blob serves.
    fn ready_writer(&mut self, key: &WriterKey) -> Result<ReadyKey, Failure> {
        if let Some(modulus) = self.persistent_writer(&key.name) {
            let primary = self.pinned_primary(&key.salt)?;
            return Ok(ReadyKey {
                handle: adkos_tpm::WRITER_HANDLE,
                modulus,
                primary,
                transient: false,
            });
        }
        let ready = self.load_writer(key)?;
        if !self.persist_tried {
            self.persist_tried = true;
            if let Err(failure) = self.persist(&key.name, ready.handle) {
                self.system.say(format_args!(
                    "users secure boot key not persistent reason={failure}"
                ));
            }
        }
        Ok(ready)
    }

    /// The modulus of the persistent object at
    /// [`adkos_tpm::WRITER_HANDLE`], when it is the Secure Boot key `name`.
    fn persistent_writer(&mut self, name: &[u8]) -> Option<[u8; MODULUS]> {
        let answer = self
            .call(&adkos_tpm::read_public(adkos_tpm::WRITER_HANDLE))
            .ok()?;
        adkos_tpm::public_signing_key(&answer, name)
    }

    /// The writer `key` loaded from the header's blob under the primary the
    /// blob pins.
    fn load_writer(&mut self, key: &WriterKey) -> Result<ReadyKey, Failure> {
        let blob = key.blob.as_deref().and_then(adkos_tpm::unpin);
        let blob = blob.ok_or("not the release writer")?;
        let modulus = adkos_tpm::signing_modulus(blob.object, blob.profile.hash)
            .ok_or("corrupt signing key")?;
        let primary = self.pinned_primary(&Pinned {
            profile: blob.profile,
            name: Vec::from(blob.pinned),
        })?;
        let load = adkos_tpm::load(primary.handle, blob.object).ok_or("corrupt signing key");
        match load.and_then(|load| self.handle(&load)) {
            Ok(handle) => Ok(ReadyKey {
                handle,
                modulus,
                primary,
                transient: true,
            }),
            Err(failure) => {
                self.device.flush(primary.handle);
                Err(failure)
            }
        }
    }

    /// Makes the loaded writer `name` at `handle` persistent, once the
    /// release index is written only with it, evicting the object at its
    /// handle: one another system left or this disk's earlier writer. The
    /// check keeps a header naming some other key from evicting the writer.
    fn persist(&mut self, name: &[u8], handle: u32) -> Result<(), Failure> {
        let public = self.call(&adkos_tpm::read_release_public())?;
        if adkos_tpm::release_written_by(&public, name) != Ok(true) {
            return Err("not the release writer");
        }
        let mut persisted = adkos_tpm::done(&self.call(&adkos_tpm::persist(handle))?);
        if persisted == Err(adkos_tpm::DEFINED) {
            adkos_tpm::done(&self.call(&adkos_tpm::evict())?).map_err(refusal::persist)?;
            persisted = adkos_tpm::done(&self.call(&adkos_tpm::persist(handle))?);
        }
        persisted.map_err(refusal::persist)
    }

    /// The modulus of the writer `key`, once this TPM holds or loads it.
    pub(super) fn writer_modulus(&mut self, key: &WriterKey) -> Result<[u8; MODULUS], Failure> {
        self.with_writer(key, |_, ready| Ok(ready.modulus))
    }

    /// The writer `key`, used with `key_auth`, signs the SHA-256 `digest`
    /// through a salted HMAC session, so the auth value never crosses the
    /// bus.
    pub(super) fn sign(
        &mut self,
        key: &WriterKey,
        key_auth: &[u8],
        digest: &[u8; 32],
    ) -> Result<[u8; MODULUS], Failure> {
        self.with_writer(key, |tpm, ready| {
            tpm.sign_loaded(&ready.primary, (ready.handle, &key.name), key_auth, digest)
        })
    }

    /// Has the loaded `key` sign `digest`, proving `key_auth` through a
    /// salted HMAC session on the key's name hash; the session is flushed
    /// unless the TPM closed it by answering.
    fn sign_loaded(
        &mut self,
        primary: &adkos_tpm::Primary,
        key: (u32, &[u8]),
        key_auth: &[u8],
        digest: &[u8; 32],
    ) -> Result<[u8; MODULUS], Failure> {
        let hash = primary.hash;
        let fresh = self.nonce(hash)?;
        let session = self.start_session(primary, hash, SessionKind::Hmac)?;
        let keyed = adkos_tpm::with_auth(&session, key_auth);
        let signed = self
            .call(&adkos_tpm::sign(key, digest, &keyed, &fresh))
            .and_then(|answer| {
                adkos_tpm::signature(&answer, &keyed, &fresh).map_err(|_| "refused")
            });
        if signed.is_err() {
            self.device.flush(session.handle);
        }
        signed
    }

    /// The values the release index written with `writer` holds, read
    /// through an HMAC session salted to the storage primary the old seal
    /// `sealed` pins, so the answer comes from the TPM that seal was made
    /// in. [`NOT_HELD`] when this TPM's primary is another one (a new or
    /// cleared TPM), the index is missing, or the TPM refuses the read as
    /// one of an index another writer defined; any other failure, such as a
    /// busy TPM, is answered as it is, so the caller can try again.
    pub(super) fn writer_release(
        &mut self,
        sealed: &[u8],
        writer: &[u8],
    ) -> Result<(u64, u64), Failure> {
        let sealed = adkos_tpm::unpin(sealed).ok_or("corrupt seal")?;
        let primary = self.primary(sealed.profile)?;
        let read = if sealed.pinned == primary.name {
            self.read_writer_release(&primary, writer)
        } else {
            Err(NOT_HELD)
        };
        self.device.flush(primary.handle);
        read
    }

    fn read_writer_release(
        &mut self,
        primary: &adkos_tpm::Primary,
        writer: &[u8],
    ) -> Result<(u64, u64), Failure> {
        let hash = adkos_tpm::RELEASE_HASH;
        let fresh = self.nonce(hash)?;
        let session = self.start_session(primary, hash, SessionKind::Hmac)?;
        let read = self
            .call(&adkos_tpm::read_release(writer, &session, &fresh))
            .and_then(|answer| {
                adkos_tpm::release_values(&answer, &session, &fresh).map_err(refusal::read)
            });
        if read.is_err() {
            self.device.flush(session.handle);
        }
        read
    }

    /// Defines the release index again, written only with the writer `key`
    /// used with `key_auth`, and writes `values` to it.
    pub(super) fn define_release(
        &mut self,
        key: &WriterKey,
        key_auth: &[u8],
        values: (u64, u64),
    ) -> Result<(), Failure> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "defining the index again fails when the old one is still there"
        )]
        let _ = self.call(&adkos_tpm::undefine_release());
        let defined = self.call(&adkos_tpm::define_release(&key.name))?;
        adkos_tpm::done(&defined).map_err(|_| "release index")?;
        self.write_index(key, key_auth, values, false)
    }

    /// Defines the revocation `index` again, written only with the writer
    /// `key` used with `key_auth`, and writes it with every bit clear.
    pub(super) fn define_revocation(
        &mut self,
        key: &WriterKey,
        key_auth: &[u8],
        index: &Index<'_>,
    ) -> Result<(), Failure> {
        self.remove_revocation(index.handle)?;
        let defined = self.call(&index.define())?;
        adkos_tpm::done(&defined).map_err(|_| REVOCATION)?;
        self.with_writer(key, |tpm, ready| {
            let write = index.begin();
            tpm.write_as_writer(ready, (&key.name, key_auth), index.reference, &write)
        })
        .map_err(|_| REVOCATION)
    }

    /// Whether an index is at `handle`.
    pub(super) fn revocation_is_taken(&mut self, handle: u32) -> Result<bool, Failure> {
        revocation::is_taken(&self.call(&revocation::read_public(handle))?).map_err(|_| REVOCATION)
    }

    /// Deletes the revocation index at `handle`, if there is one.
    pub(super) fn remove_revocation(&mut self, handle: u32) -> Result<(), Failure> {
        let remove = revocation::undefine(handle).ok_or(REVOCATION)?;
        match adkos_tpm::done(&self.call(&remove)?) {
            Err(code) if !adkos_tpm::index_missing(code) => Err(REVOCATION),
            _ => Ok(()),
        }
    }

    /// Writes `values` to the release index with the writer `key` used with
    /// `key_auth`; `written` tells whether the index was written before,
    /// which changes its name. The writer's name and the seal's primary are
    /// enough while the TPM holds the key persistent, whatever the header's
    /// blob holds.
    pub(super) fn write_index(
        &mut self,
        key: &WriterKey,
        key_auth: &[u8],
        values: (u64, u64),
        written: bool,
    ) -> Result<(), Failure> {
        let write = adkos_tpm::write_release(&key.name, written, values);
        self.with_writer(key, |tpm, ready| {
            tpm.write_as_writer(ready, (&key.name, key_auth), &[], &write)
        })
    }

    /// Runs `write` with the writer `ready`, named `name` and used with
    /// `key_auth`, on an index whose policy has the `policyRef` `reference`.
    fn write_as_writer(
        &mut self,
        ready: &ReadyKey,
        (name, key_auth): (&[u8], &[u8]),
        reference: &[u8],
        write: &IndexWrite,
    ) -> Result<(), Failure> {
        let primary = &ready.primary;
        let policy = self.start_session(primary, adkos_tpm::RELEASE_HASH, SessionKind::Policy)?;
        let written = self
            .prove_key(
                primary,
                (ready.handle, name),
                key_auth,
                ((&policy, reference), write),
            )
            .and_then(|()| self.run_write(&policy, write));
        if written.is_err() {
            self.device.flush(policy.handle);
        }
        written
    }

    /// Runs `PolicySecret` with the loaded `key` in the session `policy`, for
    /// `write` alone, proving `key_auth` through a salted HMAC session.
    fn prove_key(
        &mut self,
        primary: &adkos_tpm::Primary,
        key: (u32, &[u8]),
        key_auth: &[u8],
        ((policy, reference), write): ((&adkos_tpm::Session, &[u8]), &IndexWrite),
    ) -> Result<(), Failure> {
        let hash = policy.hash;
        let fresh = self.nonce(hash)?;
        let session = self.start_session(primary, hash, SessionKind::Hmac)?;
        let keyed = adkos_tpm::with_auth(&session, key_auth);
        let proved = self
            .call(&adkos_tpm::policy_secret(
                key,
                (policy, reference),
                write,
                &keyed,
                &fresh,
            ))
            .and_then(|answer| {
                adkos_tpm::secret_proved(&answer, &keyed, &fresh).map_err(|_| "release index")
            });
        if proved.is_err() {
            self.device.flush(session.handle);
        }
        proved
    }

    /// Runs `write` through the session `policy`, which has proved the writer
    /// key for it.
    fn run_write(
        &mut self,
        policy: &adkos_tpm::Session,
        write: &IndexWrite,
    ) -> Result<(), Failure> {
        let fresh = self.nonce(policy.hash)?;
        let answer = self.call(&write.command(policy, &fresh))?;
        write
            .done(&answer, policy, &fresh)
            .map_err(|_| "release index")
    }
}
