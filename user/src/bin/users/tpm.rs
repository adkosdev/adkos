//! The TPM as `users` drives it: seals the machine secret and releases it,
//! proves the chip genuine, keeps the Secure Boot key that writes the release
//! index, and counts boots ([TPM hardening](../../../../docs/tpm.md)).
//!
//! Attack: `fuzz tpm_responses`, `fuzz ek_chain`, `fuzz tpm_event_log`

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_gpt::installed::Mode;
use adkos_secure_boot::measured;
use adkos_tpm::{Format, Hash, MODULUS, Profile, endorsement, genuine, manufacturers};
use adkos_user::tpm::{self, PATIENCE};
use adkos_user::{
    entropy,
    refusal::{self, NOT_HELD},
    seal as sealing,
};
use adkos_vault::account::{WAIT, WRONG};
use adkos_vault::header::{Header, Kind as RecordKind};

use super::{
    EVENT_LOG, Failure, MachineSecret, SECRET, lockout, read_whole, report, say, sys_field,
};

const TPM: u64 = 3;
/// The pages of a CRB TPM's command and response buffers, granted with the
/// TPM after the staging partition.
const COMMAND_BUFFER: u64 = 8;
const RESPONSE_BUFFER: u64 = 9;
/// The TPM did not give back a credential made for its endorsement key and
/// the storage primary, so the primary is not the one in that TPM.
const NOT_GENUINE: Failure = "tpm not genuine";
/// The TPM refused to create its endorsement key, or answered another one.
const NO_ENDORSEMENT_KEY: Failure = "no endorsement key";
/// A TPM that may be a chip of its own did not show, in `strict`, that its
/// endorsement key is a manufacturer's (see [`tpm::verdict`]).
const UNPROVEN_TPM: Failure = "tpm unproven";
/// Why a boot with Secure Boot on does not run under the machine's own key.
pub(super) const OTHER_KEYS: Failure = "other keys";
const RELEASED: &[u8] = b"adkos users released the machine secret";
/// How long a TPM may take to make an RSA key: tens of seconds on many.
const KEY_PATIENCE: u64 = 300_000;
/// Wrong auth values the TPM takes before it refuses: enough for typing
/// mistakes and for the boots after a power loss, which the TPM counts as
/// one each.
const MAX_TRIES: u32 = 32;
/// Seconds of TPM uptime after which one wrong auth value is forgiven.
const FORGIVE_AFTER: u32 = 600;
/// Seconds the lockout hierarchy waits after a wrong auth value of its own.
const LOCKOUT_RECOVERY: u32 = 86_400;
/// The TPM's register page and the pages of a CRB's command and response
/// buffers, as granted.
const TPM_HANDLES: tpm::Handles = tpm::Handles {
    registers: TPM,
    command: COMMAND_BUFFER,
    response: RESPONSE_BUFFER,
};

/// The TPM, and whether this boot tried to make the release index's writer
/// persistent already, which it tries once.
pub(super) struct Tpm {
    pub(super) device: tpm::Tpm,
    /// Whether the TPM may be a chip of its own ([`tpm::may_be_a_chip`]).
    may_be_a_chip: bool,
    persist_tried: bool,
}

/// The storage primary that this boot's seal pins: the profile to create it
/// with and the name it must have.
#[derive(Clone)]
pub(super) struct Pinned {
    profile: Profile,
    name: Vec<u8>,
}

impl Pinned {
    pub(super) fn of(sealed: &[u8]) -> Option<Self> {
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
/// persistent copy (see [`Tpm::ready_writer`]).
pub(super) struct WriterKey {
    pub(super) name: Vec<u8>,
    salt: Pinned,
    blob: Option<Vec<u8>>,
}

impl WriterKey {
    /// The writer named `name`, with `blob` when it is that key's, salted
    /// with `pinned`, or else with the primary the blob pins.
    pub(super) fn new(name: &[u8], blob: Option<&[u8]>, pinned: Option<&Pinned>) -> Option<Self> {
        let blob = blob.filter(|blob| adkos_tpm::unpin(blob).is_some_and(|key| key.name == name));
        let salt = pinned.cloned().or_else(|| blob.and_then(Pinned::of))?;
        Some(Self {
            name: Vec::from(name),
            salt,
            blob: blob.map(Vec::from),
        })
    }
}

/// The release index's writer in the TPM: its handle and modulus, the
/// primary that salts sessions with it, and whether it was loaded from the
/// blob, and so is flushed after use.
struct ReadyKey {
    handle: u32,
    modulus: [u8; MODULUS],
    primary: adkos_tpm::Primary,
    transient: bool,
}

/// The kind of a salted session: a policy session releases a sealed object,
/// an HMAC session authorizes creating one.
#[derive(Clone, Copy)]
pub(super) enum SessionKind {
    Policy,
    Hmac,
}

/// A blob the TPM sealed, and the policy digest of each branch it opens
/// under.
#[derive(Default)]
pub(super) struct SealedBlob {
    pub(super) blob: Vec<u8>,
    pub(super) branches: Vec<Vec<u8>>,
}

/// A boot that may seal: the bank, PCRs 4, 7 and 12 there and the mode
/// the loader measured into PCR 13.
pub(super) struct Sealable {
    pub(super) hash: Hash,
    measured: [Vec<u8>; 3],
    pub(super) mode: Mode,
}

impl Tpm {
    pub(super) fn open(argument: u64) -> Result<Self, Failure> {
        tpm::Tpm::open(argument, TPM_HANDLES).map(|device| Self {
            device,
            may_be_a_chip: tpm::may_be_a_chip(argument),
            persist_tried: false,
        })
    }

    pub(super) fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, Failure> {
        self.device.call(command)
    }

    fn call_within(&mut self, command: &[u8], patience: u64) -> Result<Vec<u8>, Failure> {
        self.device.call_within(command, patience)
    }

    fn handle(&mut self, command: &[u8]) -> Result<u32, Failure> {
        adkos_tpm::handle(&self.call(command)?).map_err(|_| "refused")
    }

    pub(super) fn primary(&mut self, profile: Profile) -> Result<adkos_tpm::Primary, Failure> {
        let answer = self.call(&adkos_tpm::primary(profile))?;
        let handle = adkos_tpm::handle(&answer).map_err(|_| "refused")?;
        adkos_tpm::primary_key(&answer, profile).map_err(|_| {
            self.device.flush(handle);
            "bad tpm key"
        })
    }

    /// Releases a sealed blob with the profile it records, never one the TPM
    /// offers now, so a device answering for the TPM cannot move it to a
    /// weaker bank or key. A boot with options is refused before asking: the
    /// TPM would refuse it too, and the refusal must not read as a changed
    /// TPM, which the recovery code seals the disk to again.
    pub(super) fn release(&mut self, blob: &[u8], auth: &[u8]) -> Result<MachineSecret, Failure> {
        let sealed = adkos_tpm::unpin(blob)
            .filter(|sealed| sealed.format != Format::Key)
            .ok_or("corrupt seal")?;
        self.measured_mode(sealed.profile.hash)?;
        let primary = self.primary(sealed.profile)?;
        let secret = if sealed.pinned == primary.name {
            self.release_object(&primary, &sealed, auth)
        } else {
            Err("tpm key changed")
        };
        if secret.is_ok() {
            self.keep_attempts_limited();
        }
        self.device.flush(primary.handle);
        secret
    }

    /// Whether `blob` can be released on this boot, as far as can be told
    /// without its auth value: it parses, the boot has no options and the
    /// TPM's primary is the one it pins.
    pub(super) fn ready(&mut self, blob: &[u8]) -> Result<(), Failure> {
        let sealed = adkos_tpm::unpin(blob)
            .filter(|sealed| sealed.format != Format::Key)
            .ok_or("corrupt seal")?;
        self.measured_mode(sealed.profile.hash)?;
        let primary = self.primary(sealed.profile)?;
        self.device.flush(primary.handle);
        if sealed.pinned == primary.name {
            Ok(())
        } else {
            Err("tpm key changed")
        }
    }

    /// The mode the loader measured into PCR 13 in the `hash` bank; a boot
    /// with options, or with anything else there, is refused.
    pub(super) fn measured_mode(&mut self, hash: Hash) -> Result<Mode, Failure> {
        let [.., options, _, _] = self.pcrs(hash)?;
        installed_mode_of(hash, &options)
    }

    fn release_object(
        &mut self,
        primary: &adkos_tpm::Primary,
        sealed: &adkos_tpm::Sealed,
        auth: &[u8],
    ) -> Result<MachineSecret, Failure> {
        let load = adkos_tpm::load(primary.handle, sealed.object).ok_or("corrupt seal")?;
        let item = self.handle(&load)?;
        let secret = self.unseal(primary, item, sealed, auth);
        self.device.flush(item);
        secret
    }

    /// Seals `secret` to the loader the firmware ran (PCR 4), the Secure Boot
    /// state (PCR 7), the root key the loader measured (PCR 12), the
    /// `release` index (PCR 14 as the loader will measure it, and the index
    /// itself), PCR 13 as the loader leaves it in the mode the boot
    /// measured and PCR 15 at its reset value, in the bank
    /// [`Self::bank`] picks, under a primary with AES-256 when the TPM has
    /// it, and tells the console which. A boot that left PCR 4 or 12
    /// unmeasured is refused, since another system could reach the same
    /// values, and so is a boot with options. The object's auth value is
    /// `auth`, derived from the disk secret, so the TPM releases it only to
    /// someone who typed that secret. While a raise moves the index to
    /// `raised`, the seal opens under the values it holds or the raised ones
    /// (see [`adkos_tpm::ReleasePolicy`]).
    pub(super) fn seal(
        &mut self,
        secret: &[u8; SECRET],
        auth: &[u8],
        boot: &Sealable,
        release: adkos_tpm::Requirement<'_>,
        raised: Option<(u64, u64)>,
        proved: Option<&Pinned>,
    ) -> Result<SealedBlob, Failure> {
        let hash = boot.hash;
        let (profile, primary) = self.sealing_primary(hash, proved)?;
        let options = adkos_tpm::options_pcr(hash, boot.mode.mark());
        let policy = adkos_tpm::ReleasePolicy::new(hash, &boot.measured, &options, release, raised);
        let object = self.create(&primary, hash, PATIENCE, |parent| {
            adkos_tpm::create_sealed(parent, secret, auth, &policy.digest, hash)
        });
        if object.is_ok() {
            self.keep_attempts_limited();
        }
        self.device.flush(primary.handle);
        let object = object.map_err(|_| "seal")?;
        say(format_args!(
            "users sealed bank={} aes={}",
            hash.label(),
            profile.aes
        ));
        Ok(SealedBlob {
            blob: adkos_tpm::pin(profile, &object, &primary.name, policy.format()),
            branches: policy.branches(),
        })
    }

    /// `header` with the object of every password slot of the TPM sealed again
    /// to `release`, or also to the values a raise moves it to, each with the
    /// auth value that the `machine` secret keeps for it.
    pub(super) fn seal_slots(
        &mut self,
        header: &Header,
        machine: &MachineSecret,
        (release, raised): (adkos_tpm::Requirement<'_>, Option<(u64, u64)>),
        pinned: &Pinned,
    ) -> Result<Header, Failure> {
        let boot = same_mode(
            self.sealable()?,
            sealing::mode_value(header.record(RecordKind::Mode, 0)),
        )?;
        let mut changed = header.clone();
        for slot in header.slots(RecordKind::TpmPassword) {
            let auth = header.slot_auth(slot.id(), machine).ok_or("tampered")?;
            let bit = slot.sealed().ok_or("tampered")?.bit;
            let sealed = self.seal(
                machine.expose(),
                auth.expose(),
                &boot,
                release,
                raised,
                Some(pinned),
            )?;
            sealing::slot(&sealed.blob, sealed.branches, bit)
                .and_then(|sealed| changed.seal_again(slot.id(), sealed))
                .ok_or("corrupt seal")?;
        }
        Ok(changed)
    }

    /// The primary a seal on `hash` goes under, and its profile: the
    /// `proved` one, by its name, or else the one of the profile the TPM
    /// takes now.
    fn sealing_primary(
        &mut self,
        hash: Hash,
        proved: Option<&Pinned>,
    ) -> Result<(Profile, adkos_tpm::Primary), Failure> {
        if let Some(pinned) = proved {
            return Ok((pinned.profile, self.pinned_primary(pinned)?));
        }
        let profile = self.profile(hash)?;
        Ok((profile, self.primary(profile)?))
    }

    /// The bank [`Self::bank`] picks, PCRs 4, 7 and 12 there and the mode
    /// the loader measured, when this boot may seal: PCR 15 is not extended
    /// yet, there are no boot options, and PCRs 4 and 12 were measured,
    /// since another system could reach unmeasured values.
    pub(super) fn sealable(&mut self) -> Result<Sealable, Failure> {
        let (hash, [manager, secure, measured, options, _, cap]) = self.bank()?;
        if cap.iter().any(|&byte| byte != 0) {
            return Err("pcr 15 in use");
        }
        let mode = installed_mode_of(hash, &options)?;
        if [&manager, &measured]
            .iter()
            .any(|value| value.iter().all(|&byte| byte == 0))
        {
            return Err("boot not measured");
        }
        Ok(Sealable {
            hash,
            measured: [manager, secure, measured],
            mode,
        })
    }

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
                report(&alloc::format!(
                    "users tpm unverified chip={chip} reason={reason}"
                ));
                Ok(())
            }
            Err(reason) => {
                report(&alloc::format!(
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
        let credential = Self::fresh_secret::<32>()?;
        let (id_object, secret) = Self::make_credential(key, &primary.name, credential.expose())?;
        let nonce = Self::nonce(Hash::Sha256)?;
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
        key: &adkos_tpm::Primary,
        name: &[u8],
        credential: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Failure> {
        for _ in 0..4 {
            let ephemeral = Self::fresh_secret::<32>()?;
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
        let nonce = Self::nonce(Hash::Sha256)?;
        let session = self.handle(&endorsement::endorsement_session(&nonce))?;
        let policy = self.call(&endorsement::policy_endorsement(session));
        let policy = policy.and_then(|answer| adkos_tpm::done(&answer).map_err(|_| NOT_GENUINE));
        if policy.is_err() {
            self.device.flush(session);
        }
        policy.map(|()| session)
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
                say(format_args!(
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
        let fresh = Self::nonce(hash)?;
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

    fn policy_command(&mut self, command: &[u8]) -> Result<(), Failure> {
        let answer = self.call(command)?;
        adkos_tpm::done(&answer).map_err(|_| "policy")
    }

    /// The values the release index holds, read as the loader reads them;
    /// without the index, or before it is first written, the seal is
    /// locked.
    fn release_values(&mut self) -> Result<(u64, u64), Failure> {
        let answer = self.call(&adkos_tpm::read_release_plainly())?;
        adkos_tpm::plain_release(&answer).map_err(|code| {
            if adkos_tpm::index_missing(code) {
                "locked"
            } else {
                "refused"
            }
        })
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
        let fresh = Self::nonce(hash)?;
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
        self.raise_release(key, key_auth, values, false)
    }

    /// Writes `values` to the release index with the writer `key` used with
    /// `key_auth`; `written` tells whether the index was written before,
    /// which changes its name. The writer's name and the seal's primary are
    /// enough while the TPM holds the key persistent, whatever the header's
    /// blob holds.
    pub(super) fn raise_release(
        &mut self,
        key: &WriterKey,
        key_auth: &[u8],
        values: (u64, u64),
        written: bool,
    ) -> Result<(), Failure> {
        let index = adkos_tpm::release_name(&key.name, written);
        self.with_writer(key, |tpm, ready| {
            tpm.write_release(ready, (&key.name, key_auth), (&index, values))
        })
    }

    fn write_release(
        &mut self,
        ready: &ReadyKey,
        (name, key_auth): (&[u8], &[u8]),
        (index, values): (&[u8], (u64, u64)),
    ) -> Result<(), Failure> {
        let primary = &ready.primary;
        let policy = self.start_session(primary, adkos_tpm::RELEASE_HASH, SessionKind::Policy)?;
        let written = self
            .prove_key(primary, (ready.handle, name), key_auth, &policy)
            .and_then(|()| self.write_values(&policy, index, values));
        if written.is_err() {
            self.device.flush(policy.handle);
        }
        written
    }

    /// Runs `PolicySecret` with the loaded `key` in the session `policy`,
    /// proving `key_auth` through a salted HMAC session.
    fn prove_key(
        &mut self,
        primary: &adkos_tpm::Primary,
        key: (u32, &[u8]),
        key_auth: &[u8],
        policy: &adkos_tpm::Session,
    ) -> Result<(), Failure> {
        let hash = policy.hash;
        let fresh = Self::nonce(hash)?;
        let session = self.start_session(primary, hash, SessionKind::Hmac)?;
        let keyed = adkos_tpm::with_auth(&session, key_auth);
        let proved = self
            .call(&adkos_tpm::policy_secret(
                key,
                policy.handle,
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

    /// Writes `values` to the release index, named `index`, through the
    /// session `policy`, which has proved the writer key.
    fn write_values(
        &mut self,
        policy: &adkos_tpm::Session,
        index: &[u8],
        values: (u64, u64),
    ) -> Result<(), Failure> {
        let fresh = Self::nonce(policy.hash)?;
        let answer = self.call(&adkos_tpm::write_release(policy, &fresh, index, values))?;
        adkos_tpm::release_written(&answer, policy, &fresh).map_err(|_| "release index")
    }

    /// Limits wrong auth values with [`Self::limit_attempts`] on every seal
    /// and every release, and tells the console when that fails.
    fn keep_attempts_limited(&mut self) {
        if let Err(failure) = self.limit_attempts() {
            lockout::report(failure);
        }
    }

    /// Makes the TPM count wrong auth values: [`MAX_TRIES`] before it
    /// refuses, one forgiven every [`FORGIVE_AFTER`] seconds. A TPM whose
    /// lockout hierarchy has an auth value is left as it is; one without is
    /// given the value the volume header keeps (see [`lockout`]).
    fn limit_attempts(&mut self) -> Result<(), Failure> {
        if self.lockout_owned()? {
            return Ok(());
        }
        let limits = adkos_tpm::lockout_parameters(MAX_TRIES, FORGIVE_AFTER, LOCKOUT_RECOVERY);
        adkos_tpm::done(&self.call(&limits)?).map_err(|_| "refused")
    }

    /// The hash of `hash`'s bank and PCRs 4 and 7 there.
    pub(super) fn boot_record(&mut self, hash: Hash) -> Result<Vec<u8>, Failure> {
        let [manager, secure, ..] = self.pcrs(hash)?;
        Ok(adkos_tpm::boot_record(hash, &manager, &secure))
    }

    /// The modulus of the Secure Boot key whose certificate the event log
    /// shows as `PK`, with Secure Boot on under `staged`, once the log's
    /// PCR 7 entries replay to this TPM's SHA-256 PCR 7 (see
    /// [`measured::enrolled_key`]). [`OTHER_KEYS`] only when the log shows
    /// others.
    pub(super) fn enrolled_key(
        &mut self,
        staged: &measured::StagedKeys<'_>,
    ) -> Result<[u8; MODULUS], Failure> {
        let [_, secure, ..] = self.pcrs(Hash::Sha256)?;
        let log = read_whole(EVENT_LOG, adkos_bootinfo::MAX_EVENT_LOG)?;
        match measured::enrolled_key(&log, &secure, staged) {
            Ok(key) => Ok(*key.modulus()),
            Err(measured::NotEnrolled::OtherKeys) => Err(OTHER_KEYS),
            Err(measured::NotEnrolled::Unproven) => Err("event log unproven"),
        }
    }

    fn banks(&mut self) -> Result<Vec<Hash>, Failure> {
        adkos_tpm::banks(&self.call(&adkos_tpm::pcr_banks())?).map_err(|_| "pcr banks")
    }

    pub(super) fn pcrs(&mut self, hash: Hash) -> Result<[Vec<u8>; 6], Failure> {
        adkos_tpm::pcr_values(&self.call(&adkos_tpm::read_pcrs(hash))?, hash)
            .map_err(|_| "pcr read")
    }

    /// The SHA-384 bank when the TPM has it and the loader's measurement
    /// reached it, otherwise the SHA-256 bank, with the sealed PCRs there.
    pub(super) fn bank(&mut self) -> Result<(Hash, [Vec<u8>; 6]), Failure> {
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

    /// Extends PCR 15 in every bank that holds it, then checks that `sealed`
    /// no longer opens.
    pub(super) fn cap(&mut self, sealed: &[u8], auth: &[u8]) -> Result<(), Failure> {
        let banks = self.banks()?;
        let answer = self.call(&adkos_tpm::extend(&banks, RELEASED))?;
        adkos_tpm::done(&answer).map_err(|_| "extend")?;
        match self.release(sealed, auth) {
            Err("locked") => Ok(()),
            Ok(_) => Err("not capped"),
            Err(failure) => Err(failure),
        }
    }

    /// Unseals `object` through a policy session salted to the primary key, so
    /// the secret crosses the bus encrypted with the session key, proving the
    /// object's auth value `auth` by an HMAC keyed with it, never sending it.
    fn unseal(
        &mut self,
        primary: &adkos_tpm::Primary,
        object: u32,
        sealed: &adkos_tpm::Sealed,
        auth: &[u8],
    ) -> Result<MachineSecret, Failure> {
        let hash = sealed.profile.hash;
        let fresh = &Self::nonce(hash)?;
        let release = self.release_values()?;
        let session = self.start_session(primary, hash, SessionKind::Policy)?;
        let handle = session.handle;
        let session = adkos_tpm::with_auth(&session, auth);
        let answer = self
            .satisfy(handle, hash, sealed.format, release)
            .and_then(|()| self.call(&adkos_tpm::unseal(object, &sealed.name, &session, fresh)));
        let secret =
            answer.and_then(
                |answer| match adkos_tpm::unsealed(&answer, &session, fresh) {
                    Ok(secret) => machine_secret(&secret),
                    Err(adkos_tpm::MALFORMED) => Err("tampered"),
                    Err(code) if adkos_tpm::policy_failed(code) => Err("locked"),
                    Err(code) if adkos_tpm::wrong_auth(code) => Err(WRONG),
                    Err(adkos_tpm::LOCKOUT) => Err(WAIT),
                    Err(_) => Err("refused"),
                },
            );
        if secret.is_err() {
            self.device.flush(handle);
        }
        secret
    }

    /// Runs in the policy session `handle` the policy of a seal of `format`:
    /// its PCRs, the `release` values the index holds and its auth value,
    /// then for [`Format::Either`] `PolicyOR` over its branches, which holds
    /// for the branch of the values the index holds. A branch that does not hold answers `locked` before the
    /// auth value is checked, so it never counts towards the lockout.
    fn satisfy(
        &mut self,
        handle: u32,
        hash: Hash,
        format: Format<'_>,
        release: (u64, u64),
    ) -> Result<(), Failure> {
        self.policy_command(&adkos_tpm::policy_pcr(handle, hash))?;
        self.policy_command(&adkos_tpm::policy_release(handle, release))?;
        self.policy_command(&adkos_tpm::policy_auth_value(handle))?;
        let Format::Either(branches) = format else {
            return Ok(());
        };
        let answer = self.call(&adkos_tpm::policy_or(handle, branches))?;
        adkos_tpm::done(&answer).map_err(|code| {
            if adkos_tpm::no_branch_held(code) {
                "locked"
            } else {
                "policy"
            }
        })
    }

    /// Starts a session of `kind` on `hash`, salted to `primary` with an
    /// ECDH share, so that only the TPM can know its key.
    pub(super) fn start_session(
        &mut self,
        primary: &adkos_tpm::Primary,
        hash: Hash,
        kind: SessionKind,
    ) -> Result<adkos_tpm::Session, Failure> {
        let nonce = Self::nonce(hash)?;
        let (share, salt) = Self::share(primary.hash, &primary.point)?;
        let start = match kind {
            SessionKind::Policy => adkos_tpm::session(primary.handle, &nonce, &share, hash),
            SessionKind::Hmac => adkos_tpm::hmac_session(primary.handle, &nonce, &share, hash),
        };
        let started = self.call(&start)?;
        let handle = adkos_tpm::handle(&started).map_err(|_| "refused")?;
        let Ok((_, theirs)) = adkos_tpm::started(&started) else {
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
        let nonce = Self::nonce(hash)?;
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
    pub(super) fn nonce(hash: Hash) -> Result<Vec<u8>, Failure> {
        let mut nonce = Vec::from(Self::fresh::<{ adkos_tpm::NONCE }>()?);
        nonce.truncate(hash.size());
        Ok(nonce)
    }

    fn fresh<const N: usize>() -> Result<[u8; N], Failure> {
        let mut bytes: [u8; N] = core::array::from_fn(|_| 0);
        entropy(&mut bytes).map_err(|_| "entropy")?;
        Ok(bytes)
    }

    fn fresh_secret<const N: usize>() -> Result<Secret<[u8; N]>, Failure> {
        let mut secret = Secret::unfilled();
        entropy(secret.expose_mut()).map_err(|_| "entropy")?;
        Ok(secret)
    }

    /// An ephemeral ECDH share and its salt, drawing again in the rare case
    /// that the random secret is not below the group order; a point off the
    /// curve fails every draw.
    fn share(hash: Hash, point: &[u8; 64]) -> Result<([u8; 64], Secret<Vec<u8>>), Failure> {
        for _ in 0..4 {
            if let Some(share) = adkos_tpm::salt(hash, Self::fresh_secret::<32>()?.expose(), point)
            {
                return Ok(share);
            }
        }
        Err("bad tpm key")
    }

    pub(super) fn random(&mut self, out: &mut [u8]) -> Result<(), Failure> {
        adkos_tpm::mix_random(out, |command| self.call(command)).map_err(|error| match error {
            adkos_tpm::RandomError::Call(failure) => failure,
            adkos_tpm::RandomError::Answer(_) => "random",
        })
    }

    /// Defines the boot counter if it is missing; whether it holds no value
    /// yet, as when it was missing or the power went before it was moved on.
    pub(super) fn define_counter(&mut self) -> Result<bool, Failure> {
        match adkos_tpm::done(&self.call(&adkos_tpm::define_counter())?) {
            Ok(()) => Ok(true),
            Err(adkos_tpm::DEFINED) => {
                let public = self.call(&adkos_tpm::read_counter_public())?;
                adkos_tpm::counter_is_new(&public).map_err(|_| "counter unreadable")
            }
            Err(_) => Err("counter refused"),
        }
    }

    /// The boot counter for a volume sealed again, and whether the volume
    /// adopts its value: a counter of a TPM that `is_new` to the volume says
    /// nothing about it, not even one a setup cut short left there, and on
    /// the volume's own TPM only a counter that is gone is made again. One that
    /// is there but cannot be read is not moved on: the volume would not follow
    /// it, and would be out of step on every boot after.
    pub(super) fn counter_for_reseal(
        &mut self,
        pinned: &Pinned,
        is_new: bool,
    ) -> Result<(u64, bool), Failure> {
        if is_new {
            self.define_counter()?;
        } else {
            match self.epoch(pinned) {
                Ok(epoch) => return Ok((epoch, false)),
                Err(failure) => {
                    if !self.define_counter()? {
                        return Err(failure);
                    }
                }
            }
        }
        Ok((self.advance(pinned)?, true))
    }

    /// Refuses an index that someone else defined in place of the counter.
    fn check_counter(&mut self) -> Result<(), Failure> {
        let public = self.call(&adkos_tpm::read_counter_public())?;
        match adkos_tpm::counter_is_genuine(&public) {
            Ok(true) => Ok(()),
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
        let nonce = Self::nonce(hash)?;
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
        self.check_counter()?;
        self.read_counter(pinned)
    }

    pub(super) fn advance(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        self.check_counter()?;
        let answer = self.call(&adkos_tpm::increment_counter())?;
        adkos_tpm::done(&answer).map_err(|_| "counter refused")?;
        self.read_counter(pinned)
    }
}

/// The mode PCR 13 in the `hash` bank holds as `options`, once it is the
/// mode the kernel says the loader named ([`tpm::installed_mode`]).
fn installed_mode_of(hash: Hash, options: &[u8]) -> Result<Mode, Failure> {
    let named = sys_field("sys/machine", "mode")
        .and_then(|value| u8::try_from(value).ok())
        .and_then(Mode::from_value);
    tpm::installed_mode(tpm::measured_mode(hash, options)?, named)
}

/// `boot`, when it measured the mode the volume header `recorded`; a
/// header can only be sealed again in its own mode.
fn same_mode(boot: Sealable, recorded: Option<u8>) -> Result<Sealable, Failure> {
    if recorded == Some(boot.mode.value()) {
        Ok(boot)
    } else {
        Err("tampered")
    }
}

/// The machine secret in what the TPM unsealed.
fn machine_secret(unsealed: &Secret<Vec<u8>>) -> Result<MachineSecret, Failure> {
    if unsealed.expose().len() != SECRET {
        return Err("corrupt seal");
    }
    let mut machine = Secret::unfilled();
    machine.expose_mut().copy_from_slice(unsealed.expose());
    Ok(machine)
}
