//! Attack: pending AUD-2, account logic moved to a library with host tests

#![expect(clippy::let_underscore_must_use, reason = "drops not yet reasoned")]
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use adkos_crypto::Secret;
use adkos_gpt::installed::Mode;
use adkos_protocols::account::Request;
use adkos_secure_boot::{enrol, measured, staging};
use adkos_tpm::{Format, Hash, MODULUS, Profile, endorsement, genuine, manufacturers};
use adkos_user::tpm::{self, PATIENCE};
use adkos_user::{
    FOREVER, MAX_MESSAGE, Text, account, block, channel, clock, close, entropy, file, headers,
    protocol, seal as sealing, volume, wait_any, write,
};
use adkos_vault::account::{
    self as records, Attempt, DiskAttempts, NO_MEMORY, Record, Store, machine_tag, path,
    recovery_tie, valid,
};
use adkos_vault::attempts::Attempts;
use adkos_vault::disk_secret::{CODE, code_text, parse_code, strong_pin};
use adkos_vault::header::{
    COST_FLOOR, Claims, Copies, Factor, Header, Kind as RecordKind, NO_ACCOUNT, NewSlot, Password,
    Proved, SLOT_RANDOM, Slot, State, Suite, TpmProfile, disk, read,
};
use adkos_vault::items;
use adkos_vault::keyring::Keyring;
use adkos_vault::{AFTER_FIRST_UNLOCK, COST, KEY, Key, RECOVERY, Refused, UNLOCKED, WRAP_RANDOM};
use adkos_wire::{self as wire, Kind, status};
use zeroize::Zeroize;

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FILES: u64 = 2;
const TPM: u64 = 3;
/// The kernel's records, granted with the TPM, for the release values the
/// loader enforced.
const NAMESPACE: u64 = 4;
/// A sector of the staging partition, in bytes.
const SECTOR_BYTES: u64 = block::SECTOR as u64;
/// The loader's copy of the TPM event log, granted with the TPM.
const EVENT_LOG: u64 = 5;
/// The loader the release signature covers, granted with the TPM.
const LOADER: u64 = 6;
/// The staging partition, served by `files` as a disk of its own; granted
/// with the TPM.
const STAGING: u64 = 7;
/// The pages of a CRB TPM's command and response buffers, granted with the
/// TPM after the staging partition.
const COMMAND_BUFFER: u64 = 8;
const RESPONSE_BUFFER: u64 = 9;
const ROOT: &str = records::ROOT;
const RELEASED: &[u8] = b"adkos users released the machine secret";
/// Shown on every boot with Secure Boot off.
const SECURE_BOOT_OFF_WARNING: &str = "secure boot off, not safe from another loader: \
in the firmware setup, clear the secure boot keys and turn secure boot on; adkos then enrols its own key";
/// Why a boot with Secure Boot on does not run under the machine's own key.
const OTHER_KEYS: Failure = "other keys";
/// Shown on every boot with Secure Boot on under keys other than the machine's.
const FOREIGN_KEYS_WARNING: &str = "secure boot on with other keys, not safe from another loader: \
in the firmware setup, clear the secure boot keys; adkos then enrols its own key";
/// The Secure Boot key's self-signed certificate, in DER.
const SIGNING_CERTIFICATE: &str = "/users/.secure-boot-certificate";
/// The rule a disk password is accepted under, as its slot records it:
/// [`strong_pin`].
const PASSWORD_RULE: u8 = 1;
/// Why a locked disk's machine secret is not released yet: its seal needs the
/// disk secret, which is not typed yet.
const PENDING: Failure = "pending";
/// Why a reseal cannot keep the release index an old seal requires: this
/// TPM does not hold it, as a new or cleared TPM, a deleted index, or one
/// defined again for another writer.
const NOT_HELD: Failure = "release index not held";
/// The TPM did not give back a credential made for its endorsement key and
/// the storage primary, so the primary is not the one in that TPM.
const NOT_GENUINE: Failure = "tpm not genuine";
/// The TPM refused to create its endorsement key, or answered another one.
const NO_ENDORSEMENT_KEY: Failure = "no endorsement key";
/// A TPM that may be a chip of its own did not show, in `strict`, that its
/// endorsement key is a manufacturer's (see [`tpm::verdict`]).
const UNPROVEN_TPM: Failure = "tpm unproven";
/// Why the machine secret is withheld after the disk opened: an update
/// raised the values the loader enforces, and the TPM's release index could
/// not be raised to them.
/// No account opens under a release whose values the TPM does not hold, so
/// a device on the TPM bus that fails every raise cannot keep the updated
/// release running while the index lets the release before it open. The
/// header stays sealed to both values, so the next boot tries again.
const NOT_RAISED: Failure = "release not raised";
/// The loader enforced values below those the release index holds, which
/// it refuses unless a device on the TPM bus forged its unauthenticated
/// read of the index.
const BELOW_INDEX: Failure = "release below index";
const SECRET: usize = 32;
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
const LARGEST: usize = 1 << 16;

type Failure = &'static str;

/// The TPM's register page and the pages of a CRB's command and response
/// buffers, as granted.
const TPM_HANDLES: tpm::Handles = tpm::Handles {
    registers: TPM,
    command: COMMAND_BUFFER,
    response: RESPONSE_BUFFER,
};

/// The TPM, and whether this boot tried to make the release index's writer
/// persistent already, which it tries once.
struct Tpm {
    device: tpm::Tpm,
    /// Whether the TPM may be a chip of its own ([`tpm::may_be_a_chip`]).
    may_be_a_chip: bool,
    persist_tried: bool,
}

/// The storage primary that this boot's seal pins: the profile to create it
/// with and the name it must have.
#[derive(Clone)]
struct Pinned {
    profile: Profile,
    name: Vec<u8>,
}

impl Pinned {
    fn of(sealed: &[u8]) -> Option<Self> {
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
struct WriterKey {
    name: Vec<u8>,
    salt: Pinned,
    blob: Option<Vec<u8>>,
}

impl WriterKey {
    /// The writer named `name`, with `blob` when it is that key's, salted
    /// with `pinned`, or else with the primary the blob pins.
    fn new(name: &[u8], blob: Option<&[u8]>, pinned: Option<&Pinned>) -> Option<Self> {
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
enum SessionKind {
    Policy,
    Hmac,
}

impl Tpm {
    fn open(argument: u64) -> Result<Self, Failure> {
        tpm::Tpm::open(argument, TPM_HANDLES).map(|device| Self {
            device,
            may_be_a_chip: tpm::may_be_a_chip(argument),
            persist_tried: false,
        })
    }

    fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, Failure> {
        self.device.call(command)
    }

    fn call_within(&mut self, command: &[u8], patience: u64) -> Result<Vec<u8>, Failure> {
        self.device.call_within(command, patience)
    }

    fn handle(&mut self, command: &[u8]) -> Result<u32, Failure> {
        adkos_tpm::handle(&self.call(command)?).map_err(|_| "refused")
    }

    fn primary(&mut self, profile: Profile) -> Result<adkos_tpm::Primary, Failure> {
        let answer = self.call(&adkos_tpm::primary(profile))?;
        let handle = adkos_tpm::handle(&answer).map_err(|_| "refused")?;
        adkos_tpm::primary_key(&answer, profile).map_err(|_| {
            let _ = self.call(&adkos_tpm::flush(handle));
            "bad tpm key"
        })
    }

    /// Releases a sealed blob with the profile it records, never one the TPM
    /// offers now, so a device answering for the TPM cannot move it to a
    /// weaker bank or key. A boot with options is refused before asking: the
    /// TPM would refuse it too, and the refusal must not read as a changed
    /// TPM, which the recovery code seals the disk to again.
    fn release(&mut self, blob: &[u8], auth: &[u8]) -> Result<MachineSecret, Failure> {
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
            self.keep_attempts_limited(&primary, sealed.profile.hash);
        }
        let _ = self.call(&adkos_tpm::flush(primary.handle));
        secret
    }

    /// Whether `blob` can be released on this boot, as far as can be told
    /// without its auth value: it parses, the boot has no options and the
    /// TPM's primary is the one it pins.
    fn ready(&mut self, blob: &[u8]) -> Result<(), Failure> {
        let sealed = adkos_tpm::unpin(blob)
            .filter(|sealed| sealed.format != Format::Key)
            .ok_or("corrupt seal")?;
        self.measured_mode(sealed.profile.hash)?;
        let primary = self.primary(sealed.profile)?;
        let _ = self.call(&adkos_tpm::flush(primary.handle));
        if sealed.pinned == primary.name {
            Ok(())
        } else {
            Err("tpm key changed")
        }
    }

    /// The mode the loader measured into PCR 13 in the `hash` bank; a boot
    /// with options, or with anything else there, is refused.
    fn measured_mode(&mut self, hash: Hash) -> Result<Mode, Failure> {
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
        let _ = self.call(&adkos_tpm::flush(item));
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
    fn seal(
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
            self.keep_attempts_limited(&primary, hash);
        }
        let _ = self.call(&adkos_tpm::flush(primary.handle));
        let object = object.map_err(|_| "seal")?;
        let mut line = Text::<64>::new();
        let _ = write!(
            line,
            "users sealed bank={} aes={}",
            hash.label(),
            profile.aes
        );
        report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
        Ok(SealedBlob {
            blob: adkos_tpm::pin(profile, &object, &primary.name, policy.format()),
            branches: policy.branches(),
        })
    }

    /// `header` with the object of every password slot of the TPM sealed again
    /// to `release`, or also to the values a raise moves it to, each with the
    /// auth value that the `machine` secret keeps for it.
    fn seal_slots(
        &mut self,
        header: &Header,
        machine: &MachineSecret,
        (release, raised): (adkos_tpm::Requirement<'_>, Option<(u64, u64)>),
        pinned: &Pinned,
    ) -> Result<Header, Failure> {
        let boot = same_mode(
            self.sealable()?,
            mode_value(header.record(RecordKind::Mode, 0)),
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
    fn sealable(&mut self) -> Result<Sealable, Failure> {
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
    fn create_signing_key(&mut self, auth: &[u8], proved: &Pinned) -> Result<Vec<u8>, Failure> {
        let (profile, hash) = (proved.profile, proved.profile.hash);
        let primary = self.pinned_primary(proved)?;
        let object = self.create(&primary, hash, KEY_PATIENCE, |parent| {
            adkos_tpm::create_signing_key(parent, auth, hash)
        });
        let _ = self.call(&adkos_tpm::flush(primary.handle));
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
    fn proved_primary(&mut self, hash: Hash, mode: Mode) -> Result<Pinned, Failure> {
        let profile = self.profile(hash)?;
        let primary = self.primary(profile)?;
        let proved = self.prove_with_endorsement(&primary, mode);
        let _ = self.call(&adkos_tpm::flush(primary.handle));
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
        let _ = self.call(&adkos_tpm::flush(handle));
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
        let _ = self.call(&adkos_tpm::flush(session));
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
            let _ = self.call(&adkos_tpm::flush(session));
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
            let _ = self.call(&adkos_tpm::flush(ready.handle));
        }
        let _ = self.call(&adkos_tpm::flush(ready.primary.handle));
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
                let mut line = Text::<96>::new();
                let _ = write!(
                    line,
                    "users secure boot key not persistent reason={failure}"
                );
                report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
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
            let _ = self.call(&adkos_tpm::flush(primary.handle));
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
                let _ = self.call(&adkos_tpm::flush(primary.handle));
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
            adkos_tpm::done(&self.call(&adkos_tpm::evict())?).map_err(persist_refusal)?;
            persisted = adkos_tpm::done(&self.call(&adkos_tpm::persist(handle))?);
        }
        persisted.map_err(persist_refusal)
    }

    /// The modulus of the writer `key`, once this TPM holds or loads it.
    fn writer_modulus(&mut self, key: &WriterKey) -> Result<[u8; MODULUS], Failure> {
        self.with_writer(key, |_, ready| Ok(ready.modulus))
    }

    /// The writer `key`, used with `key_auth`, signs the SHA-256 `digest`
    /// through a salted HMAC session, so the auth value never crosses the
    /// bus.
    fn sign(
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
            let _ = self.call(&adkos_tpm::flush(session.handle));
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
    fn writer_release(&mut self, sealed: &[u8], writer: &[u8]) -> Result<(u64, u64), Failure> {
        let sealed = adkos_tpm::unpin(sealed).ok_or("corrupt seal")?;
        let primary = self.primary(sealed.profile)?;
        let read = if sealed.pinned == primary.name {
            self.read_writer_release(&primary, writer)
        } else {
            Err(NOT_HELD)
        };
        let _ = self.call(&adkos_tpm::flush(primary.handle));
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
                adkos_tpm::release_values(&answer, &session, &fresh).map_err(read_refusal)
            });
        if read.is_err() {
            let _ = self.call(&adkos_tpm::flush(session.handle));
        }
        read
    }

    /// Defines the release index again, written only with the writer `key`
    /// used with `key_auth`, and writes `values` to it.
    fn define_release(
        &mut self,
        key: &WriterKey,
        key_auth: &[u8],
        values: (u64, u64),
    ) -> Result<(), Failure> {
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
    fn raise_release(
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
            let _ = self.call(&adkos_tpm::flush(policy.handle));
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
            let _ = self.call(&adkos_tpm::flush(session.handle));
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
    /// and every release, so a lockout hierarchy left without an auth value
    /// is taken on the next boot, and tells the console when that fails.
    fn keep_attempts_limited(&mut self, primary: &adkos_tpm::Primary, hash: Hash) {
        if let Err(failure) = self.limit_attempts(primary, hash) {
            let mut line = Text::<64>::new();
            let _ = write!(line, "users lockout open reason={failure}");
            report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
        }
    }

    /// Makes the TPM count wrong auth values: [`MAX_TRIES`] before it
    /// refuses, one forgiven every [`FORGIVE_AFTER`] seconds, then gives the
    /// lockout hierarchy a random auth value that is forgotten at once, so
    /// no one can reset the count or raise the limits. A TPM whose lockout
    /// hierarchy already has an auth value is left as it is. The change is
    /// taken as done only with the TPM's HMAC over its answer.
    fn limit_attempts(&mut self, primary: &adkos_tpm::Primary, hash: Hash) -> Result<(), Failure> {
        let owned = adkos_tpm::lockout_owned(&self.call(&adkos_tpm::permanent())?);
        if owned.map_err(|_| "unreadable")? {
            return Ok(());
        }
        let limits = adkos_tpm::lockout_parameters(MAX_TRIES, FORGIVE_AFTER, LOCKOUT_RECOVERY);
        adkos_tpm::done(&self.call(&limits)?).map_err(|_| "refused")?;
        let auth = Self::fresh_secret::<SECRET>()?;
        let nonce = Self::nonce(hash)?;
        let session = self.start_session(primary, hash, SessionKind::Hmac)?;
        let answer = self.call(&adkos_tpm::change_lockout_auth(
            &session,
            &nonce,
            auth.expose(),
        ));
        let proved = adkos_tpm::with_auth(&session, auth.expose());
        let changed = answer.and_then(|answer| {
            adkos_tpm::lockout_changed(&answer, &proved, &nonce).map_err(|_| "refused")
        });
        if changed.is_err() {
            let _ = self.call(&adkos_tpm::flush(session.handle));
        }
        changed
    }

    /// The hash of `hash`'s bank and PCRs 4 and 7 there.
    fn boot_record(&mut self, hash: Hash) -> Result<Vec<u8>, Failure> {
        let [manager, secure, ..] = self.pcrs(hash)?;
        Ok(adkos_tpm::boot_record(hash, &manager, &secure))
    }

    /// The modulus of the Secure Boot key whose certificate the event log
    /// shows as `PK`, with Secure Boot on under `staged`, once the log's
    /// PCR 7 entries replay to this TPM's SHA-256 PCR 7 (see
    /// [`measured::enrolled_key`]).
    fn enrolled_key(&mut self, staged: &measured::StagedKeys<'_>) -> Option<[u8; MODULUS]> {
        let [_, secure, ..] = self.pcrs(Hash::Sha256).ok()?;
        let log = read_whole(EVENT_LOG, adkos_bootinfo::MAX_EVENT_LOG).ok()?;
        measured::enrolled_key(&log, &secure, staged).map(|key| *key.modulus())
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

    /// Extends PCR 15 in every bank that holds it, then checks that `sealed`
    /// no longer opens.
    fn cap(&mut self, sealed: &[u8], auth: &[u8]) -> Result<(), Failure> {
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
                    Err(code) if adkos_tpm::wrong_auth(code) => Err("wrong password"),
                    Err(adkos_tpm::LOCKOUT) => Err("too many attempts, wait"),
                    Err(_) => Err("refused"),
                },
            );
        if secret.is_err() {
            let _ = self.call(&adkos_tpm::flush(handle));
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
    fn start_session(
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
            let _ = self.call(&adkos_tpm::flush(handle));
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
            let _ = self.call(&adkos_tpm::flush(session.handle));
        }
        created
    }

    /// A fresh nonce as long as `hash`'s digest.
    fn nonce(hash: Hash) -> Result<Vec<u8>, Failure> {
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

    fn random(&mut self, out: &mut [u8]) -> Result<(), Failure> {
        adkos_tpm::mix_random(out, |command| self.call(command)).map_err(|error| match error {
            adkos_tpm::RandomError::Call(failure) => failure,
            adkos_tpm::RandomError::Answer(_) => "random",
        })
    }

    /// Defines the boot counter if it is missing and moves it on once, so
    /// it holds a value; answers that value.
    fn create_counter(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        match adkos_tpm::done(&self.call(&adkos_tpm::define_counter())?) {
            Ok(()) | Err(adkos_tpm::DEFINED) => self.advance(pinned),
            Err(_) => Err("counter refused"),
        }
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
        let _ = self.call(&adkos_tpm::flush(primary.handle));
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
            let _ = self.call(&adkos_tpm::flush(session.handle));
        }
        value
    }

    fn epoch(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        self.check_counter()?;
        self.read_counter(pinned)
    }

    fn advance(&mut self, pinned: &Pinned) -> Result<u64, Failure> {
        self.check_counter()?;
        let answer = self.call(&adkos_tpm::increment_counter())?;
        adkos_tpm::done(&answer).map_err(|_| "counter refused")?;
        self.read_counter(pinned)
    }
}

/// The files service, on its channel.
struct Files(u64);

impl Files {
    fn check<T>(result: Result<T, file::Fault>) -> Result<T, Failure> {
        result.map_err(|fault| match fault {
            file::Fault::Failed(file::Failure::NotFound) => "not found",
            file::Fault::Failed(file::Failure::Exists) => "exists",
            file::Fault::Failed(file::Failure::Device) => "storage device",
            file::Fault::Failed(file::Failure::Corrupt) => "storage corrupt",
            file::Fault::Failed(file::Failure::Full | file::Failure::TooLarge) => "storage full",
            file::Fault::Failed(_) | file::Fault::Status(_) => "storage",
            file::Fault::Channel(_) => "no storage",
        })
    }

    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        let mut bytes = Vec::new();
        loop {
            let offset = bytes.len() as u64;
            if Self::check(file::get(self.0, path, offset, &mut bytes))? == 0 {
                return Ok(bytes);
            }
            if bytes.len() > LARGEST {
                return Err("too large");
            }
        }
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        Self::check(file::set(self.0, path, data))
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        match Self::check(file::remove(self.0, path)) {
            Ok(()) | Err("not found") => Ok(()),
            Err(failure) => Err(failure),
        }
    }

    fn names(&self, path: &str) -> Result<Vec<String>, Failure> {
        let mut names = Vec::new();
        loop {
            let start = u32::try_from(names.len()).map_err(|_| "too large")?;
            let more = Self::check(file::list(self.0, path, start, |entry| {
                names.push(String::from(entry.name.0));
            }))?;
            if !more {
                return Ok(names);
            }
        }
    }

    /// Whether `files` serves the volume it was answered: it ends, closing
    /// its channel, when the volume does not mount or is out of step with
    /// the boot counter.
    fn serving(&self) -> Result<(), Failure> {
        match Self::check(file::list(self.0, "/", 0, |_| {})) {
            Err(failure @ "no storage") => Err(failure),
            _ => Ok(()),
        }
    }

    fn directory(&self, path: &str) -> Result<(), Failure> {
        match Self::check(file::new(self.0, path, true)) {
            Ok(()) | Err("exists") => Ok(()),
            Err(failure) => Err(failure),
        }
    }
}

impl Store for Files {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        Self::read(self, path)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        Self::write(self, path, data)
    }
}

/// What the encrypted disk waits for; `New` and `Locked` keep the request
/// of `files` until the shell gives a disk secret, with the bytes of the
/// partition, and `Open` keeps the volume header, whose slots prove the
/// machine's owner.
enum Disk {
    Open(Header),
    New(wire::Header, u64),
    Locked(Locked),
    Failed,
}

/// The secret the TPM seals, which accounts and the disk's PIN slot are
/// bound to.
type MachineSecret = Secret<[u8; SECRET]>;

/// The machine secret in what the TPM unsealed.
fn machine_secret(unsealed: &Secret<Vec<u8>>) -> Result<MachineSecret, Failure> {
    if unsealed.expose().len() != SECRET {
        return Err("corrupt seal");
    }
    let mut machine = Secret::unfilled();
    machine.expose_mut().copy_from_slice(unsealed.expose());
    Ok(machine)
}

/// The copies of a volume's header as the disk holds them, and the bytes of
/// its partition.
struct Stored {
    copies: [Vec<u8>; 2],
    partition: u64,
}

impl Stored {
    fn read(&self) -> Result<Copies<'_>, Failure> {
        let [first, second] = &self.copies;
        read([first, second], self.partition).map_err(|_| "tampered")
    }
}

/// A volume `files` asked to open, with its header and the TPM's secret
/// released from it, or why that failed.
struct Locked {
    request: wire::Header,
    stored: Stored,
    /// The seal of the disk prompt's slot (see [`seal_of`]).
    sealed: Vec<u8>,
    /// Whether the recovery code may seal the disk again: the TPM refuses
    /// the secret as changed, and this boot is the one the header records
    /// or the first after enrolment (see [`Service::reseal`]).
    resealable: bool,
    /// The machine secret, or why the TPM did not release it; [`PENDING`]
    /// until the disk secret is typed, which the seal's auth value needs.
    machine: Result<MachineSecret, Failure>,
}

/// A new volume: its key, its header, the bytes of that header while the
/// volume is being made and once finished, the boot counter's value, and the
/// machine secret with its sealed blob.
struct Built {
    key: Secret<Key>,
    header: Header,
    first: Vec<u8>,
    finished: Vec<u8>,
    epoch: u64,
    machine: MachineSecret,
    sealed: Vec<u8>,
    /// The seal's auth value, derived from the disk secret.
    auth: Secret<[u8; SECRET]>,
}

/// A blob the TPM sealed, and the policy digest of each branch it opens
/// under.
#[derive(Default)]
struct SealedBlob {
    blob: Vec<u8>,
    branches: Vec<Vec<u8>>,
}

/// A disk secret stretched for the slot whose salt and nonce are `random`.
struct NewSecret {
    factor: Factor,
    random: [u8; SLOT_RANDOM],
}

/// A new machine secret, its seal (empty without a TPM), and the name of the
/// Secure Boot key that writes the release index the seal requires.
struct Seal {
    machine: MachineSecret,
    sealed: SealedBlob,
    writer: Option<Writer>,
    /// The mode the boot that sealed measured, which the header records.
    mode: Mode,
}

/// A boot that may seal: the bank, PCRs 4, 7 and 12 there and the mode
/// the loader measured into PCR 13.
struct Sealable {
    hash: Hash,
    measured: [Vec<u8>; 3],
    mode: Mode,
}

/// A seal a reseal replaces, with the name of the Secure Boot key its
/// header records as the release index's writer.
struct OldSeal<'a> {
    sealed: &'a [u8],
    writer: &'a [u8],
    /// The writer's blob.
    key: &'a [u8],
}

/// The Secure Boot key that writes the release index, by its name and
/// its blob, and the values the index holds.
struct Writer {
    name: Vec<u8>,
    blob: Vec<u8>,
    values: (u64, u64),
}

/// A volume the recovery code opened, with its proved header and the seal its
/// disk prompt's slot holds.
struct Opened {
    key: Secret<Key>,
    header: Header,
    sealed: Vec<u8>,
}

/// What opened a volume: its key, and the auth value of its seal when that was
/// the disk's password.
struct Unlocked {
    key: Secret<Key>,
    auth: Option<Secret<[u8; SECRET]>>,
}

/// A volume sealed again to a changed TPM: the server's new secret, if any,
/// the new machine secret with its sealed blob, the new header, and the boot
/// counter with whether the volume adopts it.
struct Resealed {
    secret: Option<Secret<String>>,
    auth: Secret<[u8; SECRET]>,
    machine: MachineSecret,
    sealed: Vec<u8>,
    header: Header,
    /// The copy to store the header in first, and its bytes.
    stored: (usize, Vec<u8>),
    epoch: u64,
    adopt: bool,
}

/// The release index's writer, and the values to raise the index to.
struct Raise {
    writer: Vec<u8>,
    values: (u64, u64),
}

/// A volume header sealed again for a raise, the copy to store it in first
/// with its bytes, and the raise it waits for.
struct RaisedHeader {
    header: Header,
    stored: (usize, Vec<u8>),
    raise: Option<Raise>,
}

/// What `files` asks for first.
enum Asked {
    New(wire::Header, u64),
    Open(wire::Header, Stored),
}

struct Service {
    files: Files,
    tpm: Option<Tpm>,
    machine: Result<MachineSecret, Failure>,
    /// The primary of the seal the TPM released or made this boot, which
    /// authenticates the boot counter.
    pinned: Option<Pinned>,
    /// The Secure Boot key's auth value, derived from the volume key once
    /// `users` holds it (see [`Header::secure_boot_auth`]); the volume key itself is
    /// not kept.
    signing_auth: Option<Secret<[u8; 32]>>,
    /// The key that authenticates what `users` stages, derived with
    /// [`Self::signing_auth`] (see [`Header::staging_key`]).
    staging_key: Option<Secret<[u8; 64]>>,
    /// The release index's writer and the values to raise it to once the
    /// volume is mounted, after the header sealed to them was answered.
    raise: Option<Raise>,
    /// Set when this boot opened the volume under release values the TPM's
    /// index lags and that no raise will bring up to the loader's, so the
    /// machine secret is withheld (see [`NOT_RAISED`]).
    release_lags: bool,
    disk: Disk,
    /// Wrong disk secrets since the last right one, and when the last came.
    disk_attempts: DiskAttempts,
    keys: Keyring,
    attempts: Attempts,
    sessions: Vec<UserSession>,
}

impl Service {
    fn random<const N: usize>(&mut self) -> Result<[u8; N], Failure> {
        random(&mut self.tpm)
    }

    fn random_secret<const N: usize>(&mut self) -> Result<Secret<[u8; N]>, Failure> {
        random_secret(&mut self.tpm)
    }

    /// A copy of the machine secret, or why accounts cannot use it.
    fn machine(&self) -> Result<MachineSecret, Failure> {
        match &self.machine {
            Ok(machine) => Ok(Secret::new(*machine.expose())),
            Err(failure) => Err(failure),
        }
    }

    /// Starts the TPM and takes the one `volume` request of `files`: `new`
    /// and `open` wait for the shell. When `files` finds no volume it ends,
    /// and the disk stays closed.
    fn begin(&mut self) {
        match self.startup().and_then(|()| Self::first_request()) {
            Ok(Asked::New(request, partition)) => self.disk = Disk::New(request, partition),
            Ok(Asked::Open(request, stored)) => self.lock_volume(request, stored),
            Err(failure) => self.finish(Disk::Failed, Err(failure)),
        }
    }

    /// The first request of `files`, which is for a new volume or to open one;
    /// any other is refused.
    fn first_request() -> Result<Asked, Failure> {
        let mut buffer = [0; MAX_MESSAGE];
        let (header, body, handle) =
            protocol::wait_message(FILES, &mut buffer).map_err(|_| "no storage")?;
        let asked = match volume::Request::decode(&header, body, handle.as_slice(), volume::SINCE) {
            Ok(volume::Request::New(new)) => Some(Asked::New(header, new.partition)),
            Ok(volume::Request::Open(open)) => {
                headers::take(open.copies.raw(), [open.first, open.second]).map(|copies| {
                    let partition = open.partition;
                    Asked::Open(header, Stored { copies, partition })
                })
            }
            _ => None,
        };
        asked.ok_or_else(|| {
            refuse_files(&header);
            "no storage"
        })
    }

    fn startup(&mut self) -> Result<(), Failure> {
        let Some(tpm) = &mut self.tpm else {
            return Ok(());
        };
        match adkos_tpm::done(&tpm.call(&adkos_tpm::startup())?) {
            Ok(()) | Err(adkos_tpm::INITIALIZE) => Ok(()),
            Err(_) => Err("startup"),
        }
    }

    /// Derives the Secure Boot key's auth value and the staging key from the
    /// volume key.
    fn derive_keys(&mut self, header: &Header, key: &Key) {
        self.signing_auth = Some(header.secure_boot_auth(key));
        self.staging_key = Some(header.staging_key(key));
    }

    fn cap(&mut self, sealed: &[u8], auth: &[u8]) -> Result<(), Failure> {
        match (&mut self.tpm, sealed.is_empty()) {
            (Some(tpm), false) => tpm.cap(sealed, auth),
            _ => Ok(()),
        }
    }

    /// Records the end of starting, with the state of the disk and the
    /// machine secret, and tells the console.
    fn finish(&mut self, disk: Disk, machine: Result<MachineSecret, Failure>) {
        self.disk = disk;
        self.machine = machine;
        self.raise_pending();
        if core::mem::take(&mut self.release_lags) {
            self.machine = Err(NOT_RAISED);
        }
        let mut line = Text::<96>::new();
        let _ = match self.machine {
            Ok(_) => write!(
                line,
                "users ok tpm={}",
                if self.tpm.is_some() { "yes" } else { "no" }
            ),
            Err(failure) => write!(line, "users unavailable reason={failure}"),
        };
        report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
        let key = self.prepare_signing_key();
        if let Some(key) = &key {
            self.stage_enrolment(key);
        }
        if matches!(self.disk, Disk::Open(_)) {
            self.warn_of_secure_boot(key.as_ref().map(|(_, modulus)| modulus));
        }
    }

    /// Tells the console how to finish Secure Boot when this boot does not
    /// run under the machine's own key, the one with `modulus`: with Secure
    /// Boot off, or on under other keys, anyone with the machine in hand
    /// can start another loader and show a password prompt like ours. When
    /// the key cannot be checked, it says why instead of giving advice, and
    /// under the machine's own key it says only that.
    fn warn_of_secure_boot(&mut self, modulus: Option<&[u8; MODULUS]>) {
        let checked = match (sys_field("sys/secureboot", "enabled"), modulus) {
            _ if self.tpm.is_none() => Err("no tpm"),
            (Some(1), Some(modulus)) => self.check_own_key(modulus),
            (Some(1), None) => Err("no signing key"),
            _ => return report(SECURE_BOOT_OFF_WARNING),
        };
        let mut line = Text::<96>::new();
        let _ = match checked {
            Ok(()) => return report("users secure boot on own key"),
            Err(OTHER_KEYS) => return report(FOREIGN_KEYS_WARNING),
            Err(failure) => write!(line, "secure boot unverified reason={failure}"),
        };
        report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
    }

    /// Checks that the event log, which the TPM's PCR 7 vouches for, shows
    /// the key with `modulus` as `PK`, under the keys the staging partition
    /// holds.
    fn check_own_key(&mut self, modulus: &[u8; MODULUS]) -> Result<(), Failure> {
        let (database, exchange_key) =
            staged_keys(self.staging_key.as_ref().map(|key| &key.expose()[..]))?;
        let staged = measured::StagedKeys {
            database: &database,
            exchange_key: &exchange_key,
        };
        match self.tpm.as_mut().and_then(|tpm| tpm.enrolled_key(&staged)) {
            Some(enrolled) if enrolled == *modulus => Ok(()),
            _ => Err(OTHER_KEYS),
        }
    }

    /// The release index's writer the open volume's header records, with
    /// the key's blob the header holds when it is that key's. The header
    /// was authenticated when the volume opened, and the TPM checks the
    /// blob when it loads it.
    fn writer_key(&self) -> Result<WriterKey, Failure> {
        let Disk::Open(header) = &self.disk else {
            return Err("disk closed");
        };
        let writer = header.record(RecordKind::Writer, 0).ok_or("no writer")?;
        let blob = header.record(RecordKind::WriterKey, 0);
        WriterKey::new(writer, blob, self.pinned.as_ref()).ok_or("not the release writer")
    }

    /// Raises the release index to the values an update asks for, with the
    /// writer the open volume's header names; when the raise fails, the
    /// machine secret is withheld (see [`NOT_RAISED`]).
    fn raise_pending(&mut self) {
        let Some(Raise { writer, values }) = self.raise.take() else {
            return;
        };
        if self.machine.is_err() {
            return;
        }
        let raised = match (self.writer_key(), &mut self.tpm, self.signing_auth.as_ref()) {
            (Ok(key), Some(tpm), Some(auth)) if key.name == writer => {
                tpm.raise_release(&key, auth.expose(), values, true)
            }
            (Ok(_), Some(_), Some(_)) => Err("not the release writer"),
            (Err(failure), ..) => Err(failure),
            _ => Err("no signing key"),
        };
        report_raise(raised, values);
        self.release_lags |= raised.is_err();
    }

    /// Takes the Secure Boot key the volume header names, checks that this TPM
    /// holds or loads it, makes its certificate when it has none yet, and
    /// tells the console a fingerprint of the key. Its auth value is
    /// derived from the volume key, which a reseal keeps, so the key
    /// outlives the machine secret on an encrypted volume. Answers the key
    /// and its modulus once it is ready.
    ///
    /// The key is used only on a boot the TPM released the machine secret
    /// to, the measured boot the seal requires: whoever opens the volume
    /// can derive the auth value, so this gate is what keeps a boot opened
    /// with the recovery code alone, which the seal did not match, from
    /// certifying with the key or staging an enrolment.
    fn prepare_signing_key(&mut self) -> Option<(WriterKey, [u8; MODULUS])> {
        let key = self.writer_key();
        let (Ok(_), Some(tpm), Some(auth)) =
            (&self.machine, &mut self.tpm, self.signing_auth.as_ref())
        else {
            return None;
        };
        let prepared = key.and_then(|key| {
            let modulus = tpm.writer_modulus(&key)?;
            certify(&self.files, tpm, (&key, auth.expose()), modulus)?;
            Ok((key, modulus))
        });
        let mut line = Text::<96>::new();
        let _ = match &prepared {
            Ok((_, modulus)) => {
                let fingerprint = fingerprint(modulus);
                let fingerprint = core::str::from_utf8(fingerprint.as_bytes()).unwrap_or_default();
                write!(line, "users secure boot key {fingerprint} certified")
            }
            Err(failure) => write!(line, "users secure boot key unavailable reason={failure}"),
        };
        report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
        prepared.ok()
    }

    /// Stages what enrols the Secure Boot key whose blob and modulus are
    /// `key`, while Secure Boot is off, and tells the console how it went.
    fn stage_enrolment(&mut self, key: &(WriterKey, [u8; MODULUS])) {
        let staged = self.enrolment(key).and_then(|payloads| {
            let staging_key = self.staging_key.as_ref().ok_or("no staging key")?;
            write_staging(&payloads, staging_key.expose())
        });
        let mut line = Text::<96>::new();
        let _ = match staged {
            Ok(generation) => write!(line, "users secure boot staged generation={generation}"),
            Err(failure) => write!(line, "users secure boot not staged reason={failure}"),
        };
        report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
    }

    /// The payloads that enrol `key`, signed by the TPM, once Secure Boot
    /// is off and the loader is the one the firmware measured. The event
    /// log is only the loader's copy, but the key signs only after the TPM
    /// released the machine secret to this boot's PCR 4, so a log that
    /// names another loader cannot get that one signed. The gate on the
    /// released machine secret is that check: the key's auth value comes
    /// from the volume key, which the recovery code opens on any boot.
    fn enrolment(
        &mut self,
        (writer, modulus): &(WriterKey, [u8; MODULUS]),
    ) -> Result<Vec<(staging::Kind, Vec<u8>)>, Failure> {
        let (Ok(_), Some(tpm), Some(auth)) =
            (&self.machine, &mut self.tpm, self.signing_auth.as_ref())
        else {
            return Err("no key");
        };
        if sys_field("sys/secureboot", "enabled") != Some(0) {
            return Err("secure boot not off");
        }
        let (loader, log) = measured_loader()?;
        let key = adkos_secure_boot::SecureBootKey::new(*modulus);
        let certificate = self.files.read(SIGNING_CERTIFICATE)?;
        let certified = key
            .certificate_signature(&certificate)
            .ok_or("no certificate")?;
        let sign = |digest: &[u8; 32]| tpm.sign(writer, auth.expose(), digest);
        enrol::payloads(&key, &certified, (&loader, &log), sign).map_err(|refusal| match refusal {
            enrol::Refusal::Sign(failure) => failure,
            enrol::Refusal::Unsignable => "loader unsignable",
        })
    }

    /// Keeps an `open` request waiting for the shell, with the TPM's secret
    /// released from its header already; a header that does not parse is
    /// refused at once.
    fn lock_volume(&mut self, request: wire::Header, stored: Stored) {
        let Ok(copies) = stored.read() else {
            refuse_files(&request);
            return self.finish(Disk::Failed, Err("tampered"));
        };
        let claims = copies.claims();
        let sealed = seal_of(claims.disk_slot().as_ref(), claims.tpm_profile().as_ref());
        let machine = if self.other_mode(claims.record(RecordKind::Mode)) {
            Err("boot options")
        } else if sealed.is_empty() {
            self.release(&sealed, &[])
        } else {
            self.ready(&sealed).and(Err(PENDING))
        };
        let resealable =
            matches!(machine, Err("locked" | "tpm key changed")) && self.may_reseal_as(claims);
        self.disk = Disk::Locked(Locked {
            request,
            stored,
            sealed,
            resealable,
            machine,
        });
    }

    /// [`Self::may_reseal`], by what a header not yet proved `claims`.
    fn may_reseal_as(&mut self, claims: Claims<'_>) -> bool {
        claims
            .record(RecordKind::Writer)
            .is_some_and(|writer| self.may_reseal(claims.record(RecordKind::Boot), writer, None))
    }

    /// A record of the measured boot the machine secret `sealed` was sealed
    /// in: the hash of its bank and PCRs 4 and 7 there, the loader the
    /// firmware ran and the Secure Boot state; `None` without a TPM.
    fn boot_record(&mut self, sealed: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        let (Some(tpm), Some(blob)) = (self.tpm.as_mut(), adkos_tpm::unpin(sealed)) else {
            return Ok(None);
        };
        tpm.boot_record(blob.profile.hash).map(Some)
    }

    /// Whether this boot may seal the disk again, by the boot `recorded`
    /// in its header and the release index's `writer` the header names:
    /// the boot it records, or a boot under exactly the keys enrolling the
    /// writer staged (see [`Self::boot_under_staged_keys`]), whose staging
    /// header must be authentic under `staging_key` when it is given.
    fn may_reseal(
        &mut self,
        recorded: Option<&[u8]>,
        writer: &[u8],
        staging_key: Option<&[u8]>,
    ) -> bool {
        self.same_boot(recorded) || self.boot_under_staged_keys(recorded, writer, staging_key)
    }

    /// Whether this boot is the one `recorded`, by its own bank.
    fn same_boot(&mut self, recorded: Option<&[u8]>) -> bool {
        let hash = recorded
            .and_then(adkos_tpm::recorded_manager)
            .map(|(hash, _)| hash);
        match (self.tpm.as_mut(), hash) {
            (Some(tpm), Some(hash)) => tpm
                .boot_record(hash)
                .is_ok_and(|current| Some(&current[..]) == recorded),
            _ => false,
        }
    }

    /// Whether this boot runs under exactly the Secure Boot keys the
    /// machine staged to enrol its own key, the one named `writer`, as the
    /// first boot after enrolment does: the loader is the one in the boot
    /// `recorded` (PCR 4), the kernel saw Secure Boot on, and the event
    /// log, which the TPM's PCR 7 vouches for, shows Secure Boot on with
    /// that key's certificate as `PK` and `KEK`, and `db` and `KEK` as the
    /// staging partition holds them, authentic under `staging_key` when it
    /// is given. Clearing the keys and enrolling changed PCR 7, so the seal
    /// does not open; any other change of PCR 7, such as Secure Boot off or
    /// other keys, never seals again.
    fn boot_under_staged_keys(
        &mut self,
        recorded: Option<&[u8]>,
        writer: &[u8],
        staging_key: Option<&[u8]>,
    ) -> bool {
        let recorded = recorded.and_then(adkos_tpm::recorded_manager);
        let (Some(tpm), Some((hash, loader))) = (self.tpm.as_mut(), recorded) else {
            return false;
        };
        let same_loader = sys_field("sys/secureboot", "enabled") == Some(1)
            && tpm.pcrs(hash).is_ok_and(|[manager, ..]| manager == loader);
        if !same_loader {
            return false;
        }
        let Ok((database, exchange_key)) = staged_keys(staging_key) else {
            return false;
        };
        let staged = measured::StagedKeys {
            database: &database,
            exchange_key: &exchange_key,
        };
        tpm.enrolled_key(&staged)
            .is_some_and(|modulus| adkos_tpm::names_signing_key(writer, &modulus))
    }

    fn disk_state(&self) -> account::Disk {
        match self.disk {
            Disk::Open(_) => account::Disk::Open,
            Disk::New(..) => account::Disk::New,
            Disk::Locked(_) => account::Disk::Locked,
            Disk::Failed => account::Disk::Failed,
        }
    }

    /// Sets up a new disk for `name` and its password, or for a server
    /// when `name` is empty, then creates that first account. The shell
    /// never sends an empty name: the server path is kept for the advanced
    /// install ([installer](../../docs/installer.md#the-installer)).
    fn setup(&mut self, name: &str, password: &str) -> Result<Answer, Failure> {
        let Disk::New(request, partition) = self.disk else {
            return Err("bad request");
        };
        let server = name.is_empty();
        if !server && !valid(name) {
            return Err("bad name");
        }
        if !server && !strong_pin(password.as_bytes()) {
            return Err("weak password");
        }
        let built = self.server_secret(server).and_then(|secret| {
            let pin = secret.as_ref().map_or(password, |secret| secret.expose());
            let code = self.random_secret::<CODE>()?;
            let built = self.build_volume(pin.as_bytes(), code.expose(), partition)?;
            Ok((secret, code, built))
        });
        let (secret, code, built) = match built {
            Ok(built) => built,
            Err(failure) => {
                refuse_files(&request);
                return self.fail(failure);
            }
        };
        let answered = answer_new(&request, &built).and_then(|()| self.files.serving());
        if let Err(failure) = answered {
            return self.fail(failure);
        }
        let machine = self.mounted(&built.sealed, built.auth.expose(), Ok(built.machine));
        self.finish(Disk::Open(built.header), machine);
        let account = match (server, self.machine()) {
            (false, Ok(machine)) => match self.create(name, password, machine.expose()) {
                Ok((code, _)) => code,
                _ => nothing_shown(),
            },
            _ => nothing_shown(),
        };
        Ok(Answer::Setup {
            recovery: shown(code_text(code.expose()).expose())?,
            secret: secret.unwrap_or_else(nothing_shown),
            account,
        })
    }

    /// A random disk secret for a server, as shown, or `None` for a
    /// personal machine, whose password is the disk secret.
    fn server_secret(&mut self, server: bool) -> Result<Option<Secret<String>>, Failure> {
        if !server {
            return Ok(None);
        }
        for _ in 0..4 {
            let code = self.random_secret::<CODE>()?;
            let text = code_text(code.expose());
            if strong_pin(text.expose()) {
                return shown(text.expose()).map(Some);
            }
        }
        Err("entropy")
    }

    /// A new volume for a partition of `partition` bytes: its key, sealed
    /// machine secret and header with one slot for `pin` (with the TPM when
    /// there is one) and one for the recovery `code`.
    fn build_volume(
        &mut self,
        pin: &[u8],
        code: &[u8; CODE],
        partition: u64,
    ) -> Result<Built, Failure> {
        let len = disk::file_system_len(partition).ok_or("disk too small")?;
        let key = self.random_secret::<KEY>()?;
        let mut header = Header::new(Suite::AesXts, self.random()?, len);
        self.derive_keys(&header, key.expose());
        let random = self.random::<SLOT_RANDOM>()?;
        let recovery = Factor::random(code, salt_of(&random)?);
        header
            .wrap_slot(&NewSlot::Recovery, &recovery, key.expose(), &random)
            .ok_or("too large")?;
        let secret = self.new_secret(pin)?;
        let auth = secret.factor.auth();
        let machine = self.new_machine_secret()?;
        let seal = self.fresh(machine, auth.expose(), None)?;
        self.fill_header(&mut header, key.expose(), &secret, &seal)?;
        let first = header.encode_first(key.expose()).ok_or("too large")?;
        header.state = State::Ready;
        let finished = finished(&header, &first, (partition, key.expose())).ok_or("too large")?;
        let epoch = match (&mut self.tpm, &self.pinned) {
            (Some(tpm), Some(pinned)) => tpm.create_counter(pinned)?,
            (Some(_), None) => return Err("counter unreadable"),
            (None, _) => 0,
        };
        Ok(Built {
            key,
            header,
            first,
            finished,
            epoch,
            machine: seal.machine,
            sealed: seal.sealed.blob,
            auth,
        })
    }

    /// The disk secret `pin` stretched for a new slot.
    fn new_secret(&mut self, pin: &[u8]) -> Result<NewSecret, Failure> {
        let random = self.random::<SLOT_RANDOM>()?;
        let factor =
            Factor::password(pin, salt_of(&random)?, COST_FLOOR).map_err(|_| short_of_memory())?;
        Ok(NewSecret { factor, random })
    }

    /// Makes `header`, of the volume with `key`, the one of a new machine
    /// secret: its `seal`, a single password slot for the disk `secret` with
    /// the machine secret (with the TPM when there is one) and, with a TPM,
    /// the record of this boot and the Secure Boot key that writes the
    /// release index the seal requires. What the old machine secret kept, the
    /// other password slots and the TPM's lockout auth, is dropped.
    fn fill_header(
        &mut self,
        header: &mut Header,
        key: &Key,
        secret: &NewSecret,
        seal: &Seal,
    ) -> Result<(), Failure> {
        header.remove_password_slots();
        let blob = &seal.sealed.blob;
        let profile = sealing::profile(blob).and_then(|profile| profile.encode());
        let writer = seal.writer.as_ref();
        let mode = (seal.mode != Mode::Strict).then(|| alloc::vec![seal.mode.value()]);
        for (kind, body) in [
            (RecordKind::LockoutAuth, None),
            (RecordKind::TpmProfile, profile),
            (RecordKind::Boot, self.boot_record(blob)?),
            (RecordKind::Writer, writer.map(|writer| writer.name.clone())),
            (
                RecordKind::WriterKey,
                writer.map(|writer| writer.blob.clone()),
            ),
            (RecordKind::Mode, mode),
        ] {
            header.remove_record(kind);
            if body.is_some_and(|body| !header.set_record(kind, 0, body)) {
                return Err("too large");
            }
        }
        let password = Password {
            hint: NO_ACCOUNT,
            policy: PASSWORD_RULE,
            cost: COST_FLOOR,
        };
        let slot = if blob.is_empty() {
            NewSlot::Password { password }
        } else {
            let bit = header.free_bit().ok_or("corrupt seal")?;
            NewSlot::TpmPassword {
                password,
                machine: &seal.machine,
                sealed: sealing::slot(blob, seal.sealed.branches.clone(), bit)
                    .ok_or("corrupt seal")?,
                auth_nonce: self.random()?,
            }
        };
        header
            .wrap_slot(&slot, &secret.factor, key, &secret.random)
            .map(drop)
            .ok_or("too large")
    }

    /// Opens a locked disk whose TPM changed with its recovery `code`, seals
    /// a new machine secret and answers `files` with the volume key and a
    /// header whose disk secret is `password`, or a new server secret when it
    /// is empty, which it answers (the shell never sends an empty one; it is
    /// kept for the advanced install). The slot for the old disk secret is
    /// dropped: it needs the old machine secret.
    ///
    /// Only the boot the header records, which its MAC under the volume key
    /// covers, seals again: a new or cleared TPM in the same machine. A new
    /// loader, a program the firmware runs before it, or a change of Secure
    /// Boot is no reason, since sealing to it would hand the secret to
    /// whatever now runs first; the one exception is Secure Boot turned on
    /// under exactly the keys the machine staged to enrol its own (see
    /// [`Self::boot_under_staged_keys`]). A corrupt seal is not one either,
    /// so whoever can write the disk cannot make the owner seal it again and
    /// drop every account's machine binding.
    fn reseal(&mut self, code: &str, password: &str) -> Result<Answer, Failure> {
        let locked = match core::mem::replace(&mut self.disk, Disk::Failed) {
            Disk::Locked(locked) if locked.resealable => locked,
            other => {
                self.disk = other;
                return Err("bad request");
            }
        };
        let server = password.is_empty();
        let opened = if !server && !strong_pin(password.as_bytes()) {
            Err("weak password")
        } else {
            self.open_reseal(&locked.stored, code)
        };
        let opened = match opened {
            Ok(opened) => opened,
            Err(failure) => {
                self.disk = Disk::Locked(locked);
                return Err(failure);
            }
        };
        self.derive_keys(&opened.header, opened.key.expose());
        let resealed = match self.resealed_volume(&opened, &locked.stored, server, password) {
            Ok(resealed) => resealed,
            Err(failure) => {
                refuse_files(&locked.request);
                return self.fail(failure);
            }
        };
        let response = volume::OpenResponse::default()
            .with_key(wire::Bytes(opened.key.expose()))
            .with_epoch(resealed.epoch)
            .with_adopt(resealed.adopt);
        let stored = Some(&resealed.stored);
        let answered = answer_open(&locked.request, response, stored)
            .and_then(|()| self.answer_advance())
            .and_then(|()| self.files.serving());
        if let Err(failure) = answered {
            return self.fail(failure);
        }
        let machine = self.mounted(
            &resealed.sealed,
            resealed.auth.expose(),
            Ok(resealed.machine),
        );
        self.finish(Disk::Open(resealed.header), machine);
        Ok(Answer::Resealed(
            resealed.secret.unwrap_or_else(nothing_shown),
        ))
    }

    /// Whether this boot measured a mode other than the one a volume header
    /// `recorded`, unauthenticated, to choose what to ask for: such a
    /// boot is answered as one with options, whose secret the TPM keeps,
    /// so the recovery code opens the disk but never seals it again.
    fn other_mode(&mut self, recorded: Option<&[u8]>) -> bool {
        self.boot_mode()
            .is_ok_and(|mode| mode_value(recorded) != Some(mode.value()))
    }

    /// The mode this boot measured, `strict` without a TPM.
    fn boot_mode(&mut self) -> Result<Mode, Failure> {
        let Some(tpm) = self.tpm.as_mut() else {
            return Ok(Mode::Strict);
        };
        let (hash, _) = tpm.bank()?;
        tpm.measured_mode(hash)
    }

    /// Opens the volume `stored` with the recovery code `typed` for a reseal,
    /// on the boot its header records.
    fn open_reseal(&mut self, stored: &Stored, typed: &str) -> Result<Opened, Failure> {
        let copies = stored.read()?;
        let key = self.open_by_code(copies.claims(), typed)?;
        let proved = prove(&copies, key.expose())?;
        let header = proved.header();
        let writer = header.record(RecordKind::Writer, 0).ok_or("tampered")?;
        let staging_key = header.staging_key(key.expose());
        let boot = header.record(RecordKind::Boot, 0);
        if !self.may_reseal(boot, writer, Some(staging_key.expose())) {
            return Err("tampered");
        }
        let recorded = mode_value(header.record(RecordKind::Mode, 0)).ok_or("tampered")?;
        if recorded != self.boot_mode()?.value() {
            return Err("tampered");
        }
        Ok(Opened {
            key,
            header: header.clone(),
            sealed: seal_of(header.disk_slot().as_ref(), header.tpm_profile().as_ref()),
        })
    }

    /// A new machine secret and the header of the volume `opened` sealed to
    /// it, to replace the one `stored`, with its recovery slot and `password`
    /// or a new server secret, and the boot counter: the one the TPM holds, or
    /// a new one the volume adopts. The seal keeps the release index the old
    /// seal's writer writes, and so the Secure Boot key in the volume, while this TPM
    /// holds that index.
    fn resealed_volume(
        &mut self,
        opened: &Opened,
        stored: &Stored,
        server: bool,
        password: &str,
    ) -> Result<Resealed, Failure> {
        let secret = self.server_secret(server)?;
        let pin = secret.as_ref().map_or(password, |secret| secret.expose());
        let typed = self.new_secret(pin.as_bytes())?;
        let auth = typed.factor.auth();
        let machine = self.new_machine_secret()?;
        let record = |kind| opened.header.record(kind, 0).ok_or("tampered");
        let old = OldSeal {
            sealed: &opened.sealed,
            writer: record(RecordKind::Writer)?,
            key: record(RecordKind::WriterKey)?,
        };
        let seal = self.fresh(machine, auth.expose(), Some(old))?;
        let (mut header, key) = (opened.header.clone(), opened.key.expose());
        self.fill_header(&mut header, key, &typed, &seal)?;
        let replaced = prove(&stored.read()?, key)?.replace(&header, key);
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let pinned = self.pinned.as_ref().ok_or("counter unreadable")?;
        let (epoch, adopt) = match tpm.epoch(pinned) {
            Ok(epoch) => (epoch, false),
            Err(_) => (tpm.create_counter(pinned)?, true),
        };
        Ok(Resealed {
            secret,
            auth,
            machine: seal.machine,
            sealed: seal.sealed.blob,
            header,
            stored: replaced.ok_or("too large")?,
            epoch,
            adopt,
        })
    }

    /// The volume key, from the recovery slot that the code `typed` opens in
    /// the header with these `claims`; wrong attempts are delayed as at the
    /// disk prompt.
    fn open_by_code(&mut self, claims: Claims<'_>, typed: &str) -> Result<Secret<Key>, Failure> {
        if self.disk_attempts.waiting(clock()) {
            return Err("too many attempts, wait");
        }
        let key = parse_code(typed.as_bytes()).and_then(|code| claims.recover(code.expose()));
        if key.is_some() {
            self.disk_attempts.succeeded();
        } else {
            self.disk_attempts.failed(clock());
        }
        key.ok_or("wrong password")
    }

    /// Prepares the mounted volume for accounts and caps the TPM, once the
    /// disk is open; answers the machine secret accounts use.
    fn mounted(
        &mut self,
        sealed: &[u8],
        auth: &[u8],
        machine: Result<MachineSecret, Failure>,
    ) -> Result<MachineSecret, Failure> {
        let machine = machine?;
        self.files.directory(ROOT)?;
        self.cap(sealed, auth)?;
        Ok(machine)
    }

    /// Opens the locked disk with what the person typed: its password, a
    /// server's secret or the recovery code. Wrong attempts are delayed as
    /// account passwords are, and the disk stays locked after them.
    fn start(&mut self, typed: &str) -> Result<Answer, Failure> {
        let mut locked = match core::mem::replace(&mut self.disk, Disk::Failed) {
            Disk::Locked(locked) => locked,
            other => {
                self.disk = other;
                return Err("bad request");
            }
        };
        if locked.resealable {
            self.disk = Disk::Locked(locked);
            return Err("reseal");
        }
        if self.disk_attempts.waiting(clock()) {
            self.disk = Disk::Locked(locked);
            return Err("too many attempts, wait");
        }
        match self.unlock(&mut locked, typed) {
            Ok(unlocked) => {
                self.disk_attempts.succeeded();
                if matches!(locked.machine, Err(PENDING)) {
                    locked.machine = Err("opened by recovery code");
                }
                self.open_volume(locked, &unlocked)
            }
            Err(failure) => {
                if failure == "wrong password" {
                    self.disk_attempts.failed(clock());
                }
                self.disk = Disk::Locked(locked);
                Err(failure)
            }
        }
    }

    /// The key of the `locked` volume that `typed` opens, once it proves the
    /// header: as the recovery code when it has the shape of one, which needs
    /// neither the TPM nor stretching, or else as the disk password or a
    /// server's secret, which has that shape too.
    fn unlock(&mut self, locked: &mut Locked, typed: &str) -> Result<Unlocked, Failure> {
        let code = parse_code(typed.as_bytes());
        let copies = locked.stored.read()?;
        let slot = copies.claims().disk_slot();
        let recovered = code
            .as_ref()
            .and_then(|code| copies.claims().recover(code.expose()));
        let unlocked = match recovered {
            Some(key) => Unlocked { key, auth: None },
            None => self
                .unlock_by_password(locked, slot.as_ref(), typed)
                .map_err(|failure| match failure {
                    "tpm changed" | "boot options" if code.is_some() => "wrong password",
                    _ => failure,
                })?,
        };
        prove(&locked.stored.read()?, unlocked.key.expose())?;
        Ok(unlocked)
    }

    /// The key of the `locked` volume, with `typed` as the password of its
    /// `slot`. The TPM is asked for the machine secret with the auth value of
    /// what was typed, until it releases it or refuses this boot.
    fn unlock_by_password(
        &mut self,
        locked: &mut Locked,
        slot: Option<&Slot>,
        typed: &str,
    ) -> Result<Unlocked, Failure> {
        if let Err(failure) = locked.machine
            && failure != PENDING
        {
            return Err(unreleased(failure));
        }
        let slot = slot.ok_or("wrong password")?;
        let factor = slot
            .stretch(typed_pin(typed).expose())
            .map_err(|refused| match refused {
                Refused::NoMemory => short_of_memory(),
                Refused::Wrong => "wrong password",
            })?;
        let auth = factor.auth();
        self.release_typed(locked, auth.expose())?;
        let machine = locked
            .machine
            .as_ref()
            .map_err(|failure| unreleased(failure))?;
        let key = slot
            .volume_key(&factor, slot.needed(machine))
            .ok_or("wrong password")?;
        Ok(Unlocked {
            key,
            auth: Some(auth),
        })
    }

    /// Asks the TPM for the machine secret with the auth value `auth` of what
    /// was typed. A wrong secret fails here, counted by the TPM's lockout; a
    /// changed boot leaves the secret unreleased, or answers `reseal` when the
    /// recovery code may seal the disk again (see [`Locked::resealable`]).
    /// Any other failure, such as a busy TPM, is answered and leaves the
    /// secret pending, so the next attempt asks the TPM again.
    fn release_typed(&mut self, locked: &mut Locked, auth: &[u8]) -> Result<(), Failure> {
        if !matches!(locked.machine, Err(PENDING)) {
            return Ok(());
        }
        match self.release(&locked.sealed, auth) {
            Ok(machine) => locked.machine = Ok(machine),
            Err("locked") if self.may_reseal_as(locked.stored.read()?.claims()) => {
                locked.resealable = true;
                return Err("reseal");
            }
            Err(failure @ ("locked" | "tpm key changed" | "corrupt seal" | "boot options")) => {
                locked.machine = Err(failure);
            }
            Err(failure) => return Err(failure),
        }
        Ok(())
    }

    /// Answers `files` with the key and the boot counter, then its request
    /// to move the counter on, and opens the disk once `files` serves the
    /// volume. A disk opened by the recovery code while the
    /// TPM does not release the secret, but cannot be sealed again (see
    /// [`Locked::resealable`]), is not checked against the counter, and its
    /// accounts stay unavailable.
    fn open_volume(&mut self, locked: Locked, unlocked: &Unlocked) -> Result<Answer, Failure> {
        let key = unlocked.key.expose();
        let copies = locked.stored.read()?;
        let proved = prove(&copies, key)?;
        self.derive_keys(proved.header(), key);
        let raised = self.raised_header(&proved, &locked.machine, key);
        self.release_lags = raised.is_err();
        let raised = raised.ok().flatten();
        let epoch = match (&mut self.tpm, &locked.machine, &self.pinned) {
            (Some(tpm), Ok(_), Some(pinned)) => tpm.epoch(pinned),
            (Some(_), Ok(_), None) => Err("counter unreadable"),
            _ => Ok(0),
        };
        let repaired = || {
            proved
                .repair()
                .map(|(place, bytes)| (place, Vec::from(bytes)))
        };
        let (header, stored, raise) = match raised {
            Some(raised) => (raised.header, Some(raised.stored), raised.raise),
            None => (proved.header().clone(), repaired(), None),
        };
        let answered = epoch.and_then(|epoch| {
            let response = volume::OpenResponse::default()
                .with_key(wire::Bytes(key))
                .with_epoch(epoch);
            answer_open(&locked.request, response, stored.as_ref())?;
            if epoch != 0 {
                self.answer_advance()?;
            }
            self.files.serving()
        });
        if let Err(failure) = answered {
            if epoch.is_err() {
                refuse_files(&locked.request);
            }
            return self.fail(failure);
        }
        let sealed = seal_of(header.disk_slot().as_ref(), header.tpm_profile().as_ref());
        let auth = unlocked.auth.as_ref().map_or(&[][..], |auth| auth.expose());
        let machine = self.mounted(&sealed, auth, locked.machine);
        self.raise = raise;
        self.finish(Disk::Open(header), machine);
        Ok(Answer::Done)
    }

    /// The header `proved` with the volume `key`, with every slot of the TPM
    /// sealed again for `files` to store: to open under either the values the TPM's
    /// release index holds or raised ones, when the loader enforced values
    /// above those in the index (an update raised them), with the writer and
    /// values to raise the index to once the volume is mounted; or to the
    /// values the index holds alone, when a raise left a seal of both and
    /// the index is raised, so the previous release reads the header again.
    /// A power loss before the index is raised leaves a seal the next boot
    /// still opens (see [TPM hardening](../../../docs/tpm.md#rollback)).
    /// Answers the failure when a raise may be needed and could not be
    /// prepared, so the caller withholds the machine secret.
    fn raised_header(
        &mut self,
        proved: &Proved<'_>,
        machine: &Result<MachineSecret, Failure>,
        key: &Key,
    ) -> Result<Option<RaisedHeader>, Failure> {
        let (Ok(machine), Some(pinned), Some(tpm)) = (machine, &self.pinned, &mut self.tpm) else {
            return Ok(None);
        };
        let header = proved.header();
        let sealed = seal_of(header.disk_slot().as_ref(), header.tpm_profile().as_ref());
        let writer = header.record(RecordKind::Writer, 0).ok_or("tampered")?;
        let format = adkos_tpm::unpin(&sealed).ok_or("tampered")?.format;
        let read = tpm
            .writer_release(&sealed, writer)
            .or_else(|failure| match failure {
                NOT_HELD => Err(failure),
                _ => tpm.writer_release(&sealed, writer),
            })
            .and_then(|index| Ok((index, loader_release().ok_or("release unknown")?)));
        let (index, loader) = read.inspect_err(|failure| report_kept(failure))?;
        if loader.0 < index.0 || loader.1 < index.1 {
            report_kept(BELOW_INDEX);
            return Err(BELOW_INDEX);
        }
        let values = (index.0.max(loader.0), index.1.max(loader.1));
        let raised = (values != index).then_some(values);
        if raised.is_none() && format == Format::Release {
            return Ok(None);
        }
        let release = adkos_tpm::Requirement {
            writer,
            values: index,
        };
        let resealed = tpm
            .seal_slots(header, machine, (release, raised), pinned)
            .and_then(|header| {
                let stored = proved.replace(&header, key).ok_or("header too large")?;
                Ok((header, stored))
            });
        let (header, stored) = match resealed {
            Ok(resealed) => resealed,
            Err(failure) => {
                report_kept(failure);
                return if raised.is_some() {
                    Err(failure)
                } else {
                    Ok(None)
                };
            }
        };
        let raise = raised.map(|values| Raise {
            writer: Vec::from(writer),
            values,
        });
        Ok(Some(RaisedHeader {
            header,
            stored,
            raise,
        }))
    }

    /// Leaves the disk closed for good after `failure`.
    fn fail(&mut self, failure: Failure) -> Result<Answer, Failure> {
        self.finish(Disk::Failed, Err(failure));
        Err(failure)
    }

    fn answer_advance(&mut self) -> Result<(), Failure> {
        let mut buffer = [0; MAX_MESSAGE];
        let (header, body) = receive(&mut buffer)?;
        let request = volume::Request::decode(&header, body, &[], volume::SINCE);
        let epoch = match request {
            Ok(volume::Request::Advance(_)) => match (&mut self.tpm, &self.pinned) {
                (Some(tpm), Some(pinned)) => tpm.advance(pinned),
                _ => Err("gone"),
            },
            _ => Err("no storage"),
        };
        let level = volume::SINCE;
        let sent = match epoch {
            Ok(epoch) => {
                let response = volume::AdvanceResponse::default().with_epoch(epoch);
                protocol::answer(FILES, &header, Ok(&response), level)
            }
            Err(_) => protocol::answer::<u32>(
                FILES,
                &header,
                Err(volume::Failure::Refused.value()),
                level,
            ),
        };
        sent.map_err(|_| "no storage")?;
        epoch.map(drop)
    }

    /// A new machine secret for a seal: random with a TPM, and all zeros
    /// without one, where nothing seals it.
    fn new_machine_secret(&mut self) -> Result<MachineSecret, Failure> {
        if self.tpm.is_none() {
            return Ok(Secret::new([0; SECRET]));
        }
        self.random_secret::<SECRET>()
    }

    /// The `machine` secret sealed with `auth` to the release index (see
    /// [TPM hardening](../../../docs/tpm.md#rollback)): the one the `old`
    /// seal's writer writes, as it stands, when this TPM holds it, or else
    /// one a [new writer](Self::new_writer) writes.
    fn fresh(
        &mut self,
        machine: MachineSecret,
        auth: &[u8],
        old: Option<OldSeal<'_>>,
    ) -> Result<Seal, Failure> {
        let Some(tpm) = self.tpm.as_mut() else {
            return Ok(Seal {
                machine,
                sealed: SealedBlob::default(),
                writer: None,
                mode: Mode::Strict,
            });
        };
        let boot = tpm.sealable()?;
        let kept = match old {
            Some(old) => self
                .kept_writer(&old)?
                .map(|kept| (kept, Pinned::of(old.sealed))),
            None => None,
        };
        if let Some((kept, _)) = &kept {
            self.release_lags = loader_release() != Some(kept.values);
        }
        let (writer, proved) = match kept {
            Some((kept, pinned)) => (kept, Some(pinned.ok_or(NOT_HELD)?)),
            None => self
                .proved_writer(boot.hash, boot.mode)
                .map(|(writer, proved)| (writer, Some(proved)))?,
        };
        let release = adkos_tpm::Requirement {
            writer: &writer.name,
            values: writer.values,
        };
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let sealed = tpm.seal(
            machine.expose(),
            auth,
            &boot,
            release,
            None,
            proved.as_ref(),
        )?;
        self.pinned = Pinned::of(&sealed.blob);
        Ok(Seal {
            machine,
            sealed,
            writer: Some(writer),
            mode: boot.mode,
        })
    }

    /// The writer the `old` seal's header records and the values its
    /// release index holds, while this TPM holds that index; `None` when it
    /// does not (see [`Tpm::writer_release`]), so a new writer replaces it.
    /// Any other failure is answered, so the reseal fails and can be tried
    /// again rather than drop the key the firmware may trust.
    fn kept_writer(&mut self, old: &OldSeal<'_>) -> Result<Option<Writer>, Failure> {
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        match tpm.writer_release(old.sealed, old.writer) {
            Ok(values) => Ok(Some(Writer {
                name: Vec::from(old.writer),
                blob: Vec::from(old.key),
                values,
            })),
            Err(NOT_HELD) => Ok(None),
            Err(failure) => Err(failure),
        }
    }

    /// A [new writer](Self::new_writer) under the storage primary of a seal
    /// on `hash`, once the TPM proves that it holds that primary beside its
    /// endorsement key, and the primary as proved: a first seal goes to no
    /// other.
    fn proved_writer(&mut self, hash: Hash, mode: Mode) -> Result<(Writer, Pinned), Failure> {
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let proved = tpm.proved_primary(hash, mode)?;
        Ok((self.new_writer(&proved)?, proved))
    }

    /// A new Secure Boot key, whose auth value is derived from the volume
    /// key, which the volume header keeps, created under the `proved`
    /// primary; it defines the release index again, writes it the values
    /// the loader enforced and is made persistent in place of any object at
    /// its handle.
    fn new_writer(&mut self, proved: &Pinned) -> Result<Writer, Failure> {
        let values = loader_release().ok_or("release unknown")?;
        let auth = self.signing_auth.as_ref().ok_or("no signing auth")?;
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let blob = tpm.create_signing_key(auth.expose(), proved)?;
        let name = adkos_tpm::unpin(&blob).ok_or("corrupt signing key")?.name;
        let key = WriterKey::new(&name, Some(&blob), None).ok_or("corrupt signing key")?;
        tpm.define_release(&key, auth.expose(), values)?;
        Ok(Writer { name, blob, values })
    }

    /// Whether the TPM can release `sealed` once its auth value is known; a
    /// machine without a TPM always can.
    fn ready(&mut self, sealed: &[u8]) -> Result<(), Failure> {
        match &mut self.tpm {
            Some(tpm) if !sealed.is_empty() => tpm.ready(sealed),
            _ => Ok(()),
        }
    }

    fn release(&mut self, sealed: &[u8], auth: &[u8]) -> Result<MachineSecret, Failure> {
        if sealed.is_empty() {
            return Ok(Secret::new([0; SECRET]));
        }
        let secret = self
            .tpm
            .as_mut()
            .ok_or("tpm missing")?
            .release(sealed, auth)?;
        self.pinned = Pinned::of(sealed);
        Ok(secret)
    }

    fn check(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
        record: Record,
    ) -> Result<Secret<Key>, Failure> {
        let attempt = Attempt {
            name,
            record,
            password: password.as_bytes(),
            machine,
        };
        records::check(&self.files, &mut self.attempts, clock, attempt, COST).map_err(|failure| {
            if failure == NO_MEMORY {
                short_of_memory()
            } else {
                failure
            }
        })
    }

    /// Wraps `key` under `password` with `machine` and under the recovery
    /// `code` alone, and records the machine, so the code still recovers the
    /// account once the TPM releases a new machine secret. The `key` record
    /// is written last, as it ends a first unlock (see `is_pending`): a claim
    /// cut short before it is claimed again, never left without a recovery.
    fn bind(
        &mut self,
        name: &str,
        password: &str,
        code: &str,
        machine: &[u8],
        key: &Key,
    ) -> Result<(), Failure> {
        self.files
            .write(&path(name, "machine"), &machine_tag(machine))?;
        self.rewrap(name, code, &[], key, Record::Recovery)?;
        self.rewrap(name, password, machine, key, Record::Key)
    }

    fn rewrap(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
        key: &Key,
        record: Record,
    ) -> Result<(), Failure> {
        let random = self.random::<WRAP_RANDOM>()?;
        let attempt = Attempt {
            name,
            record,
            password: password.as_bytes(),
            machine,
        };
        records::rewrap(&self.files, attempt, key, &random, COST)
    }

    fn forget(&mut self, name: &str) {
        self.end_sessions(name);
        self.keys.forget(name);
    }

    /// Creates account `name`, locked; answers its recovery code and its key.
    fn create(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
    ) -> Result<(Secret<String>, Secret<Key>), Failure> {
        self.make_home(name)?;
        self.new_key(name, password, machine)
    }

    /// Creates account `name` waiting for its first unlock: its record
    /// `pending` wraps a throwaway key under a one-use code, so the code
    /// proves the user at that unlock and never opens the key `claim` makes.
    /// Answers the code.
    fn create_pending(&mut self, name: &str, machine: &[u8]) -> Result<Secret<String>, Failure> {
        self.make_home(name)?;
        let code = self.new_code()?;
        self.files
            .write(&path(name, "machine"), &machine_tag(machine))?;
        let throwaway = self.random_secret::<KEY>()?;
        self.rewrap(
            name,
            code.expose(),
            machine,
            throwaway.expose(),
            Record::Pending,
        )?;
        Ok(code)
    }

    /// The first unlock of a pending account: `code` proves its user, who
    /// gets a new key, wrapped under `password` and a new recovery code that
    /// only they see. Answers that recovery code and the key.
    fn claim(
        &mut self,
        name: &str,
        code: &str,
        password: &str,
        machine: &[u8],
    ) -> Result<(Secret<String>, Secret<Key>), Failure> {
        if !self.is_pending(name)? {
            return Err(if self.exists(name)? {
                "exists"
            } else {
                "not found"
            });
        }
        self.check(name, code, machine, Record::Pending)?;
        self.keys.room_for(name)?;
        let claimed = self.new_key(name, password, machine)?;
        self.files.remove(&path(name, Record::Pending.file()))?;
        Ok(claimed)
    }

    /// Makes the home of a new account `name`, with no key yet.
    fn make_home(&mut self, name: &str) -> Result<(), Failure> {
        if self.exists(name)? {
            return Err("exists");
        }
        self.files.directory(&alloc::format!("{ROOT}/{name}"))?;
        self.files
            .directory(&alloc::format!("{ROOT}/{name}/files"))?;
        self.files
            .write(&path(name, "failures"), &0u32.to_le_bytes())
    }

    /// Gives account `name` a new random key, bound to `password` and
    /// `machine` and to a new recovery code; answers the code and the key.
    fn new_key(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
    ) -> Result<(Secret<String>, Secret<Key>), Failure> {
        let key = self.random_secret::<KEY>()?;
        let code = self.new_code()?;
        self.bind(name, password, code.expose(), machine, key.expose())?;
        Ok((code, key))
    }

    fn new_code(&mut self) -> Result<Secret<String>, Failure> {
        let random = self.random_secret::<RECOVERY>()?;
        let code = adkos_vault::recovery_code(random.expose());
        shown(code.expose())
    }

    /// Whether account `name` has a key or waits for its first unlock.
    fn exists(&self, name: &str) -> Result<bool, Failure> {
        Ok(self.has_record(name, Record::Key)? || self.has_record(name, Record::Pending)?)
    }

    /// Whether account `name` waits for its first unlock. A `pending` record
    /// left beside a key, by a `claim` cut short, no longer counts.
    fn is_pending(&self, name: &str) -> Result<bool, Failure> {
        Ok(!self.has_record(name, Record::Key)? && self.has_record(name, Record::Pending)?)
    }

    fn has_record(&self, name: &str, record: Record) -> Result<bool, Failure> {
        match self.files.read(&path(name, record.file())) {
            Ok(_) => Ok(true),
            Err("not found") => Ok(false),
            Err(failure) => Err(failure),
        }
    }

    /// Checks that `typed` is the disk password or the disk recovery code (see
    /// [`Header::proves_owner`]); a server's own secret is not enough. Wrong attempts
    /// are delayed as at the disk prompt.
    fn prove_owner(&mut self, typed: &str, machine: &MachineSecret) -> Result<(), Failure> {
        let Disk::Open(header) = &self.disk else {
            return Err("no storage");
        };
        if self.disk_attempts.waiting(clock()) {
            return Err("too many attempts, wait");
        }
        match header.proves_owner(typed.as_bytes(), machine) {
            Ok(()) => {
                self.disk_attempts.succeeded();
                Ok(())
            }
            Err(Refused::NoMemory) => Err(short_of_memory()),
            Err(Refused::Wrong) => {
                self.disk_attempts.failed(clock());
                Err("wrong password")
            }
        }
    }

    /// Checks that `typed` is the account's own password or proves the
    /// machine's owner. The owner proof is tried even while the account's own
    /// attempts are delayed, so a user cannot keep the owner from removing
    /// them, and alone for an account waiting for its first unlock.
    fn prove_self_or_owner(
        &mut self,
        name: &str,
        typed: &str,
        machine: &MachineSecret,
    ) -> Result<(), Failure> {
        match self.check(name, typed, machine.expose(), Record::Key) {
            Ok(_) => Ok(()),
            Err("wrong password" | "too many attempts, wait" | "tpm changed" | "not found") => {
                self.prove_owner(typed, machine)
            }
            Err(failure) => Err(failure),
        }
    }

    /// Answers a request on the shell's channel: the disk, and creating,
    /// unlocking and managing accounts. Items are only served on a session.
    fn handle(&mut self, request: &Request<'_>) -> Result<Answer, Failure> {
        match request {
            Request::Disk(_) => return Ok(Answer::Disk(self.disk_state())),
            Request::Setup(setup) => return self.setup(setup.name.0, setup.password.0),
            Request::Start(start) => return self.start(start.secret.0),
            Request::Reseal(reseal) => return self.reseal(reseal.code.0, reseal.password.0),
            _ => {}
        }
        let secret = self.machine()?;
        let machine = secret.expose();
        let name = account_name(request);
        if !valid(name) {
            return Err("bad name");
        }
        match request {
            Request::Create(create) => {
                let proved = self.prove_owner(create.proof.0, &secret);
                record("create", name, proved)?;
                self.create_pending(name, machine).map(Answer::Pending)
            }
            Request::Unlock(unlock) if self.is_pending(name)? => {
                self.check(name, unlock.password.0, machine, Record::Pending)?;
                Err("first unlock")
            }
            Request::Unlock(unlock) => {
                let key = self.check(name, unlock.password.0, machine, Record::Key)?;
                self.open_session(name, &key).map(Answer::Session)
            }
            Request::Claim(claim) if !claim.password.0.is_empty() => {
                let (code, key) = self.claim(name, claim.code.0, claim.password.0, machine)?;
                let session = self.open_session(name, &key)?;
                Ok(Answer::Claimed(code, session))
            }
            Request::Password(change) if !change.new.0.is_empty() => {
                let key = self.check(name, change.old.0, machine, Record::Key)?;
                self.rewrap(name, change.new.0, machine, key.expose(), Record::Key)?;
                Ok(Answer::Done)
            }
            Request::RenewRecovery(renew) => {
                let key = self.check(name, renew.password.0, machine, Record::Key)?;
                let code = self.new_code()?;
                let tie = recovery_tie(records::bound_to(&self.files, name, machine)?, machine);
                self.rewrap(name, code.expose(), tie, key.expose(), Record::Recovery)?;
                Ok(Answer::Renewed(code))
            }
            Request::Recover(recover) if !recover.new.0.is_empty() => {
                let key = self.check(name, recover.code.0, machine, Record::Recovery)?;
                self.keys.room_for(name)?;
                self.bind(name, recover.new.0, recover.code.0, machine, key.expose())?;
                self.open_session(name, &key).map(Answer::Session)
            }
            Request::Remove(remove) => {
                let home = alloc::format!("{ROOT}/{name}");
                if !self.exists(name)? {
                    return Err("not found");
                }
                let proved = self.prove_self_or_owner(name, remove.proof.0, &secret);
                record("remove", name, proved)?;
                self.forget(name);
                for item in self.files.names(&alloc::format!("{home}/files"))? {
                    self.files.remove(&alloc::format!("{home}/files/{item}"))?;
                }
                self.files.remove(&alloc::format!("{home}/files"))?;
                for part in ["key", "recovery", "pending", "failures", "machine"] {
                    match self.files.remove(&alloc::format!("{home}/{part}")) {
                        Ok(()) | Err("not found") => {}
                        Err(failure) => return Err(failure),
                    }
                }
                self.files.remove(&home)?;
                Ok(Answer::Done)
            }
            _ => Err("bad request"),
        }
    }

    /// Answers a request on the session of account `name`: only its items.
    fn handle_session(&mut self, name: &str, request: &Request<'_>) -> Result<Answer, Failure> {
        let item = match request {
            Request::Get(get) => get.item.0,
            Request::Set(set) => set.item.0,
            Request::Erase(erase) => erase.item.0,
            Request::Keep(keep) => keep.item.0,
            Request::Write(write) => write.item.0,
            _ => return Err("bad request"),
        };
        let at = (name, item);
        match request {
            Request::Erase(_) => {
                let path = items::path(name, item)?;
                self.keys.key(name)?;
                Files::check(file::remove(self.files.0, &path))?;
                Ok(Answer::Done)
            }
            Request::Set(set) => self
                .store(at, (set.text.0.as_bytes(), UNLOCKED))
                .map(Answer::Sealed),
            Request::Keep(keep) => self
                .store(at, (keep.text.0.as_bytes(), AFTER_FIRST_UNLOCK))
                .map(Answer::Sealed),
            Request::Write(write) => {
                let offset = usize::try_from(write.offset).map_err(|_| items::PAST_THE_END)?;
                items::write_at(
                    &self.files,
                    &self.keys,
                    at,
                    (offset, write.text.0.as_bytes()),
                    || random_secret(&mut self.tpm),
                )
                .map(Answer::Sealed)
            }
            _ => items::load(&self.files, &self.keys, at).map(|(_, text)| Answer::Data(text)),
        }
    }

    fn store(&mut self, at: (&str, &str), text: (&[u8], u8)) -> Result<usize, Failure> {
        items::store(&self.files, &self.keys, at, text, || {
            random_secret(&mut self.tpm)
        })
    }

    /// Unlocks account `name` with `key` and answers the far end of a new
    /// session channel for it. A session the account already had ends.
    fn open_session(&mut self, name: &str, key: &Secret<Key>) -> Result<u64, Failure> {
        self.end_sessions(name);
        self.keys.unlock(name, key)?;
        let Ok((near, far)) = channel() else {
            self.keys.lock(name);
            return Err("no memory");
        };
        self.sessions.push(UserSession {
            channel: near,
            name: String::from(name),
            wire: protocol::Session::default(),
        });
        Ok(far)
    }

    /// Ends the session on `channel`, and locks its account unless another
    /// session still serves it.
    fn end_session(&mut self, channel: u64) {
        let Some(at) = self
            .sessions
            .iter()
            .position(|session| session.channel == channel)
        else {
            return;
        };
        let session = self.sessions.remove(at);
        let _ = close(session.channel);
        if !self.sessions.iter().any(|other| other.name == session.name) {
            self.keys.lock(&session.name);
        }
    }

    /// Closes every session of account `name`, which locks it.
    fn end_sessions(&mut self, name: &str) {
        self.sessions.retain(|session| {
            let ended = session.name == name;
            if ended {
                let _ = close(session.channel);
            }
            !ended
        });
        self.keys.lock(name);
    }
}

/// A session channel and the account it serves, with the protocol level
/// agreed on it.
struct UserSession {
    channel: u64,
    name: String,
    wire: protocol::Session,
}

/// What a request answers when it succeeds. Recovery codes, disk secrets
/// and item data leave memory wiped once the answer is sent.
enum Answer {
    Done,
    Pending(Secret<String>),
    Claimed(Secret<String>, u64),
    Session(u64),
    Data(Secret<Vec<u8>>),
    Sealed(usize),
    Disk(account::Disk),
    Setup {
        recovery: Secret<String>,
        secret: Secret<String>,
        account: Secret<String>,
    },
    Resealed(Secret<String>),
    Renewed(Secret<String>),
}

/// Waits for the next request of `files`, closing any handle it carries.
fn receive(buffer: &mut [u8; MAX_MESSAGE]) -> Result<(wire::Header, &[u8]), Failure> {
    let (header, body, handle) = protocol::wait_message(FILES, buffer).map_err(|_| "no storage")?;
    if let Some(handle) = handle {
        let _ = close(handle);
    }
    Ok((header, body))
}

fn answer_files<'a, T: adkos_wire::Wire<'a>>(
    request: &wire::Header,
    response: &T,
) -> Result<(), Failure> {
    protocol::answer(FILES, request, Ok(response), volume::SINCE)
        .map(drop)
        .map_err(|_| "no storage")
}

/// Answers the `new` of `files` with the volume `built`.
fn answer_new(request: &wire::Header, built: &Built) -> Result<(), Failure> {
    let len = |bytes: &[u8]| u32::try_from(bytes.len()).map_err(|_| "too large");
    let (first, finished) = (len(&built.first)?, len(&built.finished)?);
    let lent = headers::lend([&built.first, &built.finished]).ok_or_else(short_of_memory)?;
    let response = volume::NewResponse::default()
        .with_key(wire::Bytes(built.key.expose()))
        .with_epoch(built.epoch)
        .with_headers(wire::Handle::new(lent))
        .with_first(first)
        .with_finished(finished);
    answer_files(request, &response)
}

/// Answers the `open` of `files` with `response` and, when there is one, the
/// header to store with the copy it goes in first.
fn answer_open(
    request: &wire::Header,
    mut response: volume::OpenResponse<'_>,
    stored: Option<&(usize, Vec<u8>)>,
) -> Result<(), Failure> {
    if let Some((place, header)) = stored {
        let lent = headers::lend([header, &[]]).ok_or_else(short_of_memory)?;
        response = response
            .with_header(Some(wire::Handle::new(lent)))
            .with_length(u32::try_from(header.len()).map_err(|_| "too large")?)
            .with_place(u8::try_from(*place).map_err(|_| "too large")?);
    }
    answer_files(request, &response)
}

fn refuse_files(request: &wire::Header) {
    let refused = volume::Failure::Refused.value();
    let _ = protocol::answer::<u32>(FILES, request, Err(refused), volume::SINCE);
}

/// The salt at the start of what a new slot is made with.
fn salt_of(random: &[u8; SLOT_RANDOM]) -> Result<&[u8; 32], Failure> {
    random.first_chunk().ok_or("entropy")
}

/// The bytes of the finished `header` of a new volume, which replace the
/// `first` ones, of the volume being made.
fn finished(header: &Header, first: &[u8], (partition, key): (u64, &Key)) -> Option<Vec<u8>> {
    let begun = read([&[], first], partition).ok()?;
    begun
        .prove(key)?
        .replace(header, key)
        .map(|(_, bytes)| bytes)
}

/// The copy of the header that the volume `key` proves, of a finished volume.
fn prove<'c>(copies: &'c Copies<'_>, key: &Key) -> Result<Proved<'c>, Failure> {
    copies
        .prove(key)
        .filter(|proved| proved.header().state == State::Ready)
        .ok_or("tampered")
}

/// The seal the disk prompt's `slot` keeps, as the TPM takes it: empty for a
/// volume that uses no TPM, and one the TPM refuses as corrupt when the slot
/// and the `profile` make none.
fn seal_of(slot: Option<&Slot>, profile: Option<&TpmProfile>) -> Vec<u8> {
    let Some(sealed) = slot.and_then(Slot::sealed) else {
        return Vec::new();
    };
    profile
        .and_then(|profile| sealing::blob(profile, sealed))
        .unwrap_or_else(|| alloc::vec![0])
}

/// The mode a header `recorded`: `strict` (0) when it records none, and `None`
/// for a record this release does not understand.
const fn mode_value(recorded: Option<&[u8]>) -> Option<u8> {
    match recorded {
        None => Some(0),
        Some(&[mode]) if mode != 0 => Some(mode),
        Some(_) => None,
    }
}

/// What the disk prompt answers when the TPM keeps the machine secret for
/// `failure`.
fn unreleased(failure: Failure) -> Failure {
    match failure {
        "boot options" => failure,
        _ => "tpm changed",
    }
}

/// What was typed at the disk prompt as the volume's slots take it: a
/// recovery code in its shown form, anything else as typed.
fn typed_pin(typed: &str) -> Secret<Vec<u8>> {
    let Some(code) = parse_code(typed.as_bytes()) else {
        return Secret::new(Vec::from(typed.as_bytes()));
    };
    Secret::new(code_text(code.expose()).expose().to_vec())
}

/// The text of an answer that shows no code or disk secret.
const fn nothing_shown() -> Secret<String> {
    Secret::new(String::new())
}

/// A code or a disk secret as the text a person is shown.
fn shown(text: &[u8]) -> Result<Secret<String>, Failure> {
    core::str::from_utf8(text)
        .map(|text| Secret::new(String::from(text)))
        .map_err(|_| "output")
}

/// The account every request names first.
fn account_name<'r>(request: &Request<'r>) -> &'r str {
    match *request {
        Request::Create(account::CreateRequest { name, .. })
        | Request::Claim(account::ClaimRequest { name, .. })
        | Request::Unlock(account::UnlockRequest { name, .. })
        | Request::Password(account::PasswordRequest { name, .. })
        | Request::Remove(account::RemoveRequest { name, .. })
        | Request::Recover(account::RecoverRequest { name, .. })
        | Request::RenewRecovery(account::RenewRecoveryRequest { name, .. }) => name.0,
        _ => "",
    }
}

/// The code the shell gets for a failure; the detailed reason stays here.
fn code(failure: Failure) -> account::Failure {
    use account::Failure as Code;
    match failure {
        "bad request" => Code::BadRequest,
        "bad name" => Code::BadName,
        "exists" => Code::Exists,
        "not found" => Code::NotFound,
        "locked" => Code::Locked,
        "wrong password" => Code::WrongPassword,
        "too many attempts, wait" => Code::TooManyAttempts,
        "too many unlocked" => Code::TooManyUnlocked,
        "too large" => Code::TooLarge,
        "past the end" => Code::PastTheEnd,
        "tampered" | "corrupt seal" | "older account format" => Code::Tampered,
        "storage" => Code::Storage,
        "storage full" => Code::StorageFull,
        "storage device" => Code::StorageDevice,
        "storage corrupt" => Code::StorageCorrupt,
        "no storage" => Code::NoStorage,
        "weak password" => Code::WeakPassword,
        "tpm changed" => Code::TpmChanged,
        "reseal" => Code::Reseal,
        "boot options" => Code::BootOptions,
        "first unlock" => Code::FirstUnlock,
        _ => Code::Unavailable,
    }
}

/// The mode whose PCR 13 value in the `hash` bank is `options`: the reset
/// value for `strict`, one extend with its mark for any other; a boot with
/// options matches none.
fn mode_of(hash: Hash, options: &[u8]) -> Result<Mode, Failure> {
    Mode::ALL
        .into_iter()
        .find(|mode| adkos_tpm::options_pcr(hash, mode.mark()) == options)
        .ok_or("boot options")
}

/// The mode PCR 13 in the `hash` bank holds as `options`, once it is the
/// mode the kernel says the loader named ([`tpm::installed_mode`]).
fn installed_mode_of(hash: Hash, options: &[u8]) -> Result<Mode, Failure> {
    let named = sys_field("sys/machine", "mode")
        .and_then(|value| u8::try_from(value).ok())
        .and_then(Mode::from_value);
    tpm::installed_mode(mode_of(hash, options)?, named)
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

/// Fresh bytes from the kernel's entropy, mixed with the TPM's when there
/// is one.
fn random<const N: usize>(tpm: &mut Option<Tpm>) -> Result<[u8; N], Failure> {
    let mut bytes = [0; N];
    fill_random(tpm, &mut bytes)?;
    Ok(bytes)
}

/// A random secret, filled in place.
fn random_secret<const N: usize>(tpm: &mut Option<Tpm>) -> Result<Secret<[u8; N]>, Failure> {
    let mut secret = Secret::new([0; N]);
    fill_random(tpm, secret.expose_mut())?;
    Ok(secret)
}

/// Fills `bytes` from the kernel and mixes in the TPM's randomness.
fn fill_random(tpm: &mut Option<Tpm>, bytes: &mut [u8]) -> Result<(), Failure> {
    entropy(bytes).map_err(|_| "entropy")?;
    tpm.as_mut().map_or(Ok(()), |tpm| tpm.random(bytes))
}

/// Makes the self-signed certificate of the Secure Boot key `writer`, used
/// with `key_auth`, unless the kept one is already this key's: a seal with
/// no release writer it can keep makes a new key.
fn certify(
    files: &Files,
    tpm: &mut Tpm,
    (writer, key_auth): (&WriterKey, &[u8]),
    modulus: [u8; MODULUS],
) -> Result<(), Failure> {
    let key = adkos_secure_boot::SecureBootKey::new(modulus);
    let kept = files.read(SIGNING_CERTIFICATE).unwrap_or_default();
    if key.certificate_signature(&kept).is_some() {
        return Ok(());
    }
    let signature = tpm.sign(writer, key_auth, &key.certificate_digest())?;
    files.write(SIGNING_CERTIFICATE, &key.certificate(&signature))
}

/// The loader the release signature covers and the TPM event log, once
/// the loader's Authenticode hash is the application the firmware last
/// measured into PCR 4: the loader running now, so a copy signed for
/// Secure Boot keeps this boot's PCR 4.
fn measured_loader() -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let log = read_whole(EVENT_LOG, adkos_bootinfo::MAX_EVENT_LOG)?;
    let loader = read_whole(LOADER, adkos_bootinfo::MAX_LOADER)?;
    measured::check(&log, &loader)?;
    Ok((loader, log))
}

/// The staging partition, its length in bytes and the [`staging::SECTOR`]
/// at each header copy.
fn open_staging() -> Result<(block::Client, u64, [[u8; staging::SECTOR]; 2]), Failure> {
    let disk = block::Client::inline(STAGING);
    let sectors = disk.sectors().ok_or("no staging")?;
    let len = sectors
        .checked_mul(SECTOR_BYTES)
        .ok_or("staging too large")?;
    let mut copies = [[0; staging::SECTOR]; 2];
    for (copy, offset) in copies.iter_mut().zip(staging::COPY_OFFSETS) {
        if !disk.transfer(false, offset / SECTOR_BYTES, copy) {
            return Err("staging unreadable");
        }
    }
    Ok((disk, len, copies))
}

/// Writes `payloads` to the staging partition as `staging::stage` plans
/// it, under `key`, payloads first and the header last, each followed by a
/// flush, and answers the generation that holds them: the newest header
/// authentic under `key`, unchanged, when it already does, as on every
/// boot after the first with the same key and loader. A forged copy is
/// passed over, so its generation cannot stop staging.
fn write_staging(payloads: &[(staging::Kind, Vec<u8>)], key: &[u8]) -> Result<u32, Failure> {
    let (disk, len, [first, second]) = open_staging()?;
    let newest = staging::newest_authentic([&first, &second], len, key);
    let planned: Vec<_> = payloads
        .iter()
        .map(|(kind, bytes)| (*kind, bytes.as_slice()))
        .collect();
    if let Some(newest) = newest.as_ref().filter(|newest| newest.holds_all(&planned)) {
        return Ok(newest.generation);
    }
    let staged = staging::stage(newest.as_ref(), len, &planned, key).ok_or("staging refused")?;
    for (entry, (_, payload)) in staged.entries.iter().zip(&planned) {
        write_sectors(&disk, entry.offset, payload)?;
    }
    if !disk.flush() {
        return Err("staging unwritable");
    }
    write_sectors(&disk, staged.header_offset, &staged.header)?;
    if !disk.flush() {
        return Err("staging unwritable");
    }
    Ok(staged.generation)
}

/// The values of `db` and `KEK` that the newest staging header's writes
/// set, once each payload is the one its entry names and, given `key`, the
/// header is the one `users` staged under it.
fn staged_keys(key: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let (disk, len, [first, second]) = open_staging()?;
    let header = staging::newest([&first, &second], len).ok_or("nothing staged")?;
    if key.is_some_and(|key| !header.is_authentic(key)) {
        return Err("staging forged");
    }
    let value = |kind| {
        let entry = header.entry(kind).ok_or("staging incomplete")?;
        let write = read_payload(&disk, entry)?;
        enrol::written_value(&write)
            .map(Vec::from)
            .ok_or("staging damaged")
    };
    Ok((
        value(staging::Kind::Database)?,
        value(staging::Kind::KeyExchangeKey)?,
    ))
}

/// The payload `entry` names, read from the staging `disk`. A payload
/// longer than the event log is refused unread: the firmware measures the
/// value it sets into the log, so such a one could never match.
fn read_payload(disk: &block::Client, entry: &staging::Entry) -> Result<Vec<u8>, Failure> {
    let len = usize::try_from(entry.len).map_err(|_| "staging damaged")?;
    if len > adkos_bootinfo::MAX_EVENT_LOG {
        return Err("staging too large");
    }
    let mut bytes = alloc::vec![0; len.next_multiple_of(block::SECTOR)];
    let first = entry.offset / SECTOR_BYTES;
    let sectors = (first..).step_by(block::MAX_SECTORS);
    for (chunk, sector) in bytes
        .chunks_mut(block::MAX_SECTORS * block::SECTOR)
        .zip(sectors)
    {
        if !disk.transfer(false, sector, chunk) {
            return Err("staging unreadable");
        }
    }
    bytes.truncate(len);
    if entry.holds(&bytes) {
        Ok(bytes)
    } else {
        Err("staging damaged")
    }
}

/// Writes `bytes` from the sector at byte `offset`, the last sector padded
/// with zeros.
fn write_sectors(disk: &block::Client, offset: u64, bytes: &[u8]) -> Result<(), Failure> {
    let mut chunk = [0; block::MAX_SECTORS * block::SECTOR];
    let mut sector = offset / SECTOR_BYTES;
    for piece in bytes.chunks(chunk.len()) {
        let used = piece.len().next_multiple_of(block::SECTOR);
        let (data, padding) = chunk.split_at_mut(piece.len());
        data.copy_from_slice(piece);
        padding.fill(0);
        if !disk.transfer(true, sector, chunk.get_mut(..used).unwrap_or_default()) {
            return Err("staging unwritable");
        }
        sector = sector.saturating_add(block::MAX_SECTORS as u64);
    }
    Ok(())
}

/// The whole boot record on `handle`, refused past `limit` bytes.
fn read_whole(handle: u64, limit: usize) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    let mut chunk = [0; MAX_MESSAGE];
    loop {
        let offset = bytes.len() as u64;
        let read = adkos_user::read_record(handle, offset, &mut chunk).map_err(|_| "unreadable")?;
        if read == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(chunk.get(..read).unwrap_or_default());
        if bytes.len() > limit {
            return Err("too large");
        }
    }
}

/// Tells the console whether the release index was raised to `values`.
fn report_raise(raised: Result<(), Failure>, (keys, floor): (u64, u64)) {
    let Err(failure) = raised else {
        let mut line = Text::<96>::new();
        let _ = write!(line, "users release raised keys={keys} floor={floor}");
        return report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
    };
    report_kept(failure);
}

/// Why the TPM did not make the writer persistent: no room for another
/// persistent object, an owner hierarchy with an auth value, as another
/// system may set, or another refusal.
fn persist_refusal(code: u32) -> Failure {
    if code == adkos_tpm::NV_SPACE {
        "tpm full"
    } else if adkos_tpm::refused_auth(code) {
        "owner auth set"
    } else {
        "refused"
    }
}

/// Tells the console that the release index stays at the values it holds,
/// and why.
fn report_kept(failure: Failure) {
    let mut line = Text::<96>::new();
    let _ = write!(line, "users release kept reason={failure}");
    report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
}

/// Why the TPM refused to read the release index for a writer:
/// [`NOT_HELD`] when the index is missing or the session's HMAC, which
/// covers the index's name and so its writer, does not match, as for an
/// index another writer defined; any other code is a plain refusal.
fn read_refusal(code: u32) -> Failure {
    if adkos_tpm::index_missing(code) || adkos_tpm::refused_auth(code) {
        NOT_HELD
    } else {
        "refused"
    }
}

/// The key list version and security floor the loader enforced, from the
/// kernel's `sys/release` record.
fn loader_release() -> Option<(u64, u64)> {
    Some((
        sys_field("sys/release", "keys")?,
        sys_field("sys/release", "floor")?,
    ))
}

/// The number in `field` of the kernel's record at `path`.
fn sys_field(path: &str, field: &str) -> Option<u64> {
    let mut reply = [0; adkos_user::MAX_MESSAGE];
    let record = adkos_user::query(NAMESPACE, path, &mut reply).ok()?;
    core::str::from_utf8(record)
        .ok()?
        .split_ascii_whitespace()
        .find_map(|pair| pair.strip_prefix(field)?.strip_prefix('='))?
        .parse()
        .ok()
}

/// The first eight bytes of the SHA-256 of `modulus`, in hex: enough for a
/// person to tell two keys apart.
fn fingerprint(modulus: &[u8; MODULUS]) -> Text<16> {
    let mut text = Text::new();
    for byte in adkos_crypto::sha256(modulus).iter().take(8) {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn report(text: &str) {
    let _ = write(CONSOLE, text.as_bytes());
}

/// Says that a secret went unchecked for want of memory, which is neither
/// a right nor a wrong one and counts as no attempt, and answers why.
fn short_of_memory() -> Failure {
    report("users had no memory to check the secret; it counts as no attempt, try again");
    NO_MEMORY
}

/// Writes to the console log whether the proof for creating or removing an
/// account was accepted, before the change is made, and passes the result on.
fn record(action: &str, name: &str, proved: Result<(), Failure>) -> Result<(), Failure> {
    let mut line = Text::<96>::new();
    let _ = match proved {
        Ok(()) => write!(line, "users {action} {name} proof accepted"),
        Err(failure) => write!(line, "users {action} {name} refused reason={failure}"),
    };
    report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
    proved
}

fn main(tpm: u64) -> u64 {
    let tpm = if tpm == 0 {
        Ok(None)
    } else {
        Tpm::open(tpm).map(Some)
    };
    let mut service = Service {
        files: Files(FILES),
        tpm: None,
        machine: Err("starting"),
        pinned: None,
        signing_auth: None,
        staging_key: None,
        raise: None,
        release_lags: false,
        disk: Disk::Failed,
        disk_attempts: DiskAttempts::default(),
        keys: Keyring::default(),
        attempts: Attempts::new(clock()),
        sessions: Vec::new(),
    };
    match tpm {
        Ok(tpm) => {
            service.tpm = tpm;
            service.begin();
        }
        Err(failure) => service.finish(Disk::Failed, Err(failure)),
    }
    serve(&mut service)
}

/// Serves the shell's channel and every open session until the shell's
/// channel fails. A session whose peer closed it ends, which locks its account.
/// The buffer is wiped after each message, which may carry a password or
/// an item's text.
fn serve(service: &mut Service) -> u64 {
    let mut buffer = [0; MAX_MESSAGE];
    let mut shell = protocol::Session::default();
    loop {
        let mut channels = Vec::with_capacity(service.sessions.len().saturating_add(1));
        channels.push(SHELL);
        channels.extend(service.sessions.iter().map(|session| session.channel));
        let Ok(ready) = wait_any(&channels, FOREVER) else {
            return 0;
        };
        let Some(index) = ready.checked_sub(1) else {
            let served = serve_one(service, SHELL, &mut shell, None, &mut buffer);
            buffer.zeroize();
            if served.is_err() {
                return 0;
            }
            continue;
        };
        let Some(session) = service.sessions.get(index) else {
            continue;
        };
        let (channel, name, mut wire) = (session.channel, session.name.clone(), session.wire);
        let served = serve_one(service, channel, &mut wire, Some(&name), &mut buffer);
        buffer.zeroize();
        if served.is_err() {
            service.end_session(channel);
        } else if let Some(session) = service.sessions.iter_mut().find(|s| s.channel == channel) {
            session.wire = wire;
        }
    }
}

/// Answers one message on `channel`: the shell's when `account` is `None`, or
/// the session of that account; an error means the channel failed.
fn serve_one(
    service: &mut Service,
    channel: u64,
    wire: &mut protocol::Session,
    account: Option<&str>,
    buffer: &mut [u8; MAX_MESSAGE],
) -> Result<(), adkos_user::Error> {
    let (header, body, handle) = protocol::wait_message(channel, buffer)?;
    if let Some(handle) = handle {
        let _ = close(handle);
    }
    if header.kind != Kind::Request {
        return Ok(());
    }
    let levels = protocol::Speaks::levels(account::SINCE, account::SINCE);
    let Some(level) = protocol::accept(channel, wire, &header, body, levels)? else {
        return Ok(());
    };
    match Request::decode(&header, body, &[], level) {
        Ok(request) => {
            let answer = match account {
                None => service.handle(&request),
                Some(name) => service.handle_session(name, &request),
            };
            if header.transaction == 0 {
                close_session_in(&answer);
                return Ok(());
            }
            reply(channel, &header, &answer)
        }
        Err(_) if header.transaction == 0 => Ok(()),
        Err(wire::Error::Method) => fail(channel, &header, status::UNKNOWN_METHOD),
        Err(_) => fail(channel, &header, status::BAD_MESSAGE),
    }
}

/// Closes the session handle an answer carries that nobody will receive.
fn close_session_in(answer: &Result<Answer, Failure>) {
    if let Ok(Answer::Claimed(_, session) | Answer::Session(session)) = answer {
        let _ = close(*session);
    }
}

fn fail(channel: u64, request: &wire::Header, code: u32) -> Result<(), adkos_user::Error> {
    protocol::answer::<u32>(channel, request, Err(code), account::SINCE).map(drop)
}

/// Answers `request` on `channel`. A session handle that could not be sent
/// is closed, which ends that session.
fn reply(
    channel: u64,
    request: &wire::Header,
    answer: &Result<Answer, Failure>,
) -> Result<(), adkos_user::Error> {
    let level = account::SINCE;
    let sent = match answer {
        Ok(Answer::Done) => protocol::answer(
            channel,
            request,
            Ok(&account::PasswordResponse::default()),
            level,
        ),
        Ok(Answer::Pending(code)) => {
            let response = account::CreateResponse::default().with_code(wire::Text(code.expose()));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Claimed(code, session)) => {
            let response = account::ClaimResponse::default()
                .with_recovery(wire::Text(code.expose()))
                .with_session(wire::Handle::new(*session));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Session(session)) => {
            let response =
                account::UnlockResponse::default().with_session(wire::Handle::new(*session));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Data(data)) => {
            let response = account::GetResponse::default().with_data(wire::Bytes(data.expose()));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Sealed(sealed)) => {
            let response = account::SetResponse::default()
                .with_sealed(u32::try_from(*sealed).unwrap_or(u32::MAX));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Disk(state)) => {
            let response = account::DiskResponse::default().with_state(*state);
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Setup {
            recovery,
            secret,
            account,
        }) => {
            let response = account::SetupResponse::default()
                .with_recovery(wire::Text(recovery.expose()))
                .with_secret(wire::Text(secret.expose()))
                .with_account(wire::Text(account.expose()));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Resealed(secret)) => {
            let response =
                account::ResealResponse::default().with_secret(wire::Text(secret.expose()));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Renewed(code)) => {
            let response =
                account::RenewRecoveryResponse::default().with_recovery(wire::Text(code.expose()));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Err(failure) => return fail(channel, request, code(failure).value()),
    };
    if sent.is_err() {
        close_session_in(answer);
    }
    sent.map(drop)
}
