//! Attack: pending AUD-2, account logic moved to a library with host tests

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_gpt::installed::Mode;
use adkos_protocols::account::Request;
use adkos_tpm::Hash;
use adkos_user::{
    FOREVER, MAX_MESSAGE, Text, account, clock, entropy, file, headers, log, protocol,
    refusal::{self, NOT_HELD},
    release, seal as sealing, then_wiped, volume, wait_any,
};
use adkos_vault::account::{self as records, DiskAttempts, NO_MEMORY, Record, recovery_tie, valid};
use adkos_vault::attempts::Attempts;
use adkos_vault::disk_secret::{CODE, as_shown, code_text, parse_code, strong_pin};
use adkos_vault::header::{
    COST_FLOOR, Claims, Copies, Factor, Header, Kind as RecordKind, NO_ACCOUNT, NewSlot, Password,
    SLOT_RANDOM, Secret32, Slot, State, Suite, disk, read,
};
use adkos_vault::items;
use adkos_vault::keyring::Keyring;
use adkos_vault::{AFTER_FIRST_UNLOCK, KEY, Key, Refused, UNLOCKED};
use adkos_wire::{self as wire, Kind, status};
use zeroize::Zeroize;

use accounts::UserSession;
use files::Files;
use tpm::{Pinned, SealedBlob, Tpm, WriterKey};

mod accounts;
mod files;
mod lockout;
mod release;
mod secure_boot;
mod tpm;

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FILES: u64 = 2;
/// The kernel's records, granted with the TPM, for the release values the
/// loader enforced.
const NAMESPACE: u64 = 4;
/// The loader's copy of the TPM event log, granted with the TPM.
const EVENT_LOG: u64 = 5;
const ROOT: &str = records::ROOT;
/// The rule a disk password is accepted under, as its slot records it:
/// [`strong_pin`].
const PASSWORD_RULE: u8 = 1;
/// Why a locked disk's machine secret is not released yet: its seal needs the
/// disk secret, which is not typed yet.
const PENDING: Failure = "pending";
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

type Failure = &'static str;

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
    /// The seal of the disk prompt's slot (see [`sealing::kept`]).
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
    /// The TPM's lockout auth the header keeps, to set once it is stored.
    lockout: Option<Secret32>,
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
    /// The TPM's lockout auth the header keeps, to set once it is stored.
    lockout: Option<Secret32>,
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
        match self.machine {
            Ok(_) => say(format_args!(
                "users ok tpm={}",
                if self.tpm.is_some() { "yes" } else { "no" }
            )),
            Err(failure) => say(format_args!("users unavailable reason={failure}")),
        }
        if let Some(key) = self.prepare_signing_key() {
            self.stage_enrolment(&key);
        }
        if matches!(self.disk, Disk::Open(_)) {
            self.warn_of_secure_boot();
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

    /// Keeps an `open` request waiting for the shell, with the TPM's secret
    /// released from its header already; a header that does not parse is
    /// refused at once.
    fn lock_volume(&mut self, request: wire::Header, stored: Stored) {
        let Ok(copies) = stored.read() else {
            refuse_files(&request);
            return self.finish(Disk::Failed, Err("tampered"));
        };
        let claims = copies.claims();
        let sealed = sealing::kept(claims.disk_slot().as_ref(), claims.tpm_profile().as_ref());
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
    /// install ([installer](../../../../docs/installer.md#the-installer)).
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
        let response = volume::NewResponse::default()
            .with_key(wire::Bytes(built.key.expose()))
            .with_epoch(built.epoch);
        let answered =
            headers::answer_new(FILES, &request, response, [&built.first, &built.finished])
                .and_then(|()| self.files.serving());
        if let Err(failure) = answered {
            return self.fail(failure);
        }
        let machine = self.mounted(&built.sealed, built.auth.expose(), Ok(built.machine));
        if machine.is_ok() {
            self.set_lockout(&built.sealed, built.lockout);
        }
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
        let lockout = self.lockout_to_set(&mut header, &seal.machine);
        let first = header.encode_first(key.expose()).ok_or("too large")?;
        header.state = State::Ready;
        let finished = header
            .finish(&first, partition, key.expose())
            .ok_or("too large")?;
        let epoch = match (&mut self.tpm, &self.pinned) {
            (Some(tpm), Some(pinned)) => tpm.create_counter(pinned)?.0,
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
            lockout,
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
        if release::older_than_seen(&opened.header) {
            self.disk = Disk::Locked(locked);
            return Err(release::NEWER_SEEN);
        }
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
        let answered = headers::answer_open(FILES, &locked.request, response, stored)
            .and_then(|()| self.answer_advance(false))
            .and_then(|_| self.files.serving());
        if let Err(failure) = answered {
            return self.fail(failure);
        }
        let machine = self.mounted(
            &resealed.sealed,
            resealed.auth.expose(),
            Ok(resealed.machine),
        );
        if machine.is_ok() {
            self.set_lockout(&resealed.sealed, resealed.lockout);
        }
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
            .is_ok_and(|mode| sealing::mode_value(recorded) != Some(mode.value()))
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
        let proved = copies.prove_ready(key.expose()).ok_or("tampered")?;
        let header = proved.header();
        let writer = header.record(RecordKind::Writer, 0).ok_or("tampered")?;
        let staging_key = header.staging_key(key.expose());
        let boot = header.record(RecordKind::Boot, 0);
        if !self.may_reseal(boot, writer, Some(staging_key.expose())) {
            return Err("tampered");
        }
        let recorded = sealing::mode_value(header.record(RecordKind::Mode, 0)).ok_or("tampered")?;
        if recorded != self.boot_mode()?.value() {
            return Err("tampered");
        }
        Ok(Opened {
            key,
            header: header.clone(),
            sealed: sealing::kept(header.disk_slot().as_ref(), header.tpm_profile().as_ref()),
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
        let lockout = self.lockout_to_set(&mut header, &seal.machine);
        let replaced = stored
            .read()?
            .prove_ready(key)
            .ok_or("tampered")?
            .replace(&header, key);
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let pinned = self.pinned.as_ref().ok_or("counter unreadable")?;
        let is_new = !sealing::same_tpm(&opened.header, &header);
        let (epoch, adopt) = tpm.counter_for_reseal(pinned, is_new)?;
        Ok(Resealed {
            secret,
            auth,
            machine: seal.machine,
            sealed: seal.sealed.blob,
            header,
            stored: replaced.ok_or("too large")?,
            epoch,
            adopt,
            lockout,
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
        locked
            .stored
            .read()?
            .prove_ready(unlocked.key.expose())
            .ok_or("tampered")?;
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
            return Err(refusal::unreleased(failure));
        }
        let slot = slot.ok_or("wrong password")?;
        let factor = slot
            .stretch(as_shown(typed).expose())
            .map_err(|refused| match refused {
                Refused::NoMemory => short_of_memory(),
                Refused::Wrong => "wrong password",
            })?;
        let auth = factor.auth();
        self.release_typed(locked, auth.expose())?;
        let machine = locked
            .machine
            .as_ref()
            .map_err(|failure| refusal::unreleased(failure))?;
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
        let proved = copies.prove_ready(key).ok_or("tampered")?;
        self.derive_keys(proved.header(), key);
        let older = release::older_than_seen(proved.header());
        let raised = if older {
            Ok(None)
        } else {
            self.raised_header(&proved, &locked.machine, key)
        };
        self.release_lags = raised.is_err();
        let raised = raised.ok().flatten();
        let epoch = match (&mut self.tpm, &locked.machine, &self.pinned) {
            (Some(tpm), Ok(_), Some(pinned)) => tpm.epoch(pinned),
            (Some(_), Ok(_), None) => Err("counter unreadable"),
            _ => Ok(0),
        };
        let checked = !matches!(epoch, Ok(0)) || self.tpm.is_none();
        let repaired = || {
            proved
                .repair()
                .filter(|_| checked)
                .map(|(place, bytes)| (place, Vec::from(bytes)))
        };
        let (mut header, mut stored, mut raise) = match raised {
            Some(raised) => (raised.header, Some(raised.stored), raised.raise),
            None => (proved.header().clone(), repaired(), None),
        };
        if checked {
            release::record_running(&mut header, &mut stored, &proved, key);
        }
        let mut lockout = match (&locked.machine, &epoch) {
            (Ok(machine), Ok(1..)) if !older => {
                self.lockout_on_open(&mut header, &mut stored, &proved, key, machine)
            }
            _ => None,
        };
        let answered = epoch.and_then(|epoch| {
            let response = volume::OpenResponse::default()
                .with_key(wire::Bytes(key))
                .with_epoch(epoch);
            headers::answer_open(FILES, &locked.request, response, stored.as_ref())?;
            let kept = epoch != 0 && self.answer_advance(true)?;
            self.files.serving().map(|()| kept)
        });
        match answered {
            Ok(true) => {
                header = proved.header().clone();
                self.release_lags |= raise.take().is_some();
                lockout = lockout.filter(|(_, written)| !written);
            }
            Ok(false) => {}
            Err(failure) => {
                if epoch.is_err() {
                    refuse_files(&locked.request);
                }
                return self.fail(failure);
            }
        }
        let sealed = sealing::kept(header.disk_slot().as_ref(), header.tpm_profile().as_ref());
        let auth = unlocked.auth.as_ref().map_or(&[][..], |auth| auth.expose());
        let machine = self.mounted(&sealed, auth, locked.machine);
        let machine = release::unless_older(older, machine);
        if machine.is_ok() {
            self.set_lockout(&sealed, lockout.map(|(auth, _)| auth));
        }
        self.raise = raise;
        self.finish(Disk::Open(header), machine);
        Ok(Answer::Done)
    }

    /// Leaves the disk closed for good after `failure`.
    fn fail(&mut self, failure: Failure) -> Result<Answer, Failure> {
        self.finish(Disk::Failed, Err(failure));
        Err(failure)
    }

    /// Moves the boot counter on once `files` asks, and answers whether the
    /// disk kept its header before; refused then unless it `may_keep` it.
    fn answer_advance(&mut self, may_keep: bool) -> Result<bool, Failure> {
        let mut buffer = [0; MAX_MESSAGE];
        let (header, body) = receive(&mut buffer)?;
        let request = volume::Request::decode(&header, body, &[], volume::SINCE);
        let (kept, epoch) = match request {
            Ok(volume::Request::Advance(advance)) if advance.kept && !may_keep => {
                (true, Err("disk header not stored"))
            }
            Ok(volume::Request::Advance(advance)) => {
                let epoch = match (&mut self.tpm, &self.pinned) {
                    (Some(tpm), Some(pinned)) => tpm.advance(pinned),
                    _ => Err("gone"),
                };
                (advance.kept, epoch)
            }
            _ => (false, Err("no storage")),
        };
        headers::answer_advance(FILES, &header, epoch)?;
        Ok(kept)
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
    /// [TPM hardening](../../../../docs/tpm.md#rollback)): the one the `old`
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
        let name = account::name_of(request);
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
                self.files.empty(&alloc::format!("{home}/files"))?;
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
        release(handle);
    }
    Ok((header, body))
}

fn refuse_files(request: &wire::Header) {
    headers::refuse(FILES, request);
}

/// The salt at the start of what a new slot is made with.
fn salt_of(random: &[u8; SLOT_RANDOM]) -> Result<&[u8; 32], Failure> {
    random.first_chunk().ok_or("entropy")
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

/// Fresh bytes from the kernel's entropy, mixed with the TPM's when there
/// is one.
fn random<const N: usize>(tpm: &mut Option<Tpm>) -> Result<[u8; N], Failure> {
    let mut bytes = [0; N];
    fill_random(tpm, &mut bytes)?;
    Ok(bytes)
}

/// A random secret, filled in place.
fn random_secret<const N: usize>(tpm: &mut Option<Tpm>) -> Result<Secret<[u8; N]>, Failure> {
    let mut secret = Secret::unfilled();
    fill_random(tpm, secret.expose_mut())?;
    Ok(secret)
}

/// Fills `bytes` from the kernel and mixes in the TPM's randomness.
fn fill_random(tpm: &mut Option<Tpm>, bytes: &mut [u8]) -> Result<(), Failure> {
    entropy(bytes).map_err(|_| "entropy")?;
    tpm.as_mut().map_or(Ok(()), |tpm| tpm.random(bytes))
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
    match raised {
        Ok(()) => say(format_args!(
            "users release raised keys={keys} floor={floor}"
        )),
        Err(failure) => report_kept(failure),
    }
}

/// Tells the console that the release index stays at the values it holds,
/// and why.
fn report_kept(failure: Failure) {
    say(format_args!("users release kept reason={failure}"));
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

/// Reports a line made up of parts, cut short past 96 bytes.
fn say(line: core::fmt::Arguments<'_>) {
    let mut text = Text::<96>::new();
    text.add(line);
    log(CONSOLE, text.as_bytes());
}

fn report(text: &str) {
    log(CONSOLE, text.as_bytes());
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
    match proved {
        Ok(()) => say(format_args!("users {action} {name} proof accepted")),
        Err(failure) => say(format_args!(
            "users {action} {name} refused reason={failure}"
        )),
    }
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
            then_wiped(|| service.begin());
        }
        Err(failure) => service.finish(Disk::Failed, Err(failure)),
    }
    serve(&mut service)
}

/// Serves the shell's channel and every open session until the shell's
/// channel fails. A session whose peer closed it ends, which locks its account.
/// The buffer is wiped after each message, which may carry a password or
/// an item's text, and so is the stack that answering it used, where keys
/// were moved and hashed.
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
            let served = then_wiped(|| serve_one(service, SHELL, &mut shell, None, &mut buffer));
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
        let served =
            then_wiped(|| serve_one(service, channel, &mut wire, Some(&name), &mut buffer));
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
        release(handle);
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
        release(*session);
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
        Err(failure) => return fail(channel, request, refusal::code(failure).value()),
    };
    if sent.is_err() {
        close_session_in(answer);
    }
    sent.map(drop)
}
