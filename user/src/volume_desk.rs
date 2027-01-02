//! The encrypted disk as `users` opens it: a new one set up, a locked one
//! opened with what a person types or sealed again to a changed TPM, and the
//! machine secret the accounts are bound to.
//!
//! Attack: `mutants user/src/volume_desk.rs`

use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::{Cost, Secret};
use adkos_gpt::installed::Mode;
use adkos_protocols::account::Request;
use adkos_vault::account::{self as records, DiskAttempts, WRONG};
use adkos_vault::disk_secret::{CODE, as_shown, parse_code, strong_pin};
use adkos_vault::header::{
    Claims, Copies, Factor, Header, Kind as RecordKind, NO_ACCOUNT, NewSlot, Password, Proved,
    SECRET, SLOT_RANDOM, Secret32, Slot, State, Suite, disk, read,
};
use adkos_vault::{COST, KEY, Key, Refused};
use adkos_wire as wire;

use crate::account_answers::Answer;
use crate::account_desk::{Desk, Files, System, short_of_memory};
use crate::chip::{Chip, MachineSecret, Pinned, Sealable, SealedBlob};
use crate::client::{Client, Message};
use crate::own_key::Boot;
use crate::refusal::NOT_STARTED;
use crate::{MAX_MESSAGE, account, refusal, seal as sealing, volume};

mod anchor;
mod answers;
mod lockout;
mod release;
mod renewing;
mod revocation;
mod secret;
mod secure_boot;
mod serving;
mod settling;
mod setup;

use anchor::Anchor;
pub use lockout::report as report_lockout;
use revocation::Revocation;
use secret::counter_for_reseal;
pub use serving::Channels;
use settling::{Pending, Waiting};
use setup::{New, nothing_shown};

const ROOT: &str = records::ROOT;
/// The rule a disk password with the TPM is accepted under, as its slot records
/// it: [`strong_pin`].
const RULE_WITH_TPM: u8 = 1;
/// The rule of one without the TPM: also [`MIN_ALONE`] characters, since whoever
/// has a copy of the disk searches it with no other factor.
const RULE_ALONE: u8 = 2;
/// The fewest characters of a disk password without the TPM.
const MIN_ALONE: usize = 14;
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
/// The files service is gone, or asked for something else.
const NO_STORAGE: Failure = "no storage";
/// The files service crashed with the volume's key and asks for it again.
const STARTED_AGAIN: Failure = "files started again";

/// The only level spoken with `files`, since it sends no `hello`.
const LEVEL: u32 = volume::speaks::<{ volume::SINCE }>().max;

type Failure = &'static str;

/// The files service, which holds the disk and asks `users` for its key.
pub trait Storage: Files + Client {
    /// Waits for its next request.
    fn wait<'b>(&self, buffer: &'b mut [u8; MAX_MESSAGE]) -> Result<Message<'b>, Failure>;
    /// Whether it serves the volume it was answered.
    fn serving(&self) -> Result<(), Failure>;
    /// Whether the volume changed since it last recorded an epoch.
    fn is_written(&self) -> Result<bool, Failure>;
    /// Records `epoch` in the volume, safe from a power loss once it answers.
    fn record_epoch(&self, epoch: u64) -> Result<(), Failure>;
    /// New shared memory with both `headers`, to give away.
    fn lend(&self, headers: [&[u8]; 2]) -> Option<u64>;
    /// The headers of `lens` bytes that `memory` holds, which it closes.
    fn take(&self, memory: u64, lens: [u32; 2]) -> Option<[Vec<u8>; 2]>;
    /// The copies of the header that the disk holds now, and the bytes of its
    /// partition.
    fn headers(&self) -> Result<([Vec<u8>; 2], u64), Failure>;
    /// Stores `header`, which follows the disk's, over the copy at `place` and
    /// then over the other.
    fn replace_header(&self, place: u8, header: &[u8]) -> Result<(), Failure>;
}

/// The machine `users` runs on, besides its TPM; a clone is the same machine.
pub trait Machine: Boot + Clone {
    /// Fills `bytes` from the kernel's entropy.
    fn entropy(&self, bytes: &mut [u8]) -> Result<(), Failure>;
    /// The key list version and security floor the loader enforced.
    fn enforced_release(&self) -> Option<(u64, u64)>;
    /// The number of the mode the kernel says the loader named.
    fn named_mode(&self) -> Option<u64>;
    /// Has the time service tell that it was so many `nanoseconds` since 1970
    /// when the kernel's clock was `at` its own.
    fn set_time(&self, nanoseconds: u64, at: u64) -> Result<(), Failure>;
}

/// What the encrypted disk waits for; `New` and `Locked` keep the request
/// of `files` until the shell gives a disk secret, with the bytes of the
/// partition, `Waiting` until it gives the recovery code, and `Open` keeps the
/// volume header, whose slots prove the machine's owner.
enum Disk {
    Open(Header),
    New(New),
    Locked(Locked),
    Waiting(Waiting),
    Failed,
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
    /// The seal of the disk prompt's slot (see [`sealing::kept`]).
    sealed: Vec<u8>,
    /// Whether the recovery code may seal the disk again: the TPM refuses
    /// the secret as changed or lost the boot counter, and this boot is the
    /// one the header records or the first after enrolment (see
    /// [`VolumeDesk::reseal`]).
    resealable: bool,
    /// The machine secret, or why the TPM did not release it; [`PENDING`]
    /// until the disk secret is typed, which the seal's auth value needs.
    machine: Result<MachineSecret, Failure>,
}

impl Locked {
    /// Whether the recovery code may seal the disk again, and why not. It may
    /// too while the TPM only waits for the password, which the person forgot.
    fn takes_a_reseal(&self) -> Result<(), Failure> {
        match self.machine {
            Err(failure) if !self.resealable && failure != PENDING => {
                Err(refusal::unreleased(failure))
            }
            Ok(_) if !self.resealable => Err("bad request"),
            _ => Ok(()),
        }
    }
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
    cost: Cost,
    random: [u8; SLOT_RANDOM],
}

/// A machine secret, its seal (empty without a TPM), and the name of the
/// Secure Boot key that writes the release index the seal requires.
struct Seal {
    machine: MachineSecret,
    sealed: SealedBlob,
    writer: Option<Writer>,
    /// The number of the revocation index the seal requires.
    revocation: u32,
    /// The boot it was sealed to, which the header records.
    boot: Option<Sealable>,
}

/// A seal a reseal replaces, with the name of the Secure Boot key its
/// header records as the release index's writer.
struct OldSeal<'a> {
    sealed: &'a [u8],
    writer: &'a [u8],
    /// The writer's blob.
    key: &'a [u8],
    /// The record of the boot the new seal must be made on, when that is the
    /// one the header has.
    boot: Option<&'a [u8]>,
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
    /// The boot its header records, when this is still that one: not on the
    /// first boot under the keys the machine enrolled.
    boot: Option<Vec<u8>>,
    sealed: Vec<u8>,
}

/// What opened a volume: its key, and the auth value of its seal when that was
/// the disk's password.
struct Unlocked {
    key: Secret<Key>,
    auth: Option<Secret<[u8; SECRET]>>,
}

/// A volume sealed again to a changed TPM: the server's new secret, if any,
/// the machine secret, the new header, and the boot counter with whether the
/// volume adopts it.
struct Resealed {
    secret: Option<Secret<String>>,
    auth: Secret<[u8; SECRET]>,
    machine: MachineSecret,
    header: Header,
    /// The copy to store the header in first, and its bytes.
    stored: (usize, Vec<u8>),
    epoch: u64,
    adopt: bool,
    /// The TPM's lockout auth the header keeps, to set once it is stored.
    lockout: Option<Secret32>,
}

/// A volume header sealed again for a raise, the copy to store it in first
/// with its bytes, and the values of the raise it waits for.
struct RaisedHeader {
    header: Header,
    stored: (usize, Vec<u8>),
    raise: Option<(u64, u64)>,
}

/// What `files` asks for first, and again when it started again.
enum Asked {
    New(wire::Header, u64),
    Open(wire::Header, Stored),
}

impl Asked {
    /// What `request` of `files`, with its `body` and `handle`, asks for, when it
    /// is a new volume or to open one. Any other handle is closed.
    fn read(
        files: &impl Storage,
        request: wire::Header,
        body: &[u8],
        handle: Option<u64>,
    ) -> Option<Self> {
        match volume::Request::decode(&request, body, handle.as_slice(), LEVEL) {
            Ok(volume::Request::New(new)) => Some(Self::New(request, new.partition)),
            Ok(volume::Request::Open(open)) => {
                let copies = files.take(open.copies.raw(), [open.first, open.second])?;
                let partition = open.partition;
                Some(Self::Open(request, Stored { copies, partition }))
            }
            _ => {
                if let Some(handle) = handle {
                    files.release(handle);
                }
                None
            }
        }
    }
}

/// What `users` holds of the machine: the disk, its TPM and the accounts.
#[expect(
    missing_debug_implementations,
    reason = "it holds the machine secret, which is never printed"
)]
pub struct VolumeDesk<F, S, T> {
    /// The accounts on the volume and what is open of them.
    pub desk: Desk<F, S>,
    tpm: Option<T>,
    /// Whether the TPM started, or why not.
    started: Result<(), Failure>,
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
    /// The values to raise the release index to once the
    /// volume is mounted, after the header sealed to them was answered.
    raise: Option<(u64, u64)>,
    /// Set when this boot opened the volume under release values the TPM's
    /// index lags and that no raise will bring up to the loader's, so the
    /// machine secret is withheld (see [`NOT_RAISED`]).
    release_lags: bool,
    disk: Disk,
    /// Whether the disk may hold another header than [`Self::disk`] does,
    /// after one that was not stored for certain.
    header_in_doubt: bool,
    /// A new recovery code, as shown, that the person has yet to type back.
    new_code: Option<Secret<String>>,
    /// None while no open volume is checked against the boot counter.
    anchor: Option<Anchor>,
    /// The number of the keyboard layout that typed the secret of the request
    /// being served, for the header to record; 0 when it told none.
    keyboard: u16,
    /// Wrong disk secrets since the last right one, and when the last came.
    disk_attempts: DiskAttempts,
}

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// The disk as `files` asks for it, before the first request and with no
    /// TPM.
    pub fn new(files: F, system: S) -> Self {
        Self::with_cost(files, system, COST)
    }

    /// As [`Self::new`], with passwords that cost `cost` to check.
    fn with_cost(files: F, system: S, cost: Cost) -> Self {
        Self {
            desk: Desk::new(files, system, cost),
            tpm: None,
            started: Ok(()),
            machine: Err("starting"),
            pinned: None,
            signing_auth: None,
            staging_key: None,
            raise: None,
            release_lags: false,
            disk: Disk::Failed,
            header_in_doubt: false,
            new_code: None,
            anchor: None,
            keyboard: 0,
            disk_attempts: DiskAttempts::default(),
        }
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
    /// and the disk stays closed. When the TPM of the machine does not start,
    /// no disk is made and only the recovery code opens one.
    pub fn begin(&mut self, tpm: Option<T>) {
        self.tpm = tpm;
        self.started = self.tpm.as_mut().map_or(Ok(()), Chip::startup);
        match self.first_request() {
            Ok(asked) => self.hold(asked),
            Err(failure) => self.finish(Disk::Failed, Err(failure)),
        }
    }

    /// Keeps what `files` `asked` until the person types a disk secret. A volume
    /// made already, whose recovery code is being typed back, waits for the new
    /// request instead of the one before.
    fn hold(&mut self, asked: Asked) {
        match (asked, &mut self.disk) {
            (Asked::New(request, partition), Disk::New(new)) if new.partition == partition => {
                new.request = request;
            }
            (Asked::New(request, partition), _) => {
                if let Err(failure) = self.started {
                    answers::refuse(&self.desk.files, &request);
                    return self.finish(Disk::Failed, Err(failure));
                }
                self.disk = Disk::New(New {
                    request,
                    partition,
                    made: None,
                });
            }
            (Asked::Open(request, stored), _) => self.lock_volume(request, stored),
        }
    }

    /// Holds what `files` `asked` after it crashed before it served the volume,
    /// and answers that the secret is to be typed again. Nothing it was told
    /// before counts: as after a power loss, the disk says how far it got.
    fn hold_again(&mut self, asked: Asked) -> Failure {
        self.desk.system.say(format_args!(
            "users waits for the disk's secret again: files started again"
        ));
        self.hold(asked);
        STARTED_AGAIN
    }

    /// Hears a message of `files` that answers nothing. One that started again
    /// before it got the volume's key goes on from there. Once it had it, `users`
    /// no longer holds the key, so it is refused, which ends it, and the disk is
    /// closed until the next boot.
    fn hear_files(&mut self, (request, body, handle): Message<'_>) {
        let asked = Asked::read(&self.desk.files, request, body, handle);
        match (asked, &self.disk) {
            (Some(asked), Disk::New(_) | Disk::Locked(_) | Disk::Waiting(_)) => {
                self.hold_again(asked);
            }
            _ if request.kind == wire::Kind::Request => {
                answers::refuse(&self.desk.files, &request);
            }
            _ => {}
        }
    }

    /// The first request of `files`; any but one for a new volume or to open
    /// one is refused.
    fn first_request(&self) -> Result<Asked, Failure> {
        let files = &self.desk.files;
        let mut buffer = [0; MAX_MESSAGE];
        let (header, body, handle) = files.wait(&mut buffer)?;
        Asked::read(files, header, body, handle).ok_or_else(|| {
            answers::refuse(files, &header);
            NO_STORAGE
        })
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
        self.remove_old_revocation();
        let lags = core::mem::take(&mut self.release_lags);
        if lags {
            self.machine = Err(NOT_RAISED);
        }
        match self.machine {
            Ok(_) => self.desk.system.say(format_args!(
                "users ok tpm={}",
                if self.tpm.is_some() { "yes" } else { "no" }
            )),
            Err(failure) => self
                .desk
                .system
                .say(format_args!("users unavailable reason={failure}")),
        }
        if let (true, Disk::Open(header)) = (lags, &self.disk) {
            release::warn_of_failed_raises(&self.desk.system, header);
        }
        self.certify_and_stage();
        if matches!(self.disk, Disk::Open(_)) {
            self.warn_of_secure_boot();
        }
    }

    /// Raises the release index to the values an update asks for, with the
    /// writer the open volume's header names; when the raise fails, the
    /// machine secret is withheld (see [`NOT_RAISED`]).
    fn raise_pending(&mut self) {
        let Some(values) = self.raise.take() else {
            return;
        };
        if self.machine.is_err() {
            return;
        }
        let raised = self.writer_key().and_then(|key| {
            let tpm = self.tpm.as_mut().ok_or("gone")?;
            let auth = self.signing_auth.as_ref().ok_or("no signing auth")?;
            tpm.raise_release(&key, auth.expose(), values)
        });
        self.report_raise(raised, values);
        self.release_lags |= raised.is_err();
    }

    /// Keeps an `open` request waiting for the shell, with the TPM's secret
    /// released from its header already unless it did not start; a header that
    /// does not parse is refused at once, and so is one without a seal when the
    /// TPM did not start, as no such disk opens beside a TPM.
    fn lock_volume(&mut self, request: wire::Header, stored: Stored) {
        let Ok(copies) = stored.read() else {
            answers::refuse(&self.desk.files, &request);
            return self.finish(Disk::Failed, Err("tampered"));
        };
        let claims = copies.claims();
        let sealed = sealing::kept(claims.disk_slot().as_ref(), claims.tpm_profile().as_ref());
        let machine = if let Err(failure) = self.started {
            if sealed.is_empty() {
                answers::refuse(&self.desk.files, &request);
                return self.finish(Disk::Failed, Err(failure));
            }
            let system = &self.desk.system;
            system.say(format_args!("users tpm not started reason={failure}"));
            Err(NOT_STARTED)
        } else if self.other_mode(claims.record(RecordKind::Mode)) {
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

    /// The keyboard layout the disk's header records, proved or not, or 0.
    fn recorded_keyboard(&self) -> u16 {
        match &self.disk {
            Disk::Locked(locked) => locked
                .stored
                .read()
                .map_or(0, |copies| copies.claims().keyboard()),
            Disk::Open(header) => header.keyboard(),
            Disk::New(_) | Disk::Waiting(_) | Disk::Failed => 0,
        }
    }

    /// Records in `header`, and in the copy `stored` for the disk, the keyboard
    /// layout that typed the disk's secret. A header with no room left keeps
    /// the one it had.
    fn record_keyboard(
        &self,
        header: &mut Header,
        stored: &mut Option<(usize, Vec<u8>)>,
        proved: &Proved<'_>,
        key: &Key,
    ) {
        let mut taken = header.clone();
        if taken.set_keyboard(self.keyboard)
            && let Some(replaced) = proved.replace(&taken, key)
        {
            *stored = Some(replaced);
            *header = taken;
        }
    }

    fn disk_state(&self) -> account::Disk {
        match self.disk {
            Disk::Open(_) => account::Disk::Open,
            Disk::New(..) => account::Disk::New,
            Disk::Locked(_) => account::Disk::Locked,
            Disk::Waiting(ref held) if held.is_only_read() => account::Disk::OnlyRead,
            Disk::Waiting(_) => account::Disk::OutOfStep,
            Disk::Failed => account::Disk::Failed,
        }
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
        self.add_recovery(&mut header, key.expose(), code)?;
        let secret = self.new_secret(pin)?;
        let auth = secret.factor.auth();
        let machine = self.new_machine_secret()?;
        let seal = self.fresh(machine, auth.expose(), &header, None)?;
        self.fill_header(&mut header, key.expose(), &secret, &seal)?;
        let lockout = self.lockout_to_set(&mut header, &seal.machine);
        let first = header.encode_first(key.expose()).ok_or("too large")?;
        header.state = State::Ready;
        let finished = header
            .finish(&first, partition, key.expose())
            .ok_or("too large")?;
        let epoch = match (&mut self.tpm, &self.pinned) {
            (Some(tpm), Some(pinned)) => {
                tpm.define_counter()?;
                tpm.advance(pinned)?
            }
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

    /// Adds the slot of the recovery `code` to `header`, of the volume with
    /// `key`.
    fn add_recovery(
        &mut self,
        header: &mut Header,
        key: &Key,
        code: &[u8; CODE],
    ) -> Result<(), Failure> {
        let random = self.random::<SLOT_RANDOM>()?;
        let recovery = Factor::random(code, salt_of(&random)?);
        header
            .wrap_slot(&NewSlot::Recovery, &recovery, key, &random)
            .map(drop)
            .ok_or("too large")
    }

    /// The disk secret `pin` stretched for a new slot, at the cost this machine
    /// bears.
    fn new_secret(&mut self, pin: &[u8]) -> Result<NewSecret, Failure> {
        let random = self.random::<SLOT_RANDOM>()?;
        let system = &self.desk.system;
        let (factor, cost) = Factor::new_password(pin, salt_of(&random)?, || system.clock())
            .map_err(|_| short_of_memory(system))?;
        Ok(NewSecret {
            factor,
            cost,
            random,
        })
    }

    /// Makes `header`, of the volume with `key`, the one of a machine
    /// secret sealed again: its `seal`, a single password slot for the disk
    /// `secret` with the machine secret (with the TPM when there is one) and,
    /// with a TPM, the record of this boot and the Secure Boot key that writes the
    /// release index the seal requires. The other password slots are dropped,
    /// and so is the TPM's lockout auth when another machine secret kept it.
    fn fill_header(
        &mut self,
        header: &mut Header,
        key: &Key,
        secret: &NewSecret,
        seal: &Seal,
    ) -> Result<(), Failure> {
        header.set_keyboard(self.keyboard);
        header.remove_password_slots();
        let lockout = header
            .record(RecordKind::LockoutAuth, 0)
            .filter(|_| header.lockout_auth(&seal.machine).is_some())
            .map(Vec::from);
        let blob = &seal.sealed.blob;
        let profile = sealing::profile(blob, seal.revocation).and_then(|profile| profile.encode());
        let writer = seal.writer.as_ref();
        let boot = seal.boot.as_ref();
        let mode = boot.map(|boot| boot.mode);
        let mode = mode.filter(|mode| *mode != Mode::Strict);
        for (kind, body) in [
            (RecordKind::LockoutAuth, lockout),
            (RecordKind::TpmProfile, profile),
            (RecordKind::Boot, boot.map(Sealable::record)),
            (RecordKind::Writer, writer.map(|writer| writer.name.clone())),
            (
                RecordKind::WriterKey,
                writer.map(|writer| writer.blob.clone()),
            ),
            (RecordKind::Mode, mode.map(|mode| vec![mode.value()])),
        ] {
            header.remove_record(kind);
            if body.is_some_and(|body| !header.set_record(kind, 0, body)) {
                return Err("too large");
            }
        }
        let password = Password {
            hint: NO_ACCOUNT,
            policy: if blob.is_empty() {
                RULE_ALONE
            } else {
                RULE_WITH_TPM
            },
            cost: secret.cost,
        };
        let slot = if blob.is_empty() {
            NewSlot::Password { password }
        } else {
            NewSlot::TpmPassword {
                password,
                machine: &seal.machine,
                sealed: sealing::slot(blob, seal.sealed.branches.clone()).ok_or("corrupt seal")?,
                auth_nonce: self.random()?,
            }
        };
        header
            .wrap_slot(&slot, &secret.factor, key, &secret.random)
            .map(drop)
            .ok_or("too large")
    }

    /// Opens a locked disk whose TPM changed with its recovery `code`, seals
    /// a new machine secret, or the one a TPM that only lost the boot counter
    /// released, once `files` took the header with the volume key, and answers
    /// it a header whose disk secret is `password`, or a new server secret when it
    /// is empty, which it answers (the shell never sends an empty one; it is
    /// kept for the advanced install). The slot for the old disk secret is
    /// dropped: its seal is replaced.
    ///
    /// A disk whose TPM still waits for its password is sealed again too: the
    /// person forgot it. The machine secret is then a new one, so each account
    /// opens next with its recovery key.
    ///
    /// Only the boot the header records, which its MAC under the volume key
    /// covers, seals again: a new or cleared TPM in the same machine. A new
    /// loader, a program the firmware runs before it, or a change of Secure
    /// Boot is no reason, since sealing to it would hand the secret to
    /// whatever now runs first; the one exception is Secure Boot turned on
    /// under exactly the keys the machine staged to enrol its own (see
    /// [`Self::boot_under_staged_keys`]). A corrupt seal is not one either,
    /// so whoever can only write the disk cannot make the owner seal it again
    /// and drop every account's machine binding.
    fn reseal(&mut self, code: &str, password: &str) -> Result<Answer, Failure> {
        let locked = match core::mem::replace(&mut self.disk, Disk::Failed) {
            Disk::Locked(locked) => {
                let may = locked.takes_a_reseal().and_then(|()| {
                    let claimed = locked.stored.read()?;
                    let may = locked.resealable || self.may_reseal_as(claimed.claims());
                    may.then_some(()).ok_or(refusal::unreleased("locked"))
                });
                if let Err(failure) = may {
                    self.disk = Disk::Locked(locked);
                    return Err(failure);
                }
                locked
            }
            Disk::Waiting(held) if held.shows_secret() && password.is_empty() => {
                return self.go_on(held, code).map(resealed_answer);
            }
            other => {
                self.disk = other;
                return Err("bad request");
            }
        };
        let server = password.is_empty();
        let taken = if server {
            Ok(())
        } else {
            check_password(password, self.tpm.is_some())
        };
        let opened = taken.and_then(|()| self.open_reseal(&locked.stored, code));
        let opened = match opened {
            Ok(opened) => opened,
            Err(failure) => {
                self.disk = Disk::Locked(locked);
                return Err(failure);
            }
        };
        if self.older_than_seen(&opened.header) {
            self.disk = Disk::Locked(locked);
            return Err(release::NEWER_SEEN);
        }
        self.derive_keys(&opened.header, opened.key.expose());
        let Locked {
            request,
            stored,
            machine,
            ..
        } = locked;
        let request = match self.taken_header(&request, &opened.key) {
            Ok(request) => request,
            Err(STARTED_AGAIN) => return Err(STARTED_AGAIN),
            Err(failure) => return self.fail(failure),
        };
        let resealed = self.resealed_volume(&opened, &stored, machine.ok(), server, password);
        let resealed = match resealed {
            Ok(resealed) => resealed,
            Err(failure) => {
                answers::refuse(&self.desk.files, &request);
                return self.fail(failure);
            }
        };
        let response = volume::ResealResponse::default()
            .with_epoch(resealed.epoch)
            .with_adopt(resealed.adopt);
        let (files, replaced) = (&self.desk.files, &resealed.stored);
        if let Err(failure) = answers::answer_reseal(files, &request, response, replaced) {
            return self.fail(failure);
        }
        let settled = self.settle(Pending {
            before: opened.header,
            header: resealed.header,
            epoch: resealed.epoch,
            machine: Ok(resealed.machine),
            auth: Some(resealed.auth),
            raise: None,
            lockout: resealed.lockout.map(|auth| (auth, true)),
            older: false,
            may_keep: false,
            secret: resealed.secret,
            adopted: false,
        });
        settled.map(resealed_answer)
    }

    /// Answers the `request` of `files` to open the volume with its `key`
    /// alone, and waits until it took the header and asks for the reseal. A
    /// header older than the volume takes ends `files` instead, before the TPM
    /// holds anything for a new seal, and one that crashed asks for the key again.
    fn taken_header(
        &mut self,
        request: &wire::Header,
        key: &Secret<Key>,
    ) -> Result<wire::Header, Failure> {
        let response = volume::OpenResponse::default()
            .with_key(wire::Bytes(key.expose()))
            .with_reseal(true);
        answers::answer_open(&self.desk.files, request, response, None)?;
        let mut buffer = [0; MAX_MESSAGE];
        let (header, body, again) = self.receive(&mut buffer)?;
        if let Some(asked) = again {
            return Err(self.hold_again(asked));
        }
        let asked = volume::Request::decode(&header, body, &[], LEVEL);
        if matches!(asked, Ok(volume::Request::Reseal(_))) {
            return Ok(header);
        }
        answers::refuse(&self.desk.files, &header);
        Err(NO_STORAGE)
    }

    /// Whether this boot measured a mode other than the one a volume header
    /// `recorded`, unauthenticated, to choose what to ask for: such a
    /// boot is answered as one with options, whose secret the TPM keeps,
    /// so the recovery code opens the disk but never seals it again.
    fn other_mode(&mut self, recorded: Option<&[u8]>) -> bool {
        self.boot_mode()
            .is_ok_and(|mode| sealing::mode_value(recorded) != Some(mode.value()))
    }

    /// Opens the volume `stored` with the recovery code `typed` for a reseal,
    /// on the boot its header records.
    fn open_reseal(&mut self, stored: &Stored, typed: &str) -> Result<Opened, Failure> {
        let copies = stored.read()?;
        let key = self.open_by_code(|code| copies.claims().recover(code), typed)?;
        let proved = copies.prove_ready(key.expose()).ok_or("tampered")?;
        let header = proved.header();
        let writer = header.record(RecordKind::Writer, 0).ok_or("tampered")?;
        let staging_key = header.staging_key(key.expose());
        let boot = header.record(RecordKind::Boot, 0);
        if !self.may_reseal(boot, writer, Some(staging_key.expose())) {
            return Err("tampered");
        }
        let same_boot = boot.filter(|_| self.same_boot(boot)).map(Vec::from);
        let recorded = sealing::mode_value(header.record(RecordKind::Mode, 0)).ok_or("tampered")?;
        if recorded != self.boot_mode()?.value() {
            return Err("tampered");
        }
        Ok(Opened {
            key,
            header: header.clone(),
            boot: same_boot,
            sealed: sealing::kept(header.disk_slot().as_ref(), header.tpm_profile().as_ref()),
        })
    }

    /// The volume `opened`, sealed again: its header, to replace the one
    /// `stored`, keeps the recovery slot and takes `password` or a new server
    /// secret.
    ///
    /// The machine secret is the one the TPM `released`, so that every account
    /// keeps its binding, or else a new one. A header not proved yet may have
    /// named the seal it came from, so it must be the proved header's own (see
    /// [`keeps_auth`]).
    ///
    /// The boot counter is the one the TPM holds, or a new one the volume
    /// adopts. The seal keeps the release index the old seal's writer writes,
    /// and so the Secure Boot key in the volume, while this TPM holds that
    /// index.
    fn resealed_volume(
        &mut self,
        opened: &Opened,
        stored: &Stored,
        released: Option<MachineSecret>,
        server: bool,
        password: &str,
    ) -> Result<Resealed, Failure> {
        let secret = self.server_secret(server)?;
        let pin = secret.as_ref().map_or(password, |secret| secret.expose());
        let typed = self.new_secret(pin.as_bytes())?;
        let auth = typed.factor.auth();
        let machine = released
            .filter(|machine| keeps_auth(&opened.header, machine))
            .map_or_else(|| self.new_machine_secret(), Ok)?;
        let record = |kind| opened.header.record(kind, 0).ok_or("tampered");
        let old = OldSeal {
            sealed: &opened.sealed,
            writer: record(RecordKind::Writer)?,
            key: record(RecordKind::WriterKey)?,
            boot: opened.boot.as_deref(),
        };
        let seal = self.fresh(machine, auth.expose(), &opened.header, Some(old))?;
        let (mut header, key) = (opened.header.clone(), opened.key.expose());
        self.fill_header(&mut header, key, &typed, &seal)?;
        let lockout = self.lockout_to_set(&mut header, &seal.machine);
        let copies = stored.read()?;
        let proved = copies.prove_ready(key).ok_or("tampered")?;
        let mut replaced = proved.replace(&header, key);
        self.record_running(&mut header, &mut replaced, &proved, key);
        let replaced = replaced.ok_or("too large")?;
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let pinned = self.pinned.as_ref().ok_or("counter unreadable")?;
        let is_new = !sealing::same_tpm(&opened.header, &header);
        let (epoch, adopt) = counter_for_reseal(tpm, pinned, is_new)?;
        Ok(Resealed {
            secret,
            auth,
            machine: seal.machine,
            header,
            stored: replaced,
            epoch,
            adopt,
            lockout,
        })
    }

    /// The volume key `recover` gets from the recovery slot that the code
    /// `typed` opens; wrong attempts are delayed as at the disk prompt.
    fn open_by_code(
        &mut self,
        recover: impl Fn(&[u8; CODE]) -> Option<Secret<Key>>,
        typed: &str,
    ) -> Result<Secret<Key>, Failure> {
        let system = &self.desk.system;
        self.disk_attempts.attempt(
            || system.clock(),
            || {
                parse_code(typed.as_bytes())
                    .and_then(|code| recover(code.expose()))
                    .ok_or(WRONG)
            },
        )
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
        self.desk.files.directory(ROOT)?;
        self.cap(sealed, auth)?;
        Ok(machine)
    }

    /// Opens the locked disk with what the person typed: its password, a
    /// server's secret or the recovery code. Wrong attempts are delayed as
    /// account passwords are, and the disk stays locked after them.
    fn start(&mut self, typed: &str) -> Result<Answer, Failure> {
        let mut locked = match core::mem::replace(&mut self.disk, Disk::Failed) {
            Disk::Locked(locked) => locked,
            Disk::Waiting(held) if !held.shows_secret() => {
                return self.go_on(held, typed).map(|_| self.opened());
            }
            other => {
                self.disk = other;
                return Err("bad request");
            }
        };
        if locked.resealable {
            self.disk = Disk::Locked(locked);
            return Err("reseal");
        }
        let (mut attempts, clock) = (self.disk_attempts, self.desk.system.clone());
        let unlocked = attempts.attempt(|| clock.clock(), || self.unlock(&mut locked, typed));
        self.disk_attempts = attempts;
        match unlocked {
            Ok(unlocked) => {
                if matches!(locked.machine, Err(PENDING | NOT_STARTED)) {
                    locked.machine = Err("opened by recovery code");
                }
                self.open_volume(locked, unlocked)
            }
            Err(failure) => {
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
                    "tpm changed" | "boot options" | NOT_STARTED if code.is_some() => WRONG,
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
        let slot = slot.ok_or(WRONG)?;
        let factor = slot
            .stretch(as_shown(typed).expose())
            .map_err(|refused| match refused {
                Refused::NoMemory => short_of_memory(&self.desk.system),
                Refused::Wrong => WRONG,
            })?;
        let auth = factor.auth();
        self.release_typed(locked, auth.expose())?;
        let machine = locked
            .machine
            .as_ref()
            .map_err(|failure| refusal::unreleased(failure))?;
        let key = slot
            .volume_key(&factor, slot.needed(machine))
            .ok_or(WRONG)?;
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
    /// accounts stay unavailable. A TPM that releases the secret but lost the
    /// counter answers `reseal`, and the disk stays locked until the recovery
    /// code seals it again with a new counter.
    fn open_volume(&mut self, mut locked: Locked, unlocked: Unlocked) -> Result<Answer, Failure> {
        let key = unlocked.key.expose();
        let copies = locked.stored.read()?;
        let proved = copies.prove_ready(key).ok_or("tampered")?;
        self.derive_keys(proved.header(), key);
        let older = self.older_than_seen(proved.header());
        let epoch = match locked.machine {
            Ok(_) => self.epoch(),
            Err(_) => Ok(0),
        };
        if epoch.is_err() && !older && self.may_replace_counter(proved.header(), key) {
            locked.resealable = true;
            self.disk = Disk::Locked(locked);
            return Err("reseal");
        }
        let raised = if older {
            Ok(None)
        } else {
            self.raised_header(&proved, &locked.machine, key)
        };
        self.release_lags = raised.is_err();
        let raised = raised.ok().flatten();
        let checked = !matches!(epoch, Ok(0)) || self.tpm.is_none();
        let repaired = || {
            proved
                .repair()
                .filter(|_| checked)
                .map(|(place, bytes)| (place, Vec::from(bytes)))
        };
        let (mut header, mut stored, raise) = match raised {
            Some(raised) => (raised.header, Some(raised.stored), raised.raise),
            None => (proved.header().clone(), repaired(), None),
        };
        if checked {
            self.record_running(&mut header, &mut stored, &proved, key);
        }
        if checked && !older {
            self.record_keyboard(&mut header, &mut stored, &proved, key);
        }
        let lockout = match (&locked.machine, &epoch) {
            (Ok(machine), Ok(1..)) if !older => {
                self.lockout_on_open(&mut header, &mut stored, &proved, key, machine)
            }
            _ => None,
        };
        let epoch = match epoch {
            Ok(epoch) => epoch,
            Err(failure) => {
                answers::refuse(&self.desk.files, &locked.request);
                return self.fail(failure);
            }
        };
        let response = volume::OpenResponse::default()
            .with_key(wire::Bytes(key))
            .with_epoch(epoch);
        let answered =
            answers::answer_open(&self.desk.files, &locked.request, response, stored.as_ref());
        if let Err(failure) = answered {
            return self.fail(failure);
        }
        let before = proved.header().clone();
        self.settle(Pending {
            before,
            header,
            epoch,
            machine: locked.machine,
            auth: unlocked.auth,
            raise,
            lockout,
            older,
            may_keep: true,
            secret: None,
            adopted: false,
        })
        .map(|_| self.opened())
    }

    /// What a disk that just opened answers.
    fn opened(&self) -> Answer {
        Answer::Opened {
            only_read: self.desk.check_writable().is_err(),
        }
    }

    /// The value of the boot counter, 0 without a TPM.
    fn epoch(&mut self) -> Result<u64, Failure> {
        let Some(tpm) = &mut self.tpm else {
            return Ok(0);
        };
        tpm.epoch(self.pinned.as_ref().ok_or("counter unreadable")?)
    }

    /// Whether this boot may seal the disk again, by its proved `header` and
    /// the volume `key`, and the boot counter, which could not be read, holds
    /// no value: it is then defined, for the reseal to move on (see
    /// [`counter_for_reseal`]). One that is there but fails is left for the
    /// next boot.
    fn may_replace_counter(&mut self, header: &Header, key: &Key) -> bool {
        let staging_key = header.staging_key(key);
        let boot = header.record(RecordKind::Boot, 0);
        header
            .record(RecordKind::Writer, 0)
            .is_some_and(|writer| self.may_reseal(boot, writer, Some(staging_key.expose())))
            && self
                .tpm
                .as_mut()
                .is_some_and(|tpm| tpm.define_counter() == Ok(true))
    }

    /// Leaves the disk closed for good after `failure`.
    fn fail<A>(&mut self, failure: Failure) -> Result<A, Failure> {
        self.finish(Disk::Failed, Err(failure));
        Err(failure)
    }

    /// Answers a request on the shell's channel: the disk, and creating,
    /// unlocking and managing accounts.
    pub fn handle(&mut self, request: &Request<'_>) -> Result<Answer, Failure> {
        self.keyboard = match request {
            Request::Setup(setup) => setup.keyboard,
            Request::Start(start) => start.keyboard,
            Request::Reseal(reseal) => reseal.keyboard,
            Request::RenewDisk(renew) => renew.keyboard,
            _ => 0,
        };
        match request {
            Request::Disk(_) => Ok(Answer::Disk {
                state: self.disk_state(),
                keyboard: self.recorded_keyboard(),
            }),
            Request::Setup(setup) => self.setup(setup.name.0, setup.password.0),
            Request::Confirm(confirm) => self.confirm(confirm.end.0),
            Request::Start(start) => self.start(start.secret.0),
            Request::Reseal(reseal) => self.reseal(reseal.code.0, reseal.password.0),
            Request::RenewDisk(renew) => self.renew_disk(renew.proof.0, renew.password.0),
            Request::NewDiskCode(new) => self.new_disk_code(new.proof.0),
            Request::ConfirmDiskCode(typed) => self.confirm_disk_code(typed.proof.0, typed.end.0),
            Request::SetTime(set) => {
                self.prove_open(set.proof.0)?;
                self.desk.system.set_time(set.nanoseconds, set.at)?;
                Ok(Answer::Done)
            }
            Request::List(list) => match self.disk {
                Disk::Open(_) => self.desk.list(list.after.0),
                _ => Err(NO_STORAGE),
            },
            _ => {
                let machine = self.machine()?;
                let system = self.desk.system.clone();
                let Self {
                    desk,
                    tpm,
                    disk,
                    disk_attempts,
                    ..
                } = self;
                let answer = desk.handle(
                    request,
                    machine.expose(),
                    &mut |bytes| fill_random(&system, tpm, bytes),
                    |typed| prove_owner(&system, disk, disk_attempts, typed, &machine),
                );
                if desk.take_revoked() {
                    self.anchor_soon();
                }
                answer
            }
        }
    }

    /// Answers a request on the session of account `name`: only its items.
    pub fn handle_session(&mut self, name: &str, request: &Request<'_>) -> Result<Answer, Failure> {
        let Disk::Open(header) = &self.disk else {
            return Err(NO_STORAGE);
        };
        let volume = (header.suite, header.volume);
        let (tpm, system) = (&mut self.tpm, self.desk.system.clone());
        let random = &mut |bytes: &mut [u8]| fill_random(&system, tpm, bytes);
        self.desk.handle_session(name, request, volume, random)
    }

    /// Waits for the next request of `files`, with what it asks for when it is the
    /// one it starts with.
    fn receive<'b>(
        &self,
        buffer: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(wire::Header, &'b [u8], Option<Asked>), Failure> {
        let (header, body, handle) = self.desk.files.wait(buffer)?;
        let asked = Asked::read(&self.desk.files, header, body, handle);
        Ok((header, body, asked))
    }

    fn random<const N: usize>(&mut self) -> Result<[u8; N], Failure> {
        let mut bytes = [0; N];
        fill_random(&self.desk.system, &mut self.tpm, &mut bytes)?;
        Ok(bytes)
    }

    /// A random secret, filled in place.
    fn random_secret<const N: usize>(&mut self) -> Result<Secret<[u8; N]>, Failure> {
        let mut secret = Secret::unfilled();
        fill_random(&self.desk.system, &mut self.tpm, secret.expose_mut())?;
        Ok(secret)
    }
}

/// Checks that `typed` is the disk password or the disk recovery code (see
/// [`Header::owner_key`]); a server's own secret is not enough. Wrong attempts
/// are delayed as at the disk prompt.
fn prove_owner(
    system: &impl System,
    disk: &Disk,
    attempts: &mut DiskAttempts,
    typed: &str,
    machine: &MachineSecret,
) -> Result<(), Failure> {
    let Disk::Open(header) = disk else {
        return Err(NO_STORAGE);
    };
    owner_key(system, header, attempts, typed, machine).map(drop)
}

/// Refuses `text` as the password of a disk, `with_tpm` or without: it has to be
/// a [`strong_pin`], long enough alone, and not of the shape of a recovery code,
/// which the prompt would take it for.
fn check_password(text: &str, with_tpm: bool) -> Result<(), Failure> {
    if !with_tpm && text.chars().count() < MIN_ALONE {
        return Err("short without a tpm");
    }
    if !strong_pin(text.as_bytes()) || parse_code(text.as_bytes()).is_some() {
        return Err("weak password");
    }
    Ok(())
}

/// The key of the volume with `header`, once `typed` proves its owner.
fn owner_key(
    system: &impl System,
    header: &Header,
    attempts: &mut DiskAttempts,
    typed: &str,
    machine: &MachineSecret,
) -> Result<Secret<Key>, Failure> {
    attempts.attempt(
        || system.clock(),
        || {
            header
                .owner_key(typed.as_bytes(), machine)
                .map_err(|refused| match refused {
                    Refused::NoMemory => short_of_memory(system),
                    Refused::Wrong => WRONG,
                })
        },
    )
}

/// Whether `machine` is the secret that the disk prompt's slot of a proved
/// `header` was sealed with: it opens the auth value the header keeps.
fn keeps_auth(header: &Header, machine: &MachineSecret) -> bool {
    header
        .disk_slot()
        .is_some_and(|slot| header.slot_auth(slot.id(), machine).is_some())
}

/// The salt at the start of what a new slot is made with.
fn salt_of(random: &[u8; SLOT_RANDOM]) -> Result<&[u8; 32], Failure> {
    random.first_chunk().ok_or("entropy")
}

/// The answer to a reseal, with the server's `secret` when it made one.
fn resealed_answer(secret: Option<Secret<String>>) -> Answer {
    Answer::Resealed(secret.unwrap_or_else(nothing_shown))
}

/// A code or a disk secret as the text a person is shown.
fn shown(text: &[u8]) -> Result<Secret<String>, Failure> {
    core::str::from_utf8(text)
        .map(|text| Secret::new(String::from(text)))
        .map_err(|_| "output")
}

/// Fills `bytes` from the kernel and mixes in the TPM's randomness.
fn fill_random(
    system: &impl Machine,
    tpm: &mut Option<impl Chip>,
    bytes: &mut [u8],
) -> Result<(), Failure> {
    system.entropy(bytes)?;
    tpm.as_mut().map_or(Ok(()), |tpm| tpm.random(bytes))
}

#[cfg(test)]
mod tests;
