use alloc::collections::BTreeSet;
use core::cell::{Cell, RefCell};

use adkos_secure_boot::{SecureBootKey, certificate_list};
use adkos_tpm::revocation::{Bit, HANDLES, Index};
use adkos_tpm::{Format, Requirement};
use adkos_vault::account::{WAIT, WRONG};
use adkos_vault::header::SECRET;

use super::*;
use crate::refusal::NOT_HELD;
use crate::tests::firmware::{log_of_variables, secure_boot_variables};
use crate::tests::machine::Kernel;

mod live;
mod tape;

use live::Swtpm;
use tape::{
    Break, Command, DONE, EVICT, Exchange, FAILED, LOAD, Tape, authenticated, flushes, loads, read,
    told_apart,
};

type Outcome = Result<(), Failure>;
/// The name of a tape, the story on it and the tape.
type Recorded = (&'static str, fn(&World) -> Outcome, &'static str);

const STORIES: [Recorded; 6] = [
    ("life", a_disk_lives, include_str!("tests/life.tape")),
    (
        "refused",
        another_boot_is_refused,
        include_str!("tests/refused.tape"),
    ),
    (
        "chip",
        a_chip_shows_a_certificate,
        include_str!("tests/chip.tape"),
    ),
    (
        "replaced",
        another_tpm_is_told_apart,
        include_str!("tests/replaced.tape"),
    ),
    (
        "modest",
        a_modest_tpm_seals_with_what_it_has,
        include_str!("tests/modest.tape"),
    ),
    (
        "keys",
        the_enrolled_key_is_read_from_the_log,
        include_str!("tests/keys.tape"),
    ),
];

/// A long story, played whole but not broken answer by answer.
const GUESSES: Recorded = (
    "guesses",
    guesses_end_in_a_lockout,
    include_str!("tests/guesses.tape"),
);

const OWNER: u32 = 0x4000_0001;
const CREATE: u32 = 0x153;
const CERTIFY_CREATION: u32 = 0x14a;
const IMPORT: u32 = 0x156;
const UNSEAL: u32 = 0x15e;
const READ_RELEASE: Command = (0x14e, OWNER);
const TEST_PARMS: u32 = 0x18a;
const UNDEFINE: u32 = 0x122;
const PCR_EXTEND: u32 = 0x182;
/// The first byte of the attributes of an index whose wrong auth values do
/// not count.
const NO_DA: u8 = 0x02;
/// The second byte: who may read the index.
const OWNER_READ: u8 = 0x02;
const AUTH_READ: u8 = 0x04;

const MACHINE: [u8; SECRET] = [0x5a; SECRET];
const PASSWORD: &[u8; SECRET] = &[7; SECRET];
const WRITER: &[u8; SECRET] = &[8; SECRET];
const LOCKOUT: [u8; SECRET] = [9; SECRET];
const FIRST: (u64, u64) = (3, 5);
const RAISED: (u64, u64) = (4, 5);

/// The first object the TPM holds.
const FIRST_LOADED: u32 = 0x8000_0000;
const PERSIST_WRITER: Command = (EVICT, FIRST_LOADED + 1);
const EVICT_WRITER: Command = (EVICT, adkos_tpm::WRITER_HANDLE);
const LIMIT_TRIES: Command = (0x13a, 0x4000_000a);
/// The commands `users` can do without the answer to: the old index is
/// undefined in case there is one, the writer serves from its blob, and a
/// lockout that cannot be set is told.
const DISPENSABLE: [Command; 7] = [
    PERSIST_WRITER,
    EVICT_WRITER,
    (UNDEFINE, OWNER),
    LIMIT_TRIES,
    (0x169, adkos_tpm::RELEASE),
    (0x173, adkos_tpm::WRITER_HANDLE),
    (0x17a, 6),
];
/// Refused by a TPM that makes no endorsement key, which is judged as such.
const CREATE_ENDORSEMENT_KEY: Command = (0x131, 0x4000_000b);
/// Under the endorsement key; only the handle of what it loaded is read.
const LOAD_CERTIFIER: Command = (LOAD, FIRST_LOADED + 1);
/// The session is not salted, so its nonce is not read.
const START_ENDORSEMENT_SESSION: Command = (0x176, 0x4000_0007);
/// Refused by a TPM with no certificate for that key, which is judged too.
const FIND_CERTIFICATE: Command = (0x169, 0x01c0_000a);
/// Refused by a TPM with no AES-256: AES-128 serves. What follows its code
/// is an ECC key type and AES.
const TEST_AES_256: Command = (TEST_PARMS, 0x23_0006);
/// What the firmware and the loader measure on a boot, by PCR.
type Measures<'m> = &'m [(u32, &'m [u8])];
const BOOT: [(u32, &[u8]); 3] = [
    (adkos_tpm::BOOT_MANAGER, b"loader"),
    (adkos_tpm::SECURE_BOOT, b"secure boot off"),
    (adkos_tpm::MEASURED, b"root key"),
];

/// A machine whose TPM is on tape, from one power on to the next.
struct World {
    tape: RefCell<Tape>,
    kernel: Kernel,
    may_be_a_chip: Cell<bool>,
    /// The banks the firmware and the loader measure into.
    banks: Cell<&'static [Hash]>,
}

impl World {
    fn new(tape: Tape) -> Self {
        Self {
            tape: RefCell::new(tape),
            kernel: Kernel::default(),
            may_be_a_chip: Cell::new(false),
            banks: Cell::new(&[Hash::Sha256, Hash::Sha384]),
        }
    }

    /// Powers the machine off and on: the firmware and the loader measure
    /// `measures`, and the loader the `release` index too.
    fn boot(
        &self,
        measures: Measures<'_>,
        release: Option<(u64, u64)>,
    ) -> Result<impl Chip, Failure> {
        self.off()?;
        if let Some(live) = &mut self.tape.borrow_mut().live {
            live.restart();
        }
        let mut tpm = TpmChip::new(&self.tape, &self.kernel, self.may_be_a_chip.get());
        tpm.startup()?;
        tpm.startup()?;
        for (pcr, event) in measures {
            self.measure(*pcr, event)?;
        }
        if let Some((keys, floor)) = release {
            let event = [keys.to_be_bytes(), floor.to_be_bytes()].concat();
            self.measure(adkos_tpm::RELEASE_PCR, &event)?;
        }
        Ok(tpm)
    }

    fn measure(&self, pcr: u32, event: &[u8]) -> Outcome {
        let mut command = adkos_tpm::extend(self.banks.get(), event);
        command[10..14].copy_from_slice(&pcr.to_be_bytes());
        self.run(&command, "extend")
    }

    /// Has the TPM run `command`, which is not one that `users` sends.
    fn run(&self, command: &[u8], failure: Failure) -> Outcome {
        let answer = (&self.tape).call_within(command, PATIENCE)?;
        adkos_tpm::done(&answer).map_err(|_| failure)
    }

    /// Has the TPM answer `instead`, a command's code and its answer, without
    /// running that command.
    fn answer(&self, instead: Option<(u32, Vec<u8>)>) {
        if let Some(live) = &mut self.tape.borrow_mut().live {
            live.instead = instead;
        }
    }

    /// Nothing is left loaded in the TPM.
    fn off(&self) -> Outcome {
        same(&self.tape.borrow().loaded.len(), &0)
    }

    /// That `result` is refused for `failure`, and not for a broken answer.
    fn refused<T>(&self, result: Result<T, Failure>, failure: Failure) -> Outcome {
        same(&result.err(), &Some(failure))?;
        holds(self.tape.borrow().after.is_none())
    }

    fn told(&self, text: &str) -> Outcome {
        let said = self.kernel.said.borrow();
        holds(said.iter().any(|line| line.contains(text)))
    }
}

/// That `found` is what a story expects; on a broken tape it ends there.
fn holds(found: bool) -> Outcome {
    found.then_some(()).ok_or("not as expected")
}

fn same<T: PartialEq>(found: &T, expected: &T) -> Outcome {
    holds(found == expected)
}

/// That `result` is the machine secret.
fn released(result: Result<MachineSecret, Failure>) -> Outcome {
    same(result?.expose(), &MACHINE)
}

/// What a first boot leaves on the disk.
struct Made {
    primary: Pinned,
    writer: WriterKey,
    sealed: Vec<u8>,
}

impl Made {
    fn at(&self, values: (u64, u64)) -> Requirement<'_> {
        Requirement {
            values,
            revocation: self.index(HANDLES[0]),
            bit: 0,
        }
    }

    fn index(&self, handle: u32) -> Index<'_> {
        Index {
            handle,
            writer: &self.writer.name,
            reference: &[0x55; 32],
        }
    }
}

/// Seals the machine secret on `tpm` for the first time, as a setup does.
fn set_up(tpm: &mut impl Chip) -> Result<Made, Failure> {
    let boot = tpm.sealable(None, false)?;
    let primary = tpm.proved_primary(boot.hash, boot.mode)?;
    let blob = tpm.create_signing_key(WRITER, &primary)?;
    let name = adkos_tpm::unpin(&blob).ok_or("corrupt")?.name;
    let writer = WriterKey::new(&name, Some(&blob), None).ok_or("corrupt")?;
    tpm.define_release(&writer, WRITER, FIRST)?;
    let mut made = Made {
        primary,
        writer,
        sealed: Vec::new(),
    };
    tpm.define_revocation(&made.writer, WRITER, &made.index(HANDLES[0]))?;
    let secret = (&Secret::new(MACHINE), &PASSWORD[..]);
    let sealed = tpm.seal(secret, &boot, made.at(FIRST), None, &made.primary)?;
    made.sealed = sealed.blob;
    Ok(made)
}

/// A disk is set up, and its counter and lockout with it; the next boot
/// opens it, signs with its key, and seals it for an update that raises the
/// release.
fn a_disk_lives(world: &World) -> Outcome {
    let mut tpm = world.boot(&BOOT, None)?;
    let mut random = [0; 40];
    tpm.random(&mut random)?;
    holds(random != [0; 40])?;
    same(&tpm.mode()?, &Mode::Strict)?;
    let made = set_up(&mut tpm)?;
    world.told("users sealed bank=sha384 aes=256")?;
    same(&tpm.define_counter()?, &true)?;
    let counted = tpm.advance(&made.primary)?;
    same(&tpm.lockout_owned()?, &false)?;
    tpm.set_lockout_auth(&made.sealed, &Secret::new(LOCKOUT))?;
    same(&tpm.lockout_owned()?, &true)?;

    let mut tpm = world.boot(&BOOT, Some(FIRST))?;
    tpm.ready(&made.sealed)?;
    let key = made.writer.blob.as_ref().ok_or("no blob")?;
    world.refused(tpm.ready(key), "corrupt seal")?;
    world.refused(tpm.release(key, WRITER), "corrupt seal")?;
    world.refused(tpm.release(&made.sealed, &LOCKOUT), WRONG)?;
    released(tpm.release(&made.sealed, PASSWORD))?;
    signs(world, &mut tpm, &made)?;
    let held = tpm.writer_release(&made.sealed, &made.writer.name)?;
    same(&held, &FIRST)?;
    world.refused(tpm.sealable(None, true), "not capped")?;
    let boot = tpm.sealable(None, false)?;
    let secret = (&Secret::new(MACHINE), &PASSWORD[..]);
    let either = tpm.seal(secret, &boot, made.at(FIRST), Some(RAISED), &made.primary)?;
    same(&either.branches.len(), &2)?;
    released(tpm.release(&either.blob, PASSWORD))?;
    tpm.raise_release(&made.writer, WRITER, RAISED)?;
    let held = tpm.writer_release(&made.sealed, &made.writer.name)?;
    same(&held, &RAISED)?;
    tpm.cap(&either.blob, PASSWORD)?;
    world.refused(tpm.release(&either.blob, PASSWORD), "locked")?;
    world.refused(tpm.sealable(None, false), "pcr 15 in use")?;
    let bank = Some(Hash::Sha384);
    world.refused(tpm.sealable(bank, false), "pcr 15 in use")?;
    let renewed = seal_to_a_new_index(&mut tpm, &made, true)?;
    same(&tpm.define_counter()?, &false)?;
    same(&tpm.epoch(&made.primary)?, &counted)?;
    let next = counted.checked_add(1);
    same(&Some(tpm.advance(&made.primary)?), &next)?;

    let mut tpm = world.boot(&BOOT, Some(RAISED))?;
    world.refused(tpm.release(&made.sealed, PASSWORD), "locked")?;
    released(tpm.release(&either.blob, PASSWORD))?;
    released(tpm.release(&renewed, PASSWORD))?;
    let boot = tpm.sealable(Some(Hash::Sha384), false)?;
    same(&boot.record(), &tpm.boot_record(Hash::Sha384)?)?;
    holds(boot.is_sealed_by(&either.branches, made.at(RAISED)))?;
    holds(!boot.is_sealed_by(&either.branches[..1], made.at(RAISED)))?;
    a_new_index_revokes_the_old(world, &mut tpm, (&made, &either.blob))
}

/// The machine secret sealed at the raised release to the next revocation
/// index, made anew, on a boot that extended PCR 15 when it `is_capped`.
fn seal_to_a_new_index(
    tpm: &mut impl Chip,
    made: &Made,
    is_capped: bool,
) -> Result<Vec<u8>, Failure> {
    let boot = tpm.sealable(None, is_capped)?;
    let next = made.index(HANDLES[1]);
    tpm.define_revocation(&made.writer, WRITER, &next)?;
    let mut required = made.at(RAISED);
    required.revocation = next;
    let secret = (&Secret::new(MACHINE), &PASSWORD[..]);
    let sealed = tpm.seal(secret, &boot, required, None, &made.primary)?;
    Ok(sealed.blob)
}

/// A seal to the next revocation index opens beside the `old` one, which
/// opens no more once its index is deleted, also when it was defined again.
fn a_new_index_revokes_the_old(
    world: &World,
    tpm: &mut impl Chip,
    (made, old): (&Made, &[u8]),
) -> Outcome {
    let sealed = seal_to_a_new_index(tpm, made, false)?;
    released(tpm.release(old, PASSWORD))?;
    tpm.remove_revocation(HANDLES[0])?;
    tpm.remove_revocation(HANDLES[0])?;
    world.refused(tpm.release(old, PASSWORD), "locked")?;
    holds(!tpm.revocation_is_taken(HANDLES[0])? && tpm.revocation_is_taken(HANDLES[1])?)?;
    world.run(&made.index(HANDLES[0]).define(), "define")?;
    world.refused(tpm.release(old, PASSWORD), "locked")?;
    a_planted_index_locks_the_seal(world, tpm, (made, old))?;
    world.refused(tpm.ready(&without_index(old)?), "locked")?;
    released(tpm.release(&sealed, PASSWORD))
}

/// Another system's index at the handle of the one that `sealed` needs, which
/// the owner hierarchy cannot read, counts as that index gone, so the recovery
/// code can seal the disk again.
fn a_planted_index_locks_the_seal(
    world: &World,
    tpm: &mut impl Chip,
    (made, sealed): (&Made, &[u8]),
) -> Outcome {
    let mut planted = made.index(HANDLES[0]).define();
    let attributes = planted.len().checked_sub(39).ok_or("no attributes")?;
    planted[attributes] ^= OWNER_READ | AUTH_READ;
    tpm.remove_revocation(HANDLES[0])?;
    world.run(&planted, "define")?;
    world.refused(tpm.release(sealed, PASSWORD), "locked")?;
    world.answer(Some((UNDEFINE, FAILED.to_vec())));
    world.refused(tpm.remove_revocation(HANDLES[0]), "revocation index")
}

/// `sealed`, of a header that names no revocation index.
fn without_index(sealed: &[u8]) -> Result<Vec<u8>, Failure> {
    let blob = adkos_tpm::unpin(sealed).ok_or("corrupt")?;
    let none = Bit {
        handle: 0,
        number: 0,
    };
    let format = Format::Release(none);
    Ok(adkos_tpm::pin(
        blob.profile,
        blob.object,
        blob.pinned,
        format,
    ))
}

/// The Secure Boot key signs to its auth value alone, from the TPM or from
/// the header's blob.
fn signs(world: &World, tpm: &mut impl Chip, made: &Made) -> Outcome {
    let modulus = tpm.modulus(&made.writer)?;
    let named = adkos_tpm::names_signing_key(&made.writer.name, &modulus);
    holds(named)?;
    tpm.sign(&made.writer, WRITER, &[1; 32])?;
    world.refused(tpm.sign(&made.writer, PASSWORD, &[1; 32]), "refused")
}

/// Boots other than the one a disk was sealed on open nothing.
fn another_boot_is_refused(world: &World) -> Outcome {
    let mut tpm = world.boot(&BOOT, None)?;
    let made = set_up(&mut tpm)?;
    let record = tpm.boot_record(Hash::Sha384)?;
    let loader = tpm.loader_pcr(Hash::Sha384)?;
    let recorded = adkos_tpm::recorded_manager(&record);
    same(&recorded, &Some((Hash::Sha384, &loader[..])))?;

    let staged = measured::StagedKeys {
        database: &[],
        exchange_key: &[],
    };
    world.refused(tpm.enrolled_key(&staged), "event log unproven")?;

    let mut other = BOOT;
    other[0].1 = b"another loader";
    let mut tpm = world.boot(&other, Some(FIRST))?;
    tpm.ready(&made.sealed)?;
    world.refused(tpm.release(&made.sealed, PASSWORD), "locked")?;
    holds(tpm.boot_record(Hash::Sha384)? != record)?;

    let options: &[u8] = b"an option";
    let options = [&BOOT[..], &[(adkos_tpm::OPTIONS, options)]].concat();
    let mut tpm = world.boot(&options, Some(FIRST))?;
    world.refused(tpm.ready(&made.sealed), "boot options")?;
    world.refused(tpm.release(&made.sealed, PASSWORD), "boot options")?;
    world.refused(tpm.mode(), "boot options")?;
    world.refused(tpm.sealable(None, false), "boot options")?;

    world.refused(
        world.boot(&BOOT[1..], Some(FIRST))?.sealable(None, false),
        "boot not measured",
    )?;
    world.refused(
        world.boot(&BOOT[..2], Some(FIRST))?.sealable(None, false),
        "boot not measured",
    )?;
    world.kernel.named.set(Some(Mode::NoIommu));
    world.refused(world.boot(&BOOT, None)?.mode(), "mode not measured")
}

/// A TPM that may be a chip on a bus, with no manufacturer's certificate, is
/// refused in `strict` and taken with a warning in `no-iommu`.
fn a_chip_shows_a_certificate(world: &World) -> Outcome {
    world.may_be_a_chip.set(true);
    let mut tpm = world.boot(&BOOT, None)?;
    let boot = tpm.sealable(None, false)?;
    let proved = tpm.proved_primary(boot.hash, boot.mode);
    world.refused(proved, "tpm unproven")?;
    world.told("users tpm refused chip=maybe reason=no certificate")?;

    world.kernel.named.set(Some(Mode::NoIommu));
    let mark = Mode::NoIommu.mark().ok_or("no mark")?;
    let measures = [&BOOT[..], &[(adkos_tpm::OPTIONS, mark)]].concat();
    let mut tpm = world.boot(&measures, None)?;
    same(&tpm.mode()?, &Mode::NoIommu)?;
    let made = set_up(&mut tpm)?;
    world.told("users tpm unverified chip=maybe reason=no certificate")?;

    let mut tpm = world.boot(&measures, None)?;
    let again = set_up(&mut tpm)?;
    holds(again.writer.name != made.writer.name)?;
    let read = tpm.writer_release(&made.sealed, &made.writer.name);
    world.refused(read, NOT_HELD)?;
    world.refused(
        tpm.modulus(&without_blob(&made.writer)),
        "not the release writer",
    )?;
    signs(world, &mut tpm, &again)?;

    let mut tpm = world.boot(&measures, Some(FIRST))?;
    signs(world, &mut tpm, &again)?;
    let first = tpm.modulus(&made.writer)?;
    holds(adkos_tpm::names_signing_key(&made.writer.name, &first))?;
    let failure = "users secure boot key not persistent reason=not the release writer";
    world.told(failure)?;
    same(&tpm.modulus(&made.writer)?, &first)?;
    let said = world.kernel.said.borrow();
    same(&said.iter().filter(|line| *line == failure).count(), &1)?;
    drop(said);
    released(tpm.release(&again.sealed, PASSWORD))
}

/// Past [`lockout::MAX_TRIES`] wrong auth values the TPM refuses the right one
/// too.
fn guesses_end_in_a_lockout(world: &World) -> Outcome {
    let made = set_up(&mut world.boot(&BOOT, None)?)?;
    let mut tpm = world.boot(&BOOT, Some(FIRST))?;
    for _ in 0..lockout::MAX_TRIES {
        world.refused(tpm.release(&made.sealed, WRITER), WRONG)?;
    }
    world.refused(tpm.release(&made.sealed, WRITER), WAIT)?;
    world.refused(tpm.release(&made.sealed, PASSWORD), WAIT)
}

/// The writer of `key`'s name without its blob.
fn without_blob(key: &WriterKey) -> WriterKey {
    WriterKey {
        name: key.name.clone(),
        salt: key.salt.clone(),
        blob: None,
    }
}

/// Another TPM in the machine opens nothing of the first one, and is known
/// as another one; so is the index another writer defined.
fn another_tpm_is_told_apart(world: &World) -> Outcome {
    let made = set_up(&mut world.boot(&BOOT, None)?)?;
    if let Some(live) = &mut world.tape.borrow_mut().live {
        live.replace();
    }
    let mut tpm = world.boot(&BOOT, Some(FIRST))?;
    let changed = "tpm key changed";
    world.refused(tpm.ready(&made.sealed), changed)?;
    world.refused(tpm.release(&made.sealed, PASSWORD), changed)?;
    let lockout = Secret::new(LOCKOUT);
    world.refused(tpm.set_lockout_auth(&made.sealed, &lockout), changed)?;
    world.refused(tpm.modulus(&made.writer), changed)?;
    let read = tpm.writer_release(&made.sealed, &made.writer.name);
    world.refused(read, NOT_HELD)?;
    world.refused(tpm.epoch(&made.primary), "counter replaced")?;

    let own = set_up(&mut tpm)?;
    world.refused(tpm.writer_release(&own.sealed, &made.writer.name), NOT_HELD)?;
    same(&tpm.define_counter()?, &true)?;
    same(&tpm.define_counter()?, &true)?;
    world.refused(tpm.epoch(&own.primary), "counter unreadable")?;
    world.refused(tpm.epoch(&made.primary), changed)
}

/// A TPM the loader measured to in SHA-256 alone and with no AES-256 seals
/// with those. One that did not close the seal at the cap is told, and so is
/// an index that someone else defined where the counter goes.
fn a_modest_tpm_seals_with_what_it_has(world: &World) -> Outcome {
    world.banks.set(&[Hash::Sha256]);
    let mut tpm = world.boot(&BOOT, None)?;
    world.answer(Some((TEST_PARMS, FAILED.to_vec())));
    let made = set_up(&mut tpm)?;
    world.told("users sealed bank=sha256 aes=128")?;

    let mut tpm = world.boot(&BOOT, Some(FIRST))?;
    released(tpm.release(&made.sealed, PASSWORD))?;
    world.answer(Some((PCR_EXTEND, DONE.to_vec())));
    world.refused(tpm.cap(&made.sealed, PASSWORD), "not capped")?;

    let mut foreign = adkos_tpm::define_counter();
    let attributes = foreign.len().checked_sub(8).ok_or("no attributes")?;
    foreign[attributes] ^= NO_DA;
    world.run(&foreign, "define")?;
    world.refused(tpm.define_counter(), "counter replaced")?;
    world.refused(tpm.epoch(&made.primary), "counter replaced")?;
    world.refused(tpm.advance(&made.primary), "counter replaced")
}

/// The Secure Boot key in use is the one of the event log this TPM vouches
/// for, and only under the keys that were staged.
fn the_enrolled_key_is_read_from_the_log(world: &World) -> Outcome {
    const KEY: [u8; MODULUS] = [0xab; MODULUS];
    let certificate = SecureBootKey::new(KEY).certificate(&[0x5a; MODULUS]);
    let keys = certificate_list(&certificate).ok_or("no list")?;
    let variables = secure_boot_variables(&keys);
    world.kernel.log.replace(log_of_variables(&variables));
    let secure_boot = variables
        .iter()
        .map(|data| (adkos_tpm::SECURE_BOOT, &data[..]));
    let measures: Vec<_> = [BOOT[0], BOOT[2]].into_iter().chain(secure_boot).collect();

    let mut tpm = world.boot(&measures, None)?;
    let mut staged = measured::StagedKeys {
        database: &keys,
        exchange_key: &keys,
    };
    same(&tpm.enrolled_key(&staged)?, &KEY)?;
    staged.database = &[];
    world.refused(tpm.enrolled_key(&staged), OTHER_KEYS)
}

/// Plays a `story` again from `exchanges`, with one answer `broken`.
fn play(
    story: fn(&World) -> Outcome,
    exchanges: &[Exchange],
    broken: Option<(usize, Break)>,
) -> (Outcome, World) {
    let world = World::new(Tape::new(exchanges.to_vec(), broken));
    (story(&world), world)
}

/// How a story ended once the answer to a command was broken.
struct Broken {
    command: Command,
    outcome: Outcome,
    world: World,
}

impl Broken {
    /// The first command after the broken answer.
    fn next(&self) -> Option<Command> {
        self.world.tape.borrow().after.as_ref()?.first().copied()
    }

    /// Whether the TPM was asked for more after the broken answer, or the
    /// story ended as if it was whole.
    fn went_on(&self) -> bool {
        self.outcome.is_ok() || self.world.tape.borrow().after != Some(Vec::new())
    }
}

/// Breaks in turn, as `how` does, each answer of the stories that
/// `picked` picks: however a story ends, all it had loaded is flushed.
fn break_each(how: Break, picked: fn(&[u8], &[u8]) -> bool) -> Vec<Broken> {
    let mut all = Vec::new();
    for (name, story, tape) in STORIES {
        let exchanges = read(tape);
        for (at, (command, answer)) in exchanges.iter().enumerate() {
            if !picked(command, answer) {
                continue;
            }
            let (outcome, world) = play(story, &exchanges, Some((at, how)));
            assert_eq!(world.off(), Ok(()), "{name} {at} {how:?}");
            all.push(Broken {
                command: told_apart(command),
                outcome,
                world,
            });
        }
    }
    all
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn every_story_ends_as_it_did_on_a_tpm() {
    STORIES.into_iter().for_each(ends_as_recorded);
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn the_tpm_takes_max_tries_wrong_secrets_and_no_more() {
    ends_as_recorded(GUESSES);
}

fn ends_as_recorded((name, story, tape): Recorded) {
    let (outcome, world) = play(story, &read(tape), None);
    assert_eq!(outcome, Ok(()), "{name}");
    assert!(world.tape.borrow().ended());
    assert_eq!(world.off(), Ok(()), "{name}");
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn an_answer_with_another_hmac_ends_what_asked_for_it() {
    let ends = break_each(Break::Forged, authenticated);
    assert!(!ends.is_empty());
    for end in ends {
        assert!(!end.went_on(), "{:x?} {:?}", end.command, end.outcome);
        if end.command.0 == UNSEAL {
            assert_ne!(end.outcome, Err(WRONG), "no secret was tried");
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn a_command_with_no_answer_ends_all_but_what_can_do_without() {
    let ends = break_each(Break::Gone, |command, _| !flushes(command));
    assert_eq!(outlived(&ends), DISPENSABLE.into());
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn a_command_that_fails_ends_all_but_what_can_do_without() {
    let ends = break_each(Break::Failed, |command, _| !flushes(command));
    let more = [CREATE_ENDORSEMENT_KEY, FIND_CERTIFICATE, TEST_AES_256];
    let expected = DISPENSABLE.into_iter().chain(more).collect();
    assert_eq!(outlived(&ends), expected);
    let after = |command| ends.iter().filter(move |end| end.command == command);
    assert!(after(READ_RELEASE).all(|end| end.outcome != Err(NOT_HELD)));
    assert!(after(EVICT_WRITER).all(|end| end.next() != Some(PERSIST_WRITER)));
    for (command, told) in [
        (PERSIST_WRITER, "users secure boot key not persistent"),
        (EVICT_WRITER, "users secure boot key not persistent"),
        (LIMIT_TRIES, "users lockout open"),
    ] {
        assert!(
            after(command).all(|end| end.world.told(told) == Ok(())),
            "{told}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn an_answer_cut_after_its_handle_ends_what_reads_the_rest() {
    let ends = break_each(Break::Cut, |command, answer| {
        loads(command) && adkos_tpm::done(answer).is_ok()
    });
    let unread = [
        CREATE_ENDORSEMENT_KEY,
        (LOAD, FIRST_LOADED),
        LOAD_CERTIFIER,
        START_ENDORSEMENT_SESSION,
    ];
    assert_eq!(outlived(&ends), unread.into());
    for end in ends {
        if end.command == CREATE_ENDORSEMENT_KEY {
            assert_eq!(end.world.told("reason=no endorsement key"), Ok(()));
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn a_session_with_an_empty_nonce_is_not_used() {
    let ends = break_each(Break::NoNonce, |command, answer| {
        let command = told_apart(command);
        command.0 == START_ENDORSEMENT_SESSION.0
            && command != START_ENDORSEMENT_SESSION
            && adkos_tpm::done(answer).is_ok()
    });
    assert!(!ends.is_empty());
    for end in ends {
        assert!(!end.went_on(), "{:x?} {:?}", end.command, end.outcome);
    }
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn a_tpm_that_does_not_certify_the_primary_is_not_genuine() {
    let certifies: fn(&[u8], &[u8]) -> bool =
        |command, _| told_apart(command).0 == CERTIFY_CREATION;
    let imports: fn(&[u8], &[u8]) -> bool = |command, _| told_apart(command).0 == IMPORT;
    for (how, picked) in [
        (Break::OtherStatement, certifies),
        (Break::Failed, certifies),
        (Break::Failed, imports),
    ] {
        let ends = break_each(how, picked);
        assert!(!ends.is_empty());
        for end in ends {
            assert_eq!(end.outcome, Err("tpm not genuine"));
            assert!(!end.went_on());
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn only_the_key_is_waited_for_longer() {
    let (_, story, tape) = STORIES[0];
    let (_, world) = play(story, &read(tape), None);
    let patient = &world.tape.borrow().patient;
    assert_eq!(patient[..], [(CREATE, writer::KEY_PATIENCE)]);
}

/// The commands some story went on after.
fn outlived(ends: &[Broken]) -> BTreeSet<Command> {
    let outlived = ends.iter().filter(|end| end.went_on());
    outlived.map(|end| end.command).collect()
}

/// Records every tape again from swtpm. The commands on them change with the
/// code that sends them and the stories.
#[test]
#[ignore = "needs swtpm, and writes the tapes"]
fn record() {
    extern crate std;
    let tapes = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tpm_chip/tests");
    for (name, story, _) in STORIES.into_iter().chain([GUESSES]) {
        let world = World::new(Tape::record(Swtpm::new()));
        assert_eq!(story(&world), Ok(()), "{name}");
        let text = world.tape.borrow().text();
        std::fs::write(tapes.join(name).with_extension("tape"), text).unwrap();
    }
}
