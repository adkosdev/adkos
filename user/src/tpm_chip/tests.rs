use core::cell::{Cell, RefCell};

use adkos_tpm::Requirement;
use adkos_vault::account::{WAIT, WRONG};
use adkos_vault::header::SECRET;

use super::*;
use crate::refusal::NOT_HELD;
use crate::tests::machine::Kernel;

mod live;
mod tape;

use live::Swtpm;
use tape::{Break, Tape, authenticated, flushes};

type Tpm<'t> = TpmChip<&'t RefCell<Tape>, &'t Kernel>;
type Outcome = Result<(), Failure>;
/// The name of a tape, the story on it and the tape.
type Recorded = (&'static str, fn(&World) -> Outcome, &'static str);

const STORIES: [Recorded; 4] = [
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
];

/// A long story, played whole but not broken answer by answer.
const GUESSES: Recorded = (
    "guesses",
    guesses_end_in_a_lockout,
    include_str!("tests/guesses.tape"),
);

const MACHINE: [u8; SECRET] = [0x5a; SECRET];
const PASSWORD: &[u8; SECRET] = &[7; SECRET];
const WRITER: &[u8; SECRET] = &[8; SECRET];
const LOCKOUT: [u8; SECRET] = [9; SECRET];
const FIRST: (u64, u64) = (3, 5);
const RAISED: (u64, u64) = (4, 5);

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
}

impl World {
    fn new(tape: Tape) -> Self {
        Self {
            tape: RefCell::new(tape),
            kernel: Kernel::default(),
            may_be_a_chip: Cell::new(false),
        }
    }

    /// Powers the machine off and on: the firmware and the loader measure
    /// `measures`, and the loader the `release` index too.
    fn boot(
        &self,
        measures: Measures<'_>,
        release: Option<(u64, u64)>,
    ) -> Result<Tpm<'_>, Failure> {
        self.off()?;
        if let Some(live) = &mut self.tape.borrow_mut().live {
            live.restart();
        }
        let mut tpm = TpmChip::new(&self.tape, &self.kernel, self.may_be_a_chip.get());
        tpm.startup()?;
        tpm.startup()?;
        for (pcr, event) in measures {
            measure(&mut tpm, *pcr, event)?;
        }
        if let Some((keys, floor)) = release {
            let event = [keys.to_be_bytes(), floor.to_be_bytes()].concat();
            measure(&mut tpm, adkos_tpm::RELEASE_PCR, &event)?;
        }
        Ok(tpm)
    }

    /// Nothing is left loaded in the TPM.
    fn off(&self) -> Outcome {
        same(&self.tape.borrow().loaded.len(), &0)
    }

    fn told(&self, text: &str) -> Outcome {
        let said = self.kernel.said.borrow();
        holds(said.iter().any(|line| line.contains(text)))
    }
}

fn measure(tpm: &mut Tpm<'_>, pcr: u32, event: &[u8]) -> Outcome {
    let mut command = adkos_tpm::extend(&[Hash::Sha256, Hash::Sha384], event);
    command[10..14].copy_from_slice(&pcr.to_be_bytes());
    adkos_tpm::done(&tpm.call(&command)?).map_err(|_| "extend")
}

/// That `found` is what a story expects; on a broken tape it ends there.
fn holds(found: bool) -> Outcome {
    found.then_some(()).ok_or("not as expected")
}

fn same<T: PartialEq>(found: &T, expected: &T) -> Outcome {
    holds(found == expected)
}

/// That `result` is refused for `failure`.
fn refused<T>(result: Result<T, Failure>, failure: Failure) -> Outcome {
    same(&result.err(), &Some(failure))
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
        let writer = &self.writer.name;
        Requirement { writer, values }
    }
}

/// Seals the machine secret on `tpm` for the first time, as a setup does.
fn set_up(tpm: &mut Tpm<'_>) -> Result<Made, Failure> {
    let boot = tpm.sealable()?;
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
    refused(tpm.release(&made.sealed, &LOCKOUT), WRONG)?;
    released(tpm.release(&made.sealed, PASSWORD))?;
    signs(&mut tpm, &made)?;
    let held = tpm.writer_release(&made.sealed, &made.writer.name)?;
    same(&held, &FIRST)?;
    let boot = tpm.sealable()?;
    let secret = (&Secret::new(MACHINE), &PASSWORD[..]);
    let either = tpm.seal(secret, &boot, made.at(FIRST), Some(RAISED), &made.primary)?;
    same(&either.branches.len(), &2)?;
    released(tpm.release(&either.blob, PASSWORD))?;
    tpm.raise_release(&made.writer, WRITER, RAISED)?;
    let held = tpm.writer_release(&made.sealed, &made.writer.name)?;
    same(&held, &RAISED)?;
    tpm.cap(&either.blob, PASSWORD)?;
    refused(tpm.release(&either.blob, PASSWORD), "locked")?;
    refused(tpm.sealable(), "pcr 15 in use")?;
    same(&tpm.define_counter()?, &false)?;
    same(&tpm.epoch(&made.primary)?, &counted)?;
    let next = counted.checked_add(1);
    same(&Some(tpm.advance(&made.primary)?), &next)?;

    let mut tpm = world.boot(&BOOT, Some(RAISED))?;
    refused(tpm.release(&made.sealed, PASSWORD), "locked")?;
    released(tpm.release(&either.blob, PASSWORD))
}

/// The Secure Boot key signs to its auth value alone, from the TPM or from
/// the header's blob.
fn signs(tpm: &mut Tpm<'_>, made: &Made) -> Outcome {
    let modulus = tpm.modulus(&made.writer)?;
    let named = adkos_tpm::names_signing_key(&made.writer.name, &modulus);
    holds(named)?;
    tpm.sign(&made.writer, WRITER, &[1; 32])?;
    refused(tpm.sign(&made.writer, PASSWORD, &[1; 32]), "refused")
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
    refused(tpm.enrolled_key(&staged), "event log unproven")?;

    let mut other = BOOT;
    other[0].1 = b"another loader";
    let mut tpm = world.boot(&other, Some(FIRST))?;
    tpm.ready(&made.sealed)?;
    refused(tpm.release(&made.sealed, PASSWORD), "locked")?;
    holds(tpm.boot_record(Hash::Sha384)? != record)?;

    let options: &[u8] = b"an option";
    let options = [&BOOT[..], &[(adkos_tpm::OPTIONS, options)]].concat();
    let mut tpm = world.boot(&options, Some(FIRST))?;
    refused(tpm.ready(&made.sealed), "boot options")?;
    refused(tpm.release(&made.sealed, PASSWORD), "boot options")?;
    refused(tpm.mode(), "boot options")?;
    refused(tpm.sealable(), "boot options")?;

    refused(
        world.boot(&BOOT[1..], Some(FIRST))?.sealable(),
        "boot not measured",
    )?;
    world.kernel.named.set(Some(Mode::NoIommu));
    refused(world.boot(&BOOT, None)?.mode(), "mode not measured")
}

/// A TPM that may be a chip on a bus, with no manufacturer's certificate, is
/// refused in `strict` and taken with a warning in `no-iommu`.
fn a_chip_shows_a_certificate(world: &World) -> Outcome {
    world.may_be_a_chip.set(true);
    let mut tpm = world.boot(&BOOT, None)?;
    let boot = tpm.sealable()?;
    let proved = tpm.proved_primary(boot.hash, boot.mode);
    refused(proved, "tpm unproven")?;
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
    refused(read, NOT_HELD)?;
    refused(
        tpm.modulus(&without_blob(&made.writer)),
        "not the release writer",
    )?;
    signs(&mut tpm, &again)?;

    let mut tpm = world.boot(&measures, Some(FIRST))?;
    signs(&mut tpm, &again)?;
    let first = tpm.modulus(&made.writer)?;
    holds(adkos_tpm::names_signing_key(&made.writer.name, &first))?;
    world.told("users secure boot key not persistent reason=not the release writer")?;
    released(tpm.release(&again.sealed, PASSWORD))
}

/// Past [`lockout::MAX_TRIES`] wrong auth values the TPM refuses the right one
/// too.
fn guesses_end_in_a_lockout(world: &World) -> Outcome {
    let made = set_up(&mut world.boot(&BOOT, None)?)?;
    let mut tpm = world.boot(&BOOT, Some(FIRST))?;
    for _ in 0..lockout::MAX_TRIES {
        refused(tpm.release(&made.sealed, WRITER), WRONG)?;
    }
    refused(tpm.release(&made.sealed, WRITER), WAIT)?;
    refused(tpm.release(&made.sealed, PASSWORD), WAIT)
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
    refused(tpm.ready(&made.sealed), changed)?;
    refused(tpm.release(&made.sealed, PASSWORD), changed)?;
    let lockout = Secret::new(LOCKOUT);
    refused(tpm.set_lockout_auth(&made.sealed, &lockout), changed)?;
    refused(tpm.modulus(&made.writer), changed)?;
    let read = tpm.writer_release(&made.sealed, &made.writer.name);
    refused(read, NOT_HELD)?;
    refused(tpm.epoch(&made.primary), "counter replaced")?;

    let own = set_up(&mut tpm)?;
    refused(tpm.writer_release(&own.sealed, &made.writer.name), NOT_HELD)?;
    same(&tpm.define_counter()?, &true)?;
    same(&tpm.define_counter()?, &true)?;
    refused(tpm.epoch(&own.primary), "counter unreadable")?;
    refused(tpm.epoch(&made.primary), changed)
}

/// Plays a `story` again, with one answer `broken`.
fn play((_, story, tape): Recorded, broken: Option<(usize, Break)>) -> (Outcome, World) {
    let world = World::new(Tape::read(tape, broken));
    (story(&world), world)
}

/// Breaks in turn, as `how` says, each answer of `story` that `picked` picks,
/// and answers how it ended each time: whatever goes wrong, all it had loaded
/// is flushed.
fn break_each(story: Recorded, how: Break, picked: fn(&[u8], &[u8]) -> bool) -> Vec<Outcome> {
    let exchanges = Tape::read(story.2, None).exchanges;
    let chosen = |(at, (command, answer)): (usize, &(Vec<u8>, Vec<u8>))| {
        picked(command, answer).then_some(at)
    };
    exchanges
        .iter()
        .enumerate()
        .filter_map(chosen)
        .map(|at| {
            let (outcome, world) = play(story, Some((at, how)));
            assert_eq!(world.off(), Ok(()), "{} {at} {how:?}", story.0);
            outcome
        })
        .collect()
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

fn ends_as_recorded(story: Recorded) {
    let (outcome, world) = play(story, None);
    assert_eq!(outcome, Ok(()), "{}", story.0);
    assert!(world.tape.borrow().ended());
    assert_eq!(world.off(), Ok(()), "{}", story.0);
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn an_answer_with_another_hmac_ends_every_story() {
    for story in STORIES {
        let ends = break_each(story, Break::Forged, authenticated);
        assert!(!ends.is_empty());
        assert!(ends.iter().all(Result::is_err), "{}: {ends:?}", story.0);
    }
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn a_tpm_that_fails_a_command_is_left_with_nothing_loaded() {
    for story in STORIES {
        break_each(story, Break::Failed, |command, _| !flushes(command));
    }
}

#[test]
#[cfg_attr(miri, ignore = "the elliptic curve takes too long")]
fn a_tpm_that_answers_nothing_once_is_left_with_nothing_loaded() {
    for story in STORIES {
        break_each(story, Break::Gone, |command, _| !flushes(command));
    }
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
