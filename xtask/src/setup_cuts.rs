//! Power cuts while a disk is sealed to the TPM: in its first setup, in the
//! boot that follows, when it is sealed again to a new TPM, when its password
//! is changed and when a newer release raises the TPM's release index. And
//! while another account is made, claimed and removed on that disk.
//!
//! The disk records every write and flush ([`crate::recorded_disk`]), and
//! each state the TPM stores is kept with how far the disk was then, so the
//! two can be put back together as a cut at that moment leaves them. The disk
//! of a cut at every flush is opened here with the recovery code the person
//! typed back. The machine then boots from the moments where a cut could
//! leave the TPM and the disk apart: a disk whose setup did not finish asks
//! for it again, and any other opens with the password or the code.

use std::fs;
use std::mem;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use adkos_fs::v7::memory::Memory;
use adkos_vault::disk_secret::parse_code;
use adkos_vault::header::disk::{self, Held};
use adkos_vault::{Key, Secret};

use crate::Result;
use crate::build;
use crate::flush_cuts::{copies, mounted};
use crate::qemu::{self, DISK_PASSWORD, Machine, Session};
use crate::recorded_disk::{Cut, Landing, Record, RecordedDisk};
use crate::scenarios::{
    self, LOCKED_PROMPT, NEW_DISK_PROMPT, RECOVERY_CODE, RESEAL_PROMPT, SHELL_READY,
};
use crate::slots;

/// The password of the disk once it is sealed again.
const NEW_PASSWORD: &str = "kestrel42xylem";
/// The file swtpm replaces with each state of the TPM that outlives a power
/// loss.
const STATE_FILE: &str = "tpm2-00.permall";
/// How often that file is read: a command that changes it takes longer.
const LOOK: Duration = Duration::from_micros(500);
/// How many ways the cached writes of each cut are drawn to land.
const DRAWN: u64 = 10;
/// What `users` writes last on a boot with Secure Boot off.
const STAGED: &str = "adkos: process 18 says users secure boot staged generation=";
/// What `users` writes once the TPM gives it what opens the accounts.
const SECURE_BOOT_KEY: &str = "adkos: process 18 says users secure boot key";
/// What `users` writes once the counter has moved past the disk's new password.
const ANCHORED: &str = "adkos: process 18 says users anchored the disk epoch=";
/// What `users` writes once the TPM holds the index of the release [`NEWER`].
const RAISED: &str = "adkos: process 18 says users release raised keys=1 floor=2";
/// The version and the security floor of a release newer than the one that
/// made the disk.
const NEWER: (u64, u64) = (2, 2);
/// Bob's own password.
const BOB_PASSWORD: &str = "bobpass1";
/// Every scenario here starts from a machine with a TPM.
const NO_TPM: &str = "swtpm or swtpm_setup is not installed";

/// A state the TPM stored, and how many writes and flushes the disk had
/// finished when it was first and last seen.
struct State {
    first: usize,
    last: usize,
    bytes: Vec<u8>,
}

type States = Vec<State>;

/// The states the TPM stored while a machine runs.
struct Watch {
    states: Arc<Mutex<States>>,
    is_over: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Watch {
    fn start(state: PathBuf, finished: impl Fn() -> usize + Send + 'static) -> Self {
        let states = Arc::<Mutex<States>>::default();
        let is_over = Arc::new(AtomicBool::new(false));
        let (kept, over) = (Arc::clone(&states), Arc::clone(&is_over));
        let worker = thread::spawn(move || {
            while !over.load(Ordering::Acquire) {
                let at = finished();
                let now = fs::read(&state).unwrap_or_default();
                if finished() != at {
                    continue;
                }
                let mut kept = lock(&kept);
                match kept.last_mut() {
                    Some(state) if state.bytes == now => state.last = at,
                    _ if now.is_empty() => {}
                    _ => kept.push(State {
                        first: at,
                        last: at,
                        bytes: now,
                    }),
                }
                drop(kept);
                thread::sleep(LOOK);
            }
        });
        Self {
            states,
            is_over,
            worker: Some(worker),
        }
    }

    fn end(self) -> States {
        let states = Arc::clone(&self.states);
        drop(self);
        mem::take(&mut lock(&states))
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.is_over.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn lock(states: &Mutex<States>) -> MutexGuard<'_, States> {
    states.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A moment of a run: how many writes and flushes the disk had finished and
/// which of its states the TPM had stored.
#[derive(Debug, Clone, Copy)]
struct Moment {
    after: usize,
    state: usize,
    /// What draws how the cached writes land.
    landing: u64,
}

impl Moment {
    const fn new(after: usize, state: usize) -> Self {
        Self {
            after,
            state,
            landing: after as u64,
        }
    }
}

/// A boot whose disk and TPM were recorded.
struct Run {
    record: Record,
    /// The states of the TPM from where the answers begin.
    states: States,
    /// How far the disk was then.
    from: usize,
    /// How far it was once the machine had said that the answers were done.
    told: usize,
    /// Where the volume starts on the disk.
    volume: usize,
}

/// Boots `machine` from the disk `first` until `begins` returns, and records
/// what `answers` does from there until the disk is open and `last` is shown.
fn recorded<T>(
    machine: &Machine,
    first: Vec<u8>,
    begins: impl FnOnce(&mut Session) -> Result,
    answers: impl FnOnce(&mut Session, &RecordedDisk) -> Result<T>,
    last: &str,
) -> Result<(Run, T)> {
    fs::write(machine.disk(), &first)?;
    let sector = slots::header_sector(&machine.disk(), 0)?;
    let volume = usize::try_from(sector)? * adkos_gpt::BLOCK;
    let disk = RecordedDisk::serve(qemu::socket(machine.esp(), "disk")?, first)?;
    let watch = Watch::start(machine.tpm_state().join(STATE_FILE), disk.counter());
    let mut session = machine.clone().served_disk(disk.socket()).boot()?;
    begins(&mut session)?;
    let from = disk.finished();
    let before = lock(&watch.states).len().saturating_sub(1);
    let answered = answers(&mut session, &disk)?;
    let told = disk.finished();
    session.sees(SHELL_READY)?;
    session.sees(last)?;
    drop(session);
    let mut states = watch.end();
    states.drain(..before);
    let record = disk.into_record();
    if let Some(state) = states.last_mut() {
        state.last = record.len();
    }
    let run = Run {
        record,
        states,
        from,
        told,
        volume,
    };
    Ok((run, answered))
}

impl Run {
    /// Every moment a cut is told apart by, in order: when each state of the
    /// TPM was first and last seen, and each flush of the disk in between.
    fn moments(&self) -> Vec<Moment> {
        let mut moments = Vec::new();
        for (number, state) in self.states.iter().enumerate() {
            let first = self.from.max(state.first);
            let mut places = self.record.flushes();
            places.retain(|&at| at > first && at < state.last);
            places.insert(0, first);
            if state.last > first {
                places.push(state.last);
            }
            moments.extend(places.iter().map(|&after| Moment::new(after, number)));
        }
        moments
    }

    /// The end of the run, with all it wrote.
    fn end(&self) -> Moment {
        Moment::new(self.record.len(), self.states.len().saturating_sub(1))
    }

    /// The disk that a cut at `moment` leaves, its cached writes torn.
    fn torn(&self, moment: Moment) -> Vec<u8> {
        self.record.after(Cut {
            after: moment.after,
            lies: 0,
            landing: Landing::Drawn(moment.landing),
        })
    }

    /// The disk at the end of the run.
    fn last_disk(&self) -> Vec<u8> {
        self.record.after(Cut {
            after: self.record.len(),
            lies: 0,
            landing: Landing::All,
        })
    }

    /// The last moment before `is_past` holds and the first one it holds at.
    fn around(&self, is_past: impl Fn(Moment) -> Result<bool>) -> Result<[Moment; 2]> {
        let mut before = None;
        for moment in self.moments() {
            match before {
                Some(before) if is_past(moment)? => return Ok([before, moment]),
                _ => before = Some(moment),
            }
        }
        Err("the run never got there".into())
    }

    /// The moments around the first that leaves a header of a generation
    /// later than where the answers began, read with the recovery `code`.
    fn around_the_header(&self, code: &str) -> Result<[Moment; 2]> {
        let first = self.first_generation(code)?;
        self.around(|moment| Ok(self.generation(&self.torn(moment), code)? > first))
    }

    /// The generation of the header where the answers began.
    fn first_generation(&self, code: &str) -> Result<u64> {
        let first = Cut {
            after: self.from,
            lies: 0,
            landing: Landing::None,
        };
        self.generation(&self.record.after(first), code)
    }

    /// The moments around the last change of the TPM.
    fn around_the_tpm(&self) -> Result<[Moment; 2]> {
        let last = self.end().state;
        self.around(|moment| Ok(moment.state == last))
    }

    /// The `first` moment, and the start of each later state of the TPM.
    fn each_state_from(&self, first: Moment) -> Vec<Moment> {
        let mut starts = vec![first];
        for moment in self.moments() {
            if starts.last().is_some_and(|last| moment.state > last.state) {
                starts.push(moment);
            }
        }
        starts
    }

    /// The generation of the header on `disk`, 0 while it waits for its setup.
    fn generation(&self, disk: &[u8], code: &str) -> Result<u64> {
        let volume = &disk[self.volume..];
        if waits_for_its_setup(volume)? {
            return Ok(0);
        }
        let key = recovered(volume, code)?;
        let copies = copies(volume)?;
        let proved = copies
            .prove(key.expose())
            .ok_or("the header is not proved")?;
        Ok(proved.header().generation())
    }

    /// Leaves `machine` as a cut at `moment` does, and boots it.
    fn boot_from(&self, machine: &Machine, moment: Moment) -> Result<Session> {
        fs::write(machine.disk(), self.torn(moment))?;
        let state = machine.tpm_state();
        fs::remove_dir_all(&state)?;
        fs::create_dir(&state)?;
        fs::write(state.join(STATE_FILE), &self.states[moment.state].bytes)?;
        machine.clone().boot()
    }
}

/// A volume in memory, as `files` reads its headers.
struct Bytes<'a>(&'a [u8]);

impl disk::Disk for Bytes<'_> {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool {
        let held = usize::try_from(offset)
            .ok()
            .and_then(|start| self.0.get(start..start.checked_add(data.len())?));
        held.is_some_and(|held| {
            data.copy_from_slice(held);
            true
        })
    }

    fn write(&mut self, _offset: u64, _data: &[u8]) -> bool {
        false
    }

    fn flush(&mut self) -> bool {
        false
    }
}

/// The key of the `volume`, from its recovery `code`.
fn recovered(volume: &[u8], code: &str) -> Result<Secret<Key>> {
    let code = parse_code(code.as_bytes()).ok_or("the code shown is not one")?;
    let key = copies(volume)?.claims().recover(code.expose());
    key.ok_or_else(|| "the recovery code is refused".into())
}

/// Whether `files` asks for a first setup of the `volume`.
fn waits_for_its_setup(volume: &[u8]) -> Result<bool> {
    let held = disk::find(&mut Bytes(volume)).ok_or("the header is not read")?;
    Ok(held == Held::Scratch || held.is_unfinished(volume.len() as u64))
}

/// The first setup of a new disk, and the recovery code it showed. Nothing
/// may reach the disk before that code is typed back.
fn set_up(machine: &Machine) -> Result<(Run, String)> {
    let scratch = fs::read(qemu::scratch_disk(machine.esp(), true)?)?;
    let begins = |session: &mut Session| session.expect(NEW_DISK_PROMPT).map(drop);
    let answers = |session: &mut Session, disk: &RecordedDisk| {
        let before = disk.finished();
        session.type_serial(&format!("ana\r{DISK_PASSWORD}\r{DISK_PASSWORD}\r"))?;
        let code = scenarios::shown_code(session, RECOVERY_CODE, 79)?;
        thread::sleep(Duration::from_millis(500));
        if disk.finished() != before {
            return Err("the disk was written before the code was typed back".into());
        }
        scenarios::types_the_end_back(session, &code)?;
        session.expect("adkos: process 9 says created ana")?;
        Ok(code)
    };
    recorded(machine, scratch, begins, answers, STAGED)
}

/// Sees the disk open, with its accounts.
fn is_open(session: &mut Session) -> Result {
    session.expect("adkos: process 9 says disk open")?;
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    session.sees(SHELL_READY)?;
    session.reject("panic")
}

/// Unlocks ana, or makes her account when the cut came before it was whole.
fn has_or_takes_the_first_user(session: &mut Session) -> Result {
    session.type_serial(&format!("unlock user ana\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says password for ana:")?;
    let answer = session.expect(scenarios::SHELL_SAYS)?;
    if answer.ends_with("unlocked ana") {
        return Ok(());
    }
    session.type_serial(&format!("new user ana\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says created ana")?;
    Ok(())
}

/// Which boot a cut comes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Setup,
    /// The one after the setup, opened with the password.
    Boot,
    /// The one that seals the disk to a new TPM.
    Seal,
    /// The one that changes the disk password, from when the disk is open.
    Renew,
    /// The one where a newer release raises the TPM's release index.
    Raise,
    /// The one that makes bob's account, claims it and removes it, from when
    /// the disk is open.
    Accounts,
}

impl Stage {
    /// Whether the person was told that something is done which only the header
    /// holds: that the disk is set up, sealed again or has a new password.
    fn makes_a_header(self) -> bool {
        matches!(self, Self::Setup | Self::Seal | Self::Renew)
    }

    /// Whether it begins once the disk is open.
    fn needs_an_open_disk(self) -> bool {
        matches!(self, Self::Renew | Self::Accounts)
    }
}

/// The recorded boot of a stage and what the person had written down.
struct Recorded {
    machine: Machine,
    stage: Stage,
    run: Run,
    code: String,
    /// Of the stage that makes his account.
    bob: Option<Bob>,
}

/// What the person was told of bob's account, and how many writes and flushes
/// the disk had finished then.
struct Bob {
    /// The code of his first unlock.
    first: String,
    made: usize,
    claimed: usize,
    removed: usize,
}

/// Makes bob's account, unlocks it for the first time and removes it.
fn makes_and_removes_bob(session: &mut Session, disk: &RecordedDisk) -> Result<Bob> {
    let first = makes_bob(session)?;
    let made = disk.finished();
    claims_bob(session, &first)?;
    let claimed = disk.finished();
    removes_bob(session, BOB_PASSWORD)?;
    Ok(Bob {
        first,
        made,
        claimed,
        removed: disk.finished(),
    })
}

/// Makes bob's account, and returns the code of his first unlock.
fn makes_bob(session: &mut Session) -> Result<String> {
    session.type_serial(&format!("new user bob\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says created bob")?;
    scenarios::shown_code(session, "adkos: process 9 says first unlock code ", 49)
}

/// The line that lists bob's account, empty when it is not there.
fn bob_listed(session: &mut Session) -> Result<String> {
    session.type_serial("ls user --json\r")?;
    session.expect("adkos: process 9 says [")?;
    session.expect("adkos: process 9 says ]")?;
    let listed = session.saw("adkos: process 9 says {\"name\":\"bob\",");
    Ok(listed.cloned().unwrap_or_default())
}

/// Bob's first unlock, with his own password.
fn claims_bob(session: &mut Session, first: &str) -> Result {
    session.type_serial(&format!(
        "unlock user bob\r{first}\r{BOB_PASSWORD}\r{BOB_PASSWORD}\r"
    ))?;
    session.expect("adkos: process 9 says unlocked bob")?;
    session.expect("adkos: process 9 says recovery key ")?;
    Ok(())
}

/// Bob's account has a recovery key: a `wrong` one is refused as such.
fn has_a_recovery_key(session: &mut Session, wrong: &str) -> Result {
    session.type_serial(&format!(
        "unlock user bob recovery\r{wrong}\r{BOB_PASSWORD}\r{BOB_PASSWORD}\r"
    ))?;
    session.expect("adkos: process 9 says error: wrong password")?;
    Ok(())
}

/// Removes bob's account with `secret`.
fn removes_bob(session: &mut Session, secret: &str) -> Result {
    session.type_serial("rm user bob\r")?;
    session.expect("adkos: process 9 says removing bob cannot be undone")?;
    session.type_serial(&format!("bob\r{secret}\r"))?;
    session.expect("adkos: process 9 says removed bob")?;
    Ok(())
}

/// The `disk` of `machine` with the release [`NEWER`] in its first slot.
fn with_a_newer_release(machine: &Machine, disk: &[u8]) -> Result<Vec<u8>> {
    let (esp, path) = (machine.esp(), machine.disk());
    build::sign_release(esp, &build::signing_seed()?, NEWER)?;
    fs::write(&path, disk)?;
    slots::write_slots(&path, &[(&slots::image(esp)?, scenarios::slot(1, 0, true))])?;
    Ok(fs::read(path)?)
}

/// Seals the locked disk of a machine with a new TPM to it.
fn seals(session: &mut Session, code: &str) -> Result {
    session.type_serial(&format!("{DISK_PASSWORD}\r"))?;
    session.expect(RESEAL_PROMPT)?;
    session.type_serial(&format!("{code}\r{NEW_PASSWORD}\r{NEW_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says disk open and sealed again")?;
    Ok(())
}

/// Changes the password of the open disk.
fn renews(session: &mut Session) -> Result {
    session.type_serial(&format!(
        "set disk password\r{DISK_PASSWORD}\r{NEW_PASSWORD}\r{NEW_PASSWORD}\r"
    ))?;
    session.expect("adkos: process 9 says disk password changed: ")?;
    session.reject(NEW_PASSWORD)
}

impl Recorded {
    fn setup(machine: &Machine) -> Result<Self> {
        let (run, code) = set_up(machine)?;
        let setup = Self {
            machine: machine.clone(),
            stage: Stage::Setup,
            run,
            code,
            bob: None,
        };
        setup.opens_with_the_code()?;
        Ok(setup)
    }

    /// The next boot of the disk this one leaves, with its TPM or a new one.
    fn then(&self, stage: Stage) -> Result<Self> {
        let disk = self.run.last_disk();
        let machine = &self.machine;
        if stage == Stage::Seal {
            fs::remove_dir_all(machine.tpm_state())?;
        }
        let disk = if stage == Stage::Raise {
            with_a_newer_release(machine, &disk)?
        } else {
            disk
        };
        let begins = |session: &mut Session| {
            session.expect(LOCKED_PROMPT)?;
            if !stage.needs_an_open_disk() {
                return Ok(());
            }
            session.type_serial(&format!("{DISK_PASSWORD}\r"))?;
            session.expect(SHELL_READY)?;
            session.sees(STAGED).map(drop)
        };
        let answers = |session: &mut Session, disk: &RecordedDisk| {
            match stage {
                Stage::Seal => seals(session, &self.code)?,
                Stage::Renew => renews(session)?,
                Stage::Accounts => return makes_and_removes_bob(session, disk).map(Some),
                Stage::Setup | Stage::Boot | Stage::Raise => {
                    session.type_serial(&format!("{DISK_PASSWORD}\r"))?;
                }
            }
            Ok(None)
        };
        let last = match stage {
            Stage::Renew => ANCHORED,
            Stage::Raise => RAISED,
            _ => STAGED,
        };
        let (run, bob) = recorded(machine, disk, begins, answers, last)?;
        let next = Self {
            machine: machine.clone(),
            stage,
            run,
            code: self.code.clone(),
            bob,
        };
        next.opens_with_the_code()?;
        Ok(next)
    }

    /// Whether `disk`, which a cut after `after` writes and flushes left, holds
    /// the header its stage makes; it must once the person was told so.
    fn is_done(&self, disk: &[u8], after: usize) -> Result<bool> {
        let first = self.run.first_generation(&self.code)?;
        let is_done = self.run.generation(disk, &self.code)? > first;
        if self.stage.makes_a_header() && !is_done && after >= self.run.told {
            return Err("the header the person was told of is lost".into());
        }
        Ok(is_done)
    }

    /// Checks the disks that cuts at every flush leave: each waits for its
    /// setup, before the person was told it is done, or opens and mounts with
    /// the recovery code.
    fn opens_with_the_code(&self) -> Result {
        let (stage, run) = (self.stage, &self.run);
        let mut places = run.record.flushes();
        places.retain(|&after| after >= run.from);
        places.extend([run.told, run.record.len()]);
        let mut waiting = 0;
        for &after in &places {
            let drawn = (0..DRAWN).map(|draw| Landing::Drawn(after as u64 * DRAWN + draw));
            for landing in [Landing::None, Landing::All].into_iter().chain(drawn) {
                let cut = Cut {
                    after,
                    lies: 0,
                    landing,
                };
                let disk = run.record.after(cut);
                let volume = &disk[run.volume..];
                self.is_done(&disk, after)
                    .and_then(|_| {
                        if waits_for_its_setup(volume)? {
                            waiting += 1;
                            return Ok(());
                        }
                        let key = recovered(volume, &self.code)?;
                        mounted(volume, key.expose(), &mut Memory::new(0)).map(drop)
                    })
                    .map_err(|error| format!("{stage:?}: {cut:?}: {error}"))?;
            }
        }
        println!(
            "power cuts, {stage:?}: {} at {} places, {waiting} ask for the setup again, {} states of the tpm",
            places.len() * (2 + usize::try_from(DRAWN)?),
            places.len(),
            run.states.len()
        );
        Ok(())
    }

    /// Boots from a cut at `moment`: the system asks for what it has to and
    /// the disk opens, with its first user, and again on the boot after one
    /// that had to begin again.
    fn goes_on_from(&self, moment: Moment) -> Result {
        let is_done = self.is_done(&self.run.torn(moment), moment.after)?;
        let mut session = self.run.boot_from(&self.machine, moment)?;
        let password = match (self.stage, is_done) {
            (Stage::Setup, false) => {
                session.expect(NEW_DISK_PROMPT)?;
                scenarios::makes_the_disk(&mut session)?;
                session.expect("adkos: process 9 says created ana")?;
                session.sees(SHELL_READY)?;
                session.sees("adkos: process 18 says users lockout set")?;
                drop(session);
                session = self.machine.clone().boot()?;
                DISK_PASSWORD
            }
            (Stage::Seal, false) => {
                session.expect(LOCKED_PROMPT)?;
                seals(&mut session, &self.code)?;
                session.sees(SHELL_READY)?;
                drop(session);
                session = self.machine.clone().boot()?;
                NEW_PASSWORD
            }
            (Stage::Seal | Stage::Renew, true) => NEW_PASSWORD,
            _ => DISK_PASSWORD,
        };
        scenarios::opens_the_disk(&mut session, password)?;
        is_open(&mut session)?;
        match self.stage {
            Stage::Setup if is_done && moment.after < self.run.told => {
                has_or_takes_the_first_user(&mut session)
            }
            Stage::Setup | Stage::Boot => scenarios::unlocks_the_first_user(&mut session),
            Stage::Seal | Stage::Renew => Ok(()),
            Stage::Raise => {
                session.sees(SECURE_BOOT_KEY)?;
                drop(session);
                self.stays_raised()
            }
            Stage::Accounts => {
                let bob = self.bob.as_ref().ok_or("bob's account was not made")?;
                Self::has_bob_whole_or_not_at_all(&mut session, bob, moment.after)?;
                scenarios::unlocks_the_first_user(&mut session)
            }
        }
    }

    /// The boot after one of the newer release finds the TPM's index raised, and
    /// the header tells that `users` proved it holds that release.
    fn stays_raised(&self) -> Result {
        let mut session = self.machine.clone().boot()?;
        scenarios::opens_the_disk(&mut session, DISK_PASSWORD)?;
        is_open(&mut session)?;
        session.sees(SECURE_BOOT_KEY)?;
        session.reject("users release raised")?;
        scenarios::unlocks_the_first_user(&mut session)?;
        drop(session);
        let disk = fs::read(self.machine.disk())?;
        let volume = &disk[self.run.volume..];
        let key = recovered(volume, &self.code)?;
        let copies = copies(volume)?;
        let proved = copies
            .prove(key.expose())
            .ok_or("the header is not proved")?;
        let seen = proved.header().release_seen();
        let index = seen.map(|seen| (seen.index_key_list, seen.index_floor));
        if index != Some((1, NEWER.1)) {
            return Err(format!("the index of the TPM was left at {index:?}").into());
        }
        Ok(())
    }

    /// The moments of the run, and those right after the person was told of
    /// each change to bob's account.
    fn moments(&self) -> Vec<Moment> {
        let mut moments = self.run.moments();
        if let Some(bob) = &self.bob {
            for told in [bob.made, bob.claimed, bob.removed] {
                let held = self
                    .run
                    .states
                    .iter()
                    .rposition(|state| state.first <= told);
                moments.push(Moment::new(told, held.unwrap_or_default()));
            }
            moments.sort_by_key(|moment| (moment.after, moment.state));
            moments.dedup_by_key(|moment| (moment.after, moment.state));
        }
        moments
    }

    /// After a cut once `after` writes and flushes had finished, bob's account
    /// is as the person was told last or as the step under way leaves it, and
    /// works: his code or his password opens it, or, when its making or its
    /// removal was cut short, it is made again. Then it is removed.
    fn has_bob_whole_or_not_at_all(session: &mut Session, bob: &Bob, after: usize) -> Result {
        let line = bob_listed(session)?;
        let is = |state: &str| line.contains(&format!("\"state\":\"{state}\""));
        let is_allowed = if after < bob.made {
            !is("locked")
        } else if after == bob.made {
            is("first-unlock")
        } else if after < bob.claimed {
            is("first-unlock") || is("locked")
        } else if after == bob.claimed {
            is("locked")
        } else if after < bob.removed {
            !is("first-unlock")
        } else {
            line.is_empty()
        };
        if !is_allowed {
            return Err(format!("the cut left bob's account as {line:?}").into());
        }
        if is("first-unlock") {
            claims_bob(session, &bob.first)?;
        } else if is("locked") {
            if after <= bob.claimed {
                has_a_recovery_key(session, &bob.first)?;
            }
            session.type_serial(&format!("unlock user bob\r{BOB_PASSWORD}\r"))?;
            session.expect("adkos: process 9 says unlocked bob")?;
        } else {
            let first = makes_bob(session)?;
            claims_bob(session, &first)?;
        }
        removes_bob(session, BOB_PASSWORD)
    }

    /// Puts the disk back as it was before its password changed, in a machine
    /// whose TPM is as the last boot left it: the password it had then does
    /// not open it, and the recovery code, which seals it again, opens it once
    /// the person was told that it is an older copy.
    fn refuses_the_disk_from_before(&self) -> Result {
        let before = Cut {
            after: self.run.from,
            lies: 0,
            landing: Landing::All,
        };
        fs::write(self.machine.disk(), self.run.record.after(before))?;
        let mut session = self.machine.clone().boot()?;
        scenarios::opens_the_disk(&mut session, DISK_PASSWORD)?;
        session.expect(RESEAL_PROMPT)?;
        session.reject("disk open")?;
        let code = &self.code;
        session.type_serial(&format!("{code}\r{NEW_PASSWORD}\r{NEW_PASSWORD}\r"))?;
        session.expect("adkos: process 9 says this disk is not as this machine left it")?;
        session.reject("disk open")?;
        session.type_serial(&format!("{code}\r"))?;
        is_open(&mut session)
    }
}

/// The first scenario: see the module. A cut while the disk is made asks for
/// the setup again, on a TPM that keeps what the one cut short left in it. A
/// later one opens with the password, and so does one on either side of the
/// step of the boot counter on the boot that follows.
pub fn survives_a_power_cut_in_the_first_setup_with_a_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return scenarios::skip(NO_TPM);
    }
    let setup = Recorded::setup(&Machine::new(esp.to_path_buf()).tpm().kept_disk())?;
    let boot = setup.then(Stage::Boot)?;
    for moment in setup.run.around_the_header(&setup.code)? {
        setup.goes_on_from(moment)?;
    }
    for moment in boot.run.around_the_tpm()? {
        boot.goes_on_from(moment)?;
    }
    Ok(())
}

/// The second scenario: a cut while the recovery code seals the disk to a new
/// TPM leaves it as it was, for the code to seal it again on a TPM that keeps
/// what the first try left in it, or sealed, for the new password.
pub fn survives_a_power_cut_sealing_to_a_new_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return scenarios::skip(NO_TPM);
    }
    let setup = Recorded::setup(&Machine::new(esp.to_path_buf()).tpm().kept_disk())?;
    let seal = setup.then(Stage::Seal)?;
    let [sealing, sealed] = seal.run.around_the_header(&seal.code)?;
    seal.goes_on_from(sealing)?;
    for moment in seal.run.each_state_from(sealed) {
        seal.goes_on_from(moment)?;
    }
    Ok(())
}

/// The third scenario: a cut while the disk password is changed leaves the
/// disk with the password it had or with the new one. Once it opens with the
/// new one, a copy of the disk from before no longer opens with the old one,
/// also when the cut came before the TPM forgot what it needs.
pub fn survives_a_power_cut_changing_the_disk_password(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return scenarios::skip(NO_TPM);
    }
    let setup = Recorded::setup(&Machine::new(esp.to_path_buf()).tpm().kept_disk())?;
    let renew = setup.then(Stage::Renew)?;
    renew.refuses_the_disk_from_before()?;
    let [old, new] = renew.run.around_the_header(&renew.code)?;
    renew.goes_on_from(old)?;
    if old.state != new.state {
        return Err("no cut came between the header and the end of the index before".into());
    }
    renew.goes_on_from(new)?;
    renew.refuses_the_disk_from_before()?;
    renew.goes_on_from(renew.run.end())
}

/// Cuts the power of `machine` at a moment of `stage` that `draw` picks, which
/// also draws how the cached writes land, and sees that it goes on.
pub fn survives_a_drawn_cut(machine: Machine, stage: Stage, draw: u64) -> Result {
    if !qemu::has_tpm() {
        return scenarios::skip(NO_TPM);
    }
    let setup = Recorded::setup(&machine.tpm().kept_disk())?;
    let cut = match stage {
        Stage::Setup => setup,
        _ => setup.then(stage)?,
    };
    let moments = cut.moments();
    let drawn = usize::try_from((u128::from(draw) * moments.len() as u128) >> u64::BITS)?;
    let moment = Moment {
        landing: draw,
        ..moments[drawn]
    };
    cut.goes_on_from(moment)
        .map_err(|error| format!("cut at {moment:?} of {}: {error}", cut.run.record.len()).into())
}
