//! Power cuts while a disk is sealed to the TPM: in its first setup, in the
//! boot that follows and when it is sealed again to a new TPM.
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
use crate::flush_cuts::{copies, mounted};
use crate::qemu::{self, DISK_PASSWORD, Machine, Session};
use crate::recorded_disk::{Cut, Landing, Record, RecordedDisk};
use crate::scenarios::{
    self, LOCKED_PROMPT, NEW_DISK_PROMPT, RECOVERY_CODE, RESEAL_PROMPT, SHELL_READY,
};
use crate::slots;

/// The password of the disk once it is sealed again.
const NEW_PASSWORD: &str = "kestrel42x";
/// The file swtpm replaces with each state of the TPM that outlives a power
/// loss.
const STATE: &str = "tpm2-00.permall";
/// How often that file is read: a command that changes it takes longer.
const LOOK: Duration = Duration::from_micros(500);
/// How many ways the cached writes of each cut are drawn to land.
const DRAWN: u64 = 10;
/// What `users` writes last on a boot with Secure Boot off.
const STAGED: &str = "adkos: process 18 says users secure boot staged generation=";
/// Every scenario here starts from a machine with a TPM.
const NO_TPM: &str = "swtpm or swtpm_setup is not installed";

/// States of the TPM, each with how many writes and flushes the disk had
/// finished when it stored it.
type States = Vec<(usize, Vec<u8>)>;

/// The states the TPM stored while a machine runs, each with how many writes
/// and flushes the disk had finished.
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
                if !now.is_empty() && kept.last().is_none_or(|(_, last)| *last != now) {
                    kept.push((at, now));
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
}

/// A boot whose disk and TPM were recorded.
struct Run {
    record: Record,
    /// The states of the TPM from the prompt on.
    states: States,
    /// How far the disk was at the prompt.
    from: usize,
    /// Where the volume starts on the disk.
    volume: usize,
}

/// Boots `machine` from the disk `first` until it shows `prompt`, and records
/// what `answers` does from there until the disk is open.
fn recorded<T>(
    machine: &Machine,
    first: Vec<u8>,
    prompt: &str,
    answers: impl FnOnce(&mut Session, &RecordedDisk) -> Result<T>,
) -> Result<(Run, T)> {
    fs::write(machine.disk(), &first)?;
    let sector = slots::header_sector(&machine.disk(), 0)?;
    let volume = usize::try_from(sector)? * adkos_gpt::BLOCK;
    let disk = RecordedDisk::serve(qemu::socket(machine.esp(), "disk")?, first)?;
    let watch = Watch::start(machine.tpm_state().join(STATE), disk.counter());
    let mut session = machine.clone().served_disk(disk.socket()).boot()?;
    session.expect(prompt)?;
    let from = disk.finished();
    let before = lock(&watch.states).len().saturating_sub(1);
    let answered = answers(&mut session, &disk)?;
    session.sees(SHELL_READY)?;
    session.sees(STAGED)?;
    drop(session);
    let mut states = watch.end();
    states.drain(..before);
    let run = Run {
        record: disk.into_record(),
        states,
        from,
        volume,
    };
    Ok((run, answered))
}

impl Run {
    /// Every moment a cut is told apart by, in order: each state of the TPM
    /// as it was stored, and each flush of the disk while it lasted.
    fn moments(&self) -> Vec<Moment> {
        let flushes = self.record.flushes();
        let mut moments = Vec::new();
        for (state, (at, _)) in self.states.iter().enumerate() {
            let start = self.from.max(*at);
            let next = self.states.get(state + 1);
            let end = next.map_or(self.record.len(), |(at, _)| *at);
            let within = flushes.iter().filter(|&&at| at > start && at < end);
            moments.push(Moment {
                after: start,
                state,
            });
            moments.extend(within.map(|&after| Moment { after, state }));
        }
        moments.push(self.end());
        moments
    }

    /// The end of the run, with all it wrote.
    fn end(&self) -> Moment {
        Moment {
            after: self.record.len(),
            state: self.states.len().saturating_sub(1),
        }
    }

    /// The disk that a cut at `moment` leaves, its cached writes torn.
    fn torn(&self, moment: Moment) -> Vec<u8> {
        let after = moment.after;
        self.record.after(Cut {
            after,
            lies: 0,
            landing: Landing::Drawn(after as u64),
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
    /// later than at the prompt, read with the recovery `code`.
    fn around_the_header(&self, code: &str) -> Result<[Moment; 2]> {
        let generation = |disk: &[u8]| self.generation(disk, code);
        let first = Cut {
            after: self.from,
            lies: 0,
            landing: Landing::None,
        };
        let first = generation(&self.record.after(first))?;
        self.around(|moment| Ok(generation(&self.torn(moment))? > first))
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

    /// Checks the disks that cuts at every flush leave: each waits for its
    /// setup or opens and mounts with the recovery `code`.
    fn opens_with_the_code(&self, name: &str, code: &str) -> Result {
        let mut places = self.record.flushes();
        places.retain(|&after| after >= self.from);
        places.push(self.record.len());
        let mut waiting = 0;
        for &after in &places {
            let drawn = (0..DRAWN).map(|draw| Landing::Drawn(after as u64 * DRAWN + draw));
            for landing in [Landing::None, Landing::All].into_iter().chain(drawn) {
                let cut = Cut {
                    after,
                    lies: 0,
                    landing,
                };
                let disk = self.record.after(cut);
                let volume = &disk[self.volume..];
                if waits_for_its_setup(volume)? {
                    waiting += 1;
                    continue;
                }
                recovered(volume, code)
                    .and_then(|key| mounted(volume, key.expose(), &mut Memory::new(0)).map(drop))
                    .map_err(|error| format!("{name}: {cut:?}: {error}"))?;
            }
        }
        println!(
            "power cuts in the {name}: {} at {} flushes, {waiting} ask for the setup again, {} states of the tpm",
            places.len() * (2 + usize::try_from(DRAWN)?),
            places.len(),
            self.states.len()
        );
        Ok(())
    }

    /// Leaves `machine` as a cut at `moment` does, and boots it.
    fn boot_from(&self, machine: &Machine, moment: Moment) -> Result<Session> {
        fs::write(machine.disk(), self.torn(moment))?;
        let state = machine.tpm_state();
        fs::remove_dir_all(&state)?;
        fs::create_dir(&state)?;
        fs::write(state.join(STATE), &self.states[moment.state].1)?;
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
    recorded(machine, scratch, NEW_DISK_PROMPT, |session, disk| {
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
    })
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

/// The machine boots again and opens with `password` alone.
fn opens_again(machine: &Machine, password: &str) -> Result<Session> {
    let mut session = machine.clone().boot()?;
    scenarios::opens_the_disk(&mut session, password)?;
    is_open(&mut session)?;
    Ok(session)
}

/// The first scenario: see the module. A cut while the disk is made asks for
/// the setup again, on a TPM that keeps what the one cut short left in it. A
/// later one opens with the password, and so does one on either side of the
/// step of the boot counter on the boot that follows.
pub fn survives_a_power_cut_in_the_first_setup_with_a_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return scenarios::skip(NO_TPM);
    }
    let machine = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    let (setup, code) = set_up(&machine)?;
    setup.opens_with_the_code("first setup", &code)?;
    let (boot, ()) = recorded(&machine, setup.last_disk(), LOCKED_PROMPT, |session, _| {
        session.type_serial(&format!("{DISK_PASSWORD}\r"))
    })?;
    boot.opens_with_the_code("next boot", &code)?;
    let [making, made] = setup.around_the_header(&code)?;
    let mut session = setup.boot_from(&machine, making)?;
    session.expect(NEW_DISK_PROMPT)?;
    scenarios::makes_the_disk(&mut session)?;
    session.expect("adkos: process 9 says created ana")?;
    session.sees(SHELL_READY)?;
    session.sees("adkos: process 18 says users lockout set")?;
    drop(session);
    drop(opens_again(&machine, DISK_PASSWORD)?);
    let mut session = setup.boot_from(&machine, made)?;
    scenarios::opens_the_disk(&mut session, DISK_PASSWORD)?;
    is_open(&mut session)?;
    has_or_takes_the_first_user(&mut session)?;
    drop(session);
    for moment in boot.around_the_tpm()? {
        let mut session = boot.boot_from(&machine, moment)?;
        scenarios::opens_the_disk(&mut session, DISK_PASSWORD)?;
        is_open(&mut session)?;
        scenarios::unlocks_the_first_user(&mut session)?;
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
    let machine = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    let (setup, code) = set_up(&machine)?;
    fs::remove_dir_all(machine.tpm_state())?;
    let seals = |session: &mut Session| -> Result {
        session.type_serial(&format!("{DISK_PASSWORD}\r"))?;
        session.expect(RESEAL_PROMPT)?;
        session.type_serial(&format!("{code}\r{NEW_PASSWORD}\r{NEW_PASSWORD}\r"))?;
        session.expect("adkos: process 9 says disk open and sealed again")?;
        Ok(())
    };
    let (seal, ()) = recorded(&machine, setup.last_disk(), LOCKED_PROMPT, |session, _| {
        seals(session)
    })?;
    seal.opens_with_the_code("seal to a new tpm", &code)?;
    let [sealing, sealed] = seal.around_the_header(&code)?;
    let mut session = seal.boot_from(&machine, sealing)?;
    session.expect(LOCKED_PROMPT)?;
    seals(&mut session)?;
    session.sees(SHELL_READY)?;
    drop(session);
    drop(opens_again(&machine, NEW_PASSWORD)?);
    for moment in seal.each_state_from(sealed) {
        let mut session = seal.boot_from(&machine, moment)?;
        scenarios::opens_the_disk(&mut session, NEW_PASSWORD)?;
        is_open(&mut session)?;
    }
    Ok(())
}
