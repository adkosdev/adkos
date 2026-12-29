//! Power cuts at every flush of a whole system that writes files.
//!
//! One boot writes, replaces, copies, moves and removes files on a disk that records
//! every write and flush ([`crate::recorded_disk`]). The disk that a cut at
//! each flush, and just after each answer of the shell, leaves is then made
//! from the record, with the writes since the flush before it lost, torn or
//! out of order, and its volume is opened here as `files` does: it must hold
//! what the shell had answered `ok` to, whole, and the command under way
//! done, not done or, for a new file, begun.
//!
//! A disk that confirms flushes it did not do can cost what those flushes
//! held, and no file system prevents it. Its volume must then be refused with
//! an error, or hold in each file something that file once held.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use adkos_fs::v7::files::{Files, ROOT};
use adkos_fs::v7::inode::Kind;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::{Device, Error, Volume};
use adkos_fs::v7::{BLOCK, Block};
use adkos_vault::Key;
use adkos_vault::header::{COPY, FILE_SYSTEM};

use crate::Result;
use crate::chaos::next;
use crate::qemu::{self, DISK_PASSWORD, Machine};
use crate::recorded_disk::{Cut, Landing, Record, RecordedDisk};
use crate::scenarios;

/// A file that every later change leaves as it is.
const KEPT: &str = "cut-1";
/// How many ways the cached writes of each cut are drawn to land.
const DRAWN: u64 = 6;
/// What the shell may take to change one file on a slow emulated CPU.
const CHANGE_TIME: Duration = Duration::from_secs(4);
/// The most flushes a disk lies about.
const MOST_LIES: usize = 12;
/// The most names a listing is asked for, more than the run makes.
const MOST_NAMES: usize = 256;

/// How many changes a drawn run makes, to how many names, and the most times
/// one repeats its text.
const DRAWN_CHANGES: usize = 24;
const NAMES: u64 = 8;
const MOST_TIMES: u64 = 9;
/// How many cuts of a drawn run are checked, and half as many with lies.
const DRAWN_CUTS: usize = 600;

/// The path of a program the volume holds from the start, which takes blocks of
/// its own.
const PROGRAM: &str = "bin/hello";

/// The program and the files at the root of a volume, by path, each with what
/// it holds; `None` when it reads as an error.
type Tree = BTreeMap<String, Option<Vec<u8>>>;

/// One command of the shell that changes the files.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Change {
    Set(String, String),
    Copy(String, String),
    Move(String, String),
    Remove(String),
}

impl Change {
    fn command(&self) -> String {
        match self {
            Self::Set(name, text) => format!("set /{name} text={text}"),
            Self::Copy(from, to) => format!("cp /{from} /{to}"),
            Self::Move(from, to) => format!("mv /{from} /{to}"),
            Self::Remove(name) => format!("rm /{name}"),
        }
    }

    /// Whether the shell asks before it does it on the files of `tree`.
    fn asks(&self, tree: &Tree) -> bool {
        match self {
            Self::Set(name, _) | Self::Copy(_, name) | Self::Move(_, name) => {
                tree.contains_key(name)
            }
            Self::Remove(_) => true,
        }
    }

    fn apply(&self, tree: &mut Tree) {
        match self {
            Self::Set(name, text) => {
                tree.insert(name.clone(), Some(text.clone().into_bytes()));
            }
            Self::Copy(from, to) => {
                if let Some(held) = tree.get(from).cloned() {
                    tree.insert(to.clone(), held);
                }
            }
            Self::Move(from, to) => {
                if let Some(held) = tree.remove(from) {
                    tree.insert(to.clone(), held);
                }
            }
            Self::Remove(name) => {
                tree.remove(name);
            }
        }
    }
}

/// The run: files made, some replaced by longer and shorter texts, moved to a
/// free name and over another file, and removed.
fn changes() -> Vec<Change> {
    let name = |index: usize| format!("cut-{index}");
    let text = |index: usize, times: usize| format!("whole-{index}-{times}-").repeat(times);
    let made = (0..8).map(|index| Change::Set(name(index), text(index, 6)));
    let replaced = [(0, 9), (1, 2), (2, 6)]
        .into_iter()
        .map(|(index, times)| Change::Set(name(index), text(index + 20, times)));
    let moved = [
        Change::Move(name(3), "moved".to_owned()),
        Change::Move(name(4), name(5)),
    ];
    let program = || PROGRAM.to_owned();
    let copied = [
        Change::Copy(program(), "program".to_owned()),
        Change::Copy(program(), name(7)),
    ];
    let removed = [
        Change::Remove(name(6)),
        Change::Remove(name(0)),
        Change::Remove("program".to_owned()),
    ];
    let made_after = (8..12).map(|index| Change::Set(name(index), text(index, 4)));
    made.chain(replaced)
        .chain(moved)
        .chain(copied)
        .chain(removed)
        .chain(made_after)
        .collect()
}

/// What `draw` has the shell do: files made, written again, copied over new
/// names and others, moved and removed, in any order.
fn drawn_changes(draw: &mut u64) -> Vec<Change> {
    let mut names = Vec::from([KEPT.to_owned()]);
    let mut changes = Vec::from([Change::Set(KEPT.to_owned(), "kept".to_owned())]);
    let program = Change::Copy(PROGRAM.to_owned(), "program".to_owned());
    names.push("program".to_owned());
    changes.push(program);
    while changes.len() < DRAWN_CHANGES {
        let number = next(draw);
        let new = format!("cut-{}", 2 + number % NAMES);
        let held =
            names[1 + usize::try_from(number >> 32).unwrap_or(0) % (names.len() - 1)].clone();
        let change = match next(draw) % 8 {
            0 if names.len() > 2 => {
                names.retain(|name| *name != held);
                changes.push(Change::Remove(held));
                continue;
            }
            1 if new != held => {
                names.retain(|name| *name != held);
                Change::Move(held, new.clone())
            }
            2 if new != held => Change::Copy(held, new.clone()),
            _ => {
                let times = 1 + usize::try_from(next(draw) % MOST_TIMES).unwrap_or(0);
                Change::Set(
                    new.clone(),
                    format!("whole-{}-", changes.len()).repeat(times),
                )
            }
        };
        if !names.contains(&new) {
            names.push(new);
        }
        changes.push(change);
    }
    changes
}

/// How a volume that passes its check ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Mounted,
    Refused,
}

/// What the recorded run did.
struct Run {
    record: Record,
    changes: Vec<Change>,
    /// The files before the first change and after each.
    trees: Vec<Tree>,
    /// How many writes and flushes the disk had finished once the shell had
    /// answered each change.
    answered: Vec<usize>,
    key: Key,
}

/// Boots `machine`, changes the files one command at a time and records its
/// disk.
fn run(machine: Machine, changes: Vec<Change>) -> Result<Run> {
    let esp = machine.esp().to_path_buf();
    let first = fs::read(qemu::scratch_disk(&esp, false)?)?;
    let key = volume_key(&first)?;
    let before = tree(&first, &key).map_err(|error| format!("the new volume: {error}"))?;
    let disk = RecordedDisk::serve(qemu::socket(&esp, "disk")?, first)?;
    let mut session = machine.served_disk(disk.socket()).boot()?;
    scenarios::opens_the_scratch_disk(&mut session)?;
    session.sees(&format!("{}shell ready", scenarios::SHELL_SAYS))?;
    session.allow(CHANGE_TIME * u32::try_from(changes.len())?);
    let mut trees = vec![before];
    let mut answered = Vec::new();
    for change in &changes {
        session.type_serial(&format!("{}\r", change.command()))?;
        let mut tree = trees.last().cloned().unwrap_or_default();
        if change.asks(&tree) {
            session.expect("it? type yes")?;
            session.type_serial("yes\r")?;
        }
        session.expect(&format!("{}ok", scenarios::SHELL_SAYS))?;
        answered.push(disk.finished());
        change.apply(&mut tree);
        trees.push(tree);
    }
    drop(session);
    Ok(Run {
        record: disk.into_record(),
        changes,
        trees,
        answered,
        key,
    })
}

/// The key of the volume on `disk`, from its password.
fn volume_key(disk: &[u8]) -> Result<Key> {
    let copies = copies(disk)?;
    let slot = copies
        .claims()
        .disk_slot()
        .ok_or("the disk has no password slot")?;
    let factor = slot
        .stretch(DISK_PASSWORD.as_bytes())
        .map_err(|refused| format!("the password is not stretched: {refused:?}"))?;
    let key = slot.volume_key(&factor, None);
    Ok(*key.ok_or("the password does not open the disk")?.expose())
}

/// The header of the volume that starts `disk`.
pub fn copies(disk: &[u8]) -> Result<adkos_vault::header::Copies<'_>> {
    let (first, second) = disk[..2 * COPY].split_at(COPY);
    adkos_vault::header::read([first, second], disk.len() as u64)
        .map_err(|refused| format!("the header is refused: {refused:?}").into())
}

/// The volume on `disk`, read into `memory` and mounted with its `key` as
/// `files` mounts it.
pub fn mounted<'m>(
    disk: &[u8],
    key: &Key,
    memory: &'m mut Memory,
) -> Result<Files<&'m mut Memory>> {
    let copies = copies(disk)?;
    let header = copies.prove(key).ok_or("the header is not proved")?;
    let (keys, identity) = header.header().file_system(key);
    let blocks = disk[usize::try_from(FILE_SYSTEM)?..].as_chunks::<BLOCK>().0;
    *memory = Memory::new(blocks.len() as u64);
    memory.blocks = (0..)
        .zip(blocks.iter().map(|block: &Block| Box::new(*block)))
        .collect();
    let mut files = Volume::mount(memory, keys, identity)
        .and_then(Files::mount)
        .map_err(|error| format!("the volume does not mount: {error:?}"))?;
    let recorded = files.superblock().map_err(refused)?.header_generation;
    if header.header().generation() < recorded {
        return Err("the header is older than its volume".into());
    }
    Ok(files)
}

/// The files at the root of the volume on `disk`, which then takes one more
/// file.
fn tree(disk: &[u8], key: &Key) -> Result<Tree> {
    let mut memory = Memory::new(0);
    let mut files = mounted(disk, key, &mut memory)?;
    let mut names = vec![PROGRAM.to_owned()];
    for listed in files.list(ROOT, 0, MOST_NAMES).map_err(refused)? {
        if listed.kind != Some(Kind::Directory) {
            names.push(String::from_utf8(listed.name)?);
        }
    }
    let read = |name: String| {
        let held = content(&mut files, &name);
        (name, held)
    };
    let tree = names.into_iter().map(read).collect();
    files
        .create_with("/after-the-cut", b"written", 0)
        .map_err(|error| format!("the volume takes no more files: {error:?}"))?;
    Ok(tree)
}

/// What the file at the path `name` holds, unless it reads as an error.
fn content<D: Device>(files: &mut Files<D>, name: &str) -> Option<Vec<u8>> {
    let (owner, inode) = files.lookup(&format!("/{name}")).ok()?;
    let mut held = vec![0; usize::try_from(inode.size).ok()?];
    let len = files.read(owner, 0, &mut held).ok()?;
    (len == held.len()).then_some(held)
}

fn refused(error: Error) -> String {
    format!("the volume does not read: {error:?}")
}

impl Run {
    /// Where the power is cut: at each flush and just after each answer.
    fn cuts(&self) -> Vec<usize> {
        let mut cuts = self.record.flushes();
        cuts.extend(&self.answered);
        cuts.push(self.record.len());
        cuts.sort_unstable();
        cuts.dedup();
        cuts
    }

    /// How many changes the shell had answered when the disk had finished
    /// `after` writes and flushes.
    fn answered_by(&self, after: usize) -> usize {
        self.answered.partition_point(|answered| *answered <= after)
    }

    /// Checks the disk that `cut` leaves.
    fn check(&self, cut: Cut) -> Result<End> {
        let found = tree(&self.record.after(cut), &self.key);
        let done = self.answered_by(cut.after);
        let is_right = match &found {
            Ok(tree) if cut.lies > 0 => self.once_held(tree, done),
            Ok(tree) => self.holds(tree, done),
            Err(_) => cut.lies > 0,
        };
        if is_right {
            return Ok(if found.is_ok() {
                End::Mounted
            } else {
                End::Refused
            });
        }
        let under_way = self.changes.get(done).map(Change::command);
        Err(format!(
            "{cut:?} of {}, with {done} changes answered and {under_way:?} under way, left {}",
            self.record.len(),
            found.map_or_else(|error| error.to_string(), |tree| describe(&tree))
        )
        .into())
    }

    /// Whether `tree` is what the `done` changes made, or that with the next
    /// one done or, if it writes a file, begun.
    fn holds(&self, tree: &Tree, done: usize) -> bool {
        let before = &self.trees[done];
        if tree == before || self.trees.get(done + 1) == Some(tree) {
            return true;
        }
        let Some((path, whole)) = self.written_at(done) else {
            return false;
        };
        let mut rest = tree.clone();
        let begun = rest.remove(&path).flatten();
        rest == *before && begun.is_some_and(|begun| whole.starts_with(&begun))
    }

    /// Where change number `index` writes a file and what it writes: beside
    /// the file it takes the place of, if there is one.
    fn written_at(&self, index: usize) -> Option<(String, &[u8])> {
        let (Change::Set(name, _) | Change::Copy(_, name)) = self.changes.get(index)? else {
            return None;
        };
        let whole = self.trees.get(index + 1)?.get(name)?.as_ref()?;
        let path = if self.trees.get(index)?.contains_key(name) {
            format!(".{name}.0.adkos-new")
        } else {
            name.clone()
        };
        Some((path, whole))
    }

    /// Whether each file of `tree` holds what it held at some point of the run
    /// up to the change after the `done` ones, or the start of what was being
    /// written there, or reads as an error.
    fn once_held(&self, tree: &Tree, done: usize) -> bool {
        let past = &self.trees[..self.trees.len().min(done + 2)];
        tree.iter().all(|(name, held)| {
            let Some(held) = held else { return true };
            let mut were = past.iter().filter_map(|tree| tree.get(name)?.as_deref());
            let written = (0..=done).filter_map(|index| self.written_at(index));
            let mut beside = written.filter(|(path, _)| path == name);
            were.any(|once| once == held) || beside.any(|(_, whole)| whole.starts_with(held))
        })
    }
}

fn describe(tree: &Tree) -> String {
    let files = tree.iter().map(|(name, held)| match held {
        Some(held) if held.len() < 200 => format!("{name}={}", String::from_utf8_lossy(held)),
        Some(held) => format!("{name}: {} bytes", held.len()),
        None => format!("{name}: an error"),
    });
    files.collect::<Vec<_>>().join(", ")
}

/// The cuts of a `run` on a disk that flushes: at each place, with every
/// cached write lost, none, each one alone, and some drawn anew.
fn honest_cuts(run: &Run) -> Vec<Cut> {
    let landings = |after: usize| {
        let drawn = (0..DRAWN).map(move |draw| Landing::Drawn(after as u64 * DRAWN + draw));
        [Landing::None, Landing::All]
            .into_iter()
            .chain((0..run.record.cached(after)).map(Landing::AllBut))
            .chain(drawn)
    };
    let places = run.cuts().into_iter();
    let cuts = places.flat_map(|after| {
        landings(after).map(move |landing| Cut {
            after,
            lies: 0,
            landing,
        })
    });
    cuts.collect()
}

/// The cuts of a `run` on a disk that lied about 1 to [`MOST_LIES`] flushes.
fn lying_cuts(run: &Run) -> Vec<Cut> {
    let places = run.cuts().into_iter();
    let cuts = places.flat_map(|after| {
        (1..=MOST_LIES).map(move |lies| Cut {
            after,
            lies,
            landing: Landing::Drawn((after * MOST_LIES + lies) as u64),
        })
    });
    cuts.collect()
}

/// Checks `cuts` of the `run` on the disk called `name`, several at once.
fn check_all(name: &str, run: &Run, cuts: &[Cut]) -> Result {
    let started = AtomicUsize::new(0);
    let work = || {
        let mut ends = Vec::new();
        while let Some(cut) = cuts.get(started.fetch_add(1, Ordering::Relaxed)) {
            ends.push(run.check(*cut).map_err(|error| error.to_string()));
        }
        ends
    };
    let workers = thread::available_parallelism().map_or(1, usize::from);
    let ends: Vec<_> = thread::scope(|scope| {
        let workers: Vec<_> = (0..workers).map(|_| scope.spawn(work)).collect();
        let ended = workers.into_iter().flat_map(|worker| {
            let panicked = |_| vec![Err("a mount panicked".to_owned())];
            worker.join().unwrap_or_else(panicked)
        });
        ended.collect()
    });
    let refused = ends.iter().filter(|end| **end == Ok(End::Refused)).count();
    let wrong: Vec<_> = ends.iter().filter_map(|end| end.as_ref().err()).collect();
    println!(
        "power cuts on {name}: {} at {} places of {} writes and flushes, {refused} refused, {} wrong",
        cuts.len(),
        run.cuts().len(),
        run.record.len(),
        wrong.len()
    );
    match wrong.first() {
        None => Ok(()),
        Some(first) => Err(format!("on {name} {} cuts, the first: {first}", wrong.len()).into()),
    }
}

/// A disk that lied about its last flush must be seen to lose an answered
/// change, or these checks would find nothing on any disk.
fn a_lie_is_seen(run: &Run) -> Result {
    let is_lost = |&after: &usize| {
        let cut = Cut {
            after,
            lies: 1,
            landing: Landing::None,
        };
        let done = run.answered_by(after);
        !tree(&run.record.after(cut), &run.key).is_ok_and(|tree| run.holds(&tree, done))
    };
    if run.answered.iter().any(is_lost) {
        Ok(())
    } else {
        Err("no flush the disk lied about cost anything".into())
    }
}

/// The first flush after the first change that ends the second of two long
/// batches of writes: the journal, and then the places its blocks go to.
fn inside_a_block_commit(run: &Run) -> Option<usize> {
    const LONG: usize = 8;
    let flushes = run.record.flushes();
    let is_long = |after: usize| run.record.cached(after) >= LONG;
    flushes.windows(2).find_map(|pair| {
        let is_later = pair[0] > *run.answered.first()?;
        (is_later && pair.iter().all(|&after| is_long(after))).then_some(pair[1])
    })
}

/// The system itself boots from the disk that a cut while a block commit went
/// to its places left, with those writes torn, and finishes that commit.
fn boots_after_a_cut(esp: &Path, run: &Run) -> Result {
    let after = inside_a_block_commit(run).ok_or("the run made no block commit")?;
    let cut = Cut {
        after,
        lies: 0,
        landing: Landing::Drawn(1),
    };
    boots_from(&Machine::new(esp.to_path_buf()), run, cut)
}

/// `machine` boots from the disk that `cut` leaves and, once the shell had
/// answered the first change, holds a file it had made.
fn boots_from(machine: &Machine, run: &Run, cut: Cut) -> Result {
    let machine = machine.clone().kept_disk();
    fs::write(machine.disk(), run.record.after(cut))?;
    let mut session = machine.boot()?;
    scenarios::opens_the_scratch_disk(&mut session)?;
    let mounted = session.sees(scenarios::MOUNTED)?;
    if !mounted.ends_with(" formatted=no") {
        return Err(format!("the cut cost the volume: {mounted:?}").into());
    }
    session.sees(scenarios::SHELL_READY)?;
    let tree = &run.trees[run.answered_by(cut.after)];
    if let Some(held) = tree.get(KEPT).and_then(Option::as_deref) {
        let text = str::from_utf8(held)?;
        session.type_serial(&format!("get /{KEPT}\r"))?;
        session.expect(&format!("{}{text}", scenarios::SHELL_SAYS))?;
    }
    session.reject("panic")?;
    session.reject("exception")
}

/// The scenario: see the module. It runs on each kind of disk whose driver is
/// there when `files` looks for its volume, which one on USB is not.
pub fn survives_a_power_cut_at_every_flush(esp: &Path) -> Result {
    let machine = || Machine::new(esp.to_path_buf()).kept_disk();
    for (name, machine) in [
        ("sata", machine().sata()),
        ("virtio", machine().modern_virtio().virtio_disk()),
    ] {
        let run = run(machine, changes())?;
        check_all(name, &run, &honest_cuts(&run))?;
    }
    let run = run(machine(), changes())?;
    check_all("nvme", &run, &honest_cuts(&run))?;
    check_all("nvme that lies", &run, &lying_cuts(&run))?;
    a_lie_is_seen(&run)?;
    boots_after_a_cut(esp, &run)
}

/// Cuts the power of `machine` at drawn places of a run of drawn changes, on a
/// disk that flushes and on one that lies, and boots it from one of them.
pub fn survives_drawn_cuts(machine: &Machine, mut draw: u64) -> Result {
    let changes = drawn_changes(&mut draw);
    let run = run(machine.clone().kept_disk(), changes)?;
    let places = run.cuts();
    let mut cut = |lies: usize| Cut {
        after: places[usize::try_from(next(&mut draw)).unwrap_or(0) % places.len()],
        lies,
        landing: Landing::Drawn(next(&mut draw)),
    };
    let honest: Vec<_> = (0..DRAWN_CUTS).map(|_| cut(0)).collect();
    let lying: Vec<_> = (0..DRAWN_CUTS / 2)
        .map(|number| cut(1 + number % MOST_LIES))
        .collect();
    check_all("a drawn run", &run, &honest)?;
    check_all("a drawn run that lies", &run, &lying)?;
    boots_from(machine, &run, cut(0))
}
