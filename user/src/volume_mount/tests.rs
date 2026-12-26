#![cfg(not(miri))]

use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use adkos_vault::header::COPY;

use super::*;

/// Blocks a copy of the header takes.
const COPY_BLOCKS: usize = COPY / BLOCK;
const BLOCKS: usize = 2 * COPY_BLOCKS + 600;
const PARTITION: u64 = BLOCKS as u64 * BLOCK_BYTES;
const FIRST: &[u8] = b"the header of a volume being made";
/// Headers of two blocks, so a power loss can leave half of one.
const FINISHED: &[u8] = &[1; 2 * BLOCK];
const CHANGED: &[u8] = &[2; 2 * BLOCK];

/// What a disk holds, which outlives a power loss, and how many more writes
/// it takes before one.
#[derive(Clone)]
struct Platter {
    blocks: Vec<[u8; BLOCK]>,
    writes_left: usize,
    /// The writes since the last flush: the block, and what it held before
    /// and after.
    unflushed: Vec<(usize, [[u8; BLOCK]; 2])>,
    /// Writes to these blocks fail.
    broken: core::ops::Range<usize>,
}

#[derive(Clone)]
struct Ram(Rc<RefCell<Platter>>);

impl Ram {
    fn new() -> Self {
        let mut disk = Self(Rc::new(RefCell::new(Platter {
            blocks: vec![[0; BLOCK]; BLOCKS],
            writes_left: usize::MAX,
            unflushed: Vec::new(),
            broken: 0..0,
        })));
        assert!(disk::mark_scratch(&mut disk));
        disk
    }

    /// The disk as it is now, as another one with power for ever.
    fn copy(&self) -> Self {
        let mut platter = self.0.borrow().clone();
        platter.writes_left = usize::MAX;
        Self(Rc::new(RefCell::new(platter)))
    }

    /// The disk after a power loss that kept only the unflushed writes whose
    /// place among them `keeps` accepts.
    fn after_power_loss(&self, keeps: impl Fn(usize) -> bool) -> Self {
        let disk = self.copy();
        {
            let mut platter = disk.0.borrow_mut();
            let writes = core::mem::take(&mut platter.unflushed);
            for (block, [before, _]) in writes.iter().rev() {
                platter.blocks[*block] = *before;
            }
            let kept = writes.iter().enumerate().filter(|(at, _)| keeps(*at));
            for (_, (block, [_, after])) in kept {
                platter.blocks[*block] = *after;
            }
        }
        disk
    }

    fn lose_power_after(&self, writes: usize) {
        self.0.borrow_mut().writes_left = writes;
    }

    fn starts_with(&self, place: usize, header: &[u8]) -> bool {
        let platter = self.0.borrow();
        let copy = platter.blocks.chunks(COPY_BLOCKS).nth(place).unwrap();
        copy.as_flattened().starts_with(header)
    }
}

impl Device for Ram {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let platter = self.0.borrow();
        let found = platter.blocks.get(usize::try_from(block).unwrap());
        *data = *found.unwrap_or(&[0; BLOCK]);
        found.is_some()
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let mut platter = self.0.borrow_mut();
        let block = usize::try_from(block).unwrap();
        if platter.broken.contains(&block) || block >= BLOCKS {
            return false;
        }
        let Some(left) = platter.writes_left.checked_sub(1) else {
            return false;
        };
        platter.writes_left = left;
        let before = core::mem::replace(&mut platter.blocks[block], *data);
        platter.unflushed.push((block, [before, *data]));
        true
    }

    fn flush(&mut self) -> bool {
        let mut platter = self.0.borrow_mut();
        let powered = platter.writes_left > 0;
        if powered {
            platter.unflushed.clear();
        }
        powered
    }
}

impl disk::Disk for Ram {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool {
        (offset / BLOCK_BYTES..)
            .zip(data.as_chunks_mut().0)
            .all(|(block, data)| Device::read(self, block, data))
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> bool {
        (offset / BLOCK_BYTES..)
            .zip(data.as_chunks().0)
            .all(|(block, data)| Device::write(self, block, data))
    }

    fn flush(&mut self) -> bool {
        Device::flush(self)
    }
}

impl Part for Ram {
    fn bytes(&self) -> u64 {
        PARTITION
    }
}

/// `users` with a boot counter, which moves on once in each boot.
struct Owner {
    counter: u64,
    key: u8,
    refuses: bool,
    header: Option<(usize, Vec<u8>)>,
    adopt: bool,
    /// What it was told when the counter moved.
    kept: Vec<bool>,
    /// The counter does not move.
    stuck: bool,
    /// The copies it was shown at each open.
    shown: Vec<[Vec<u8>; 2]>,
}

fn owner(counter: u64) -> Owner {
    Owner {
        counter,
        key: 7,
        refuses: false,
        header: None,
        adopt: false,
        kept: Vec::new(),
        stuck: false,
        shown: Vec::new(),
    }
}

impl Users for Owner {
    fn new_volume(&mut self, partition: u64) -> Option<New> {
        assert_eq!(partition, PARTITION);
        (!self.refuses).then(|| New {
            key: Secret::new([self.key; KEY]),
            first: FIRST.into(),
            finished: FINISHED.into(),
            epoch: self.counter,
        })
    }

    fn open(&mut self, partition: u64, copies: &[Vec<u8>; 2]) -> Option<Opened> {
        assert_eq!(partition, PARTITION);
        self.shown.push(copies.clone());
        (!self.refuses).then(|| Opened {
            key: Secret::new([self.key; KEY]),
            header: self.header.clone(),
            epoch: self.counter,
            adopt: self.adopt,
        })
    }

    fn advance(&mut self, kept: bool) -> Option<u64> {
        self.kept.push(kept);
        self.counter = self.counter.saturating_add(u64::from(!self.stuck));
        Some(self.counter)
    }
}

#[derive(Default)]
struct Machine {
    said: RefCell<Vec<Vec<u8>>>,
    no_entropy: bool,
    /// The disk whose first copy of the header fails once entropy is asked
    /// for, which a setup does after it began.
    breaks: Option<Ram>,
}

impl System for Machine {
    fn random(&self, bytes: &mut [u8]) -> bool {
        bytes.fill(3);
        if let Some(disk) = &self.breaks {
            disk.0.borrow_mut().broken = 0..COPY_BLOCKS;
        }
        !self.no_entropy
    }

    fn say(&self, line: &[u8]) {
        self.said.borrow_mut().push(line.into());
    }
}

fn header() -> Held {
    Held::Header([FINISHED.into(), FINISHED.into()])
}

/// What the headers on `disk` say it holds, as `files` finds it.
fn held(disk: &Ram) -> Held {
    let copy = |place| {
        [FINISHED, CHANGED]
            .into_iter()
            .find(|header| disk.starts_with(place, header))
            .map_or(Vec::new(), Vec::from)
    };
    let copies = [copy(0), copy(1)];
    let begun = disk.starts_with(1, FIRST);
    if disk.starts_with(0, disk::SCRATCH) {
        Held::Scratch
    } else if copies.iter().any(|copy| !copy.is_empty()) {
        Held::Header(copies)
    } else if begun {
        Held::Scratch
    } else {
        Held::Unknown
    }
}

/// Sets the disk up when it asks for it, and opens it otherwise, as a boot
/// does; answers the epoch the volume then holds.
fn boot(disk: &Ram, users: &mut Owner) -> Result<Option<u64>, Refusal> {
    open(disk.clone(), &held(disk), users, &Machine::default()).map(|fs| fs.epoch())
}

/// A disk that was set up and then booted `boots` times, and its `users`.
fn used(boots: usize) -> (Ram, Owner) {
    let (disk, mut users) = (Ram::new(), owner(4));
    boot(&disk, &mut users).unwrap();
    for _ in 0..boots {
        boot(&disk, &mut users).unwrap();
    }
    (disk, users)
}

#[test]
fn a_new_disk_takes_its_finished_header_and_opens_on_every_boot_after() {
    let (disk, mut users) = (Ram::new(), owner(4));
    assert_eq!(boot(&disk, &mut users), Ok(Some(4)));
    assert!(disk.starts_with(0, FINISHED) && disk.starts_with(1, FINISHED));
    assert_eq!(users.kept, []);
    for counter in 5..8 {
        assert_eq!(boot(&disk, &mut users), Ok(Some(counter)));
        assert_eq!(users.counter, counter);
    }
    assert_eq!(users.kept, [false; 3]);
    assert_eq!(users.shown[0], [FINISHED, FINISHED]);
}

#[test]
fn nothing_of_the_volume_is_on_the_disk_in_the_clear() {
    let disk = Ram::new();
    let held = Held::Scratch;
    let mut fs = open(disk.clone(), &held, &mut owner(4), &Machine::default()).unwrap();
    fs.create_file("/note", &[0x5a; 3 * BLOCK]).unwrap();
    let platter = disk.0.borrow();
    let run = [0x5a; 16];
    let shows = |block: &[u8; BLOCK]| block.windows(run.len()).any(|bytes| bytes == run);
    assert!(!platter.blocks.iter().any(shows));
}

#[test]
fn a_volume_put_back_from_an_earlier_boot_is_refused() {
    let (disk, mut users) = used(1);
    let earlier = disk.copy();
    for _ in 0..2 {
        boot(&disk, &mut users).unwrap();
        let before = users.counter;
        users.kept.clear();
        assert_eq!(boot(&earlier.copy(), &mut users), Err(OUT_OF_STEP));
        assert_eq!((users.counter, users.kept.len()), (before, 0));
    }
    users.header = Some((0, CHANGED.into()));
    let refused = earlier.copy();
    assert_eq!(boot(&refused, &mut users), Err(OUT_OF_STEP));
    assert!(refused.starts_with(0, FINISHED));
}

#[test]
fn an_epoch_is_in_step_with_the_counter_or_one_ahead() {
    for counter in [1, 5, u64::MAX - 2] {
        let next = Ok(Some(counter + 1));
        assert_eq!(next_epoch(Some(counter), counter), next);
        assert_eq!(next_epoch(Some(counter + 1), counter), next);
        for recorded in [Some(counter - 1), Some(counter + 2), Some(u64::MAX), None] {
            assert_eq!(next_epoch(recorded, counter), Err(OUT_OF_STEP));
        }
    }
    for recorded in [None, Some(0), Some(9)] {
        assert_eq!(next_epoch(recorded, 0), Ok(None));
    }
    assert_eq!(next_epoch(Some(u64::MAX), u64::MAX), Err(OUT_OF_STEP));
}

#[test]
fn without_a_tpm_the_counter_is_neither_checked_nor_moved() {
    let (disk, _) = used(2);
    let mut users = owner(0);
    assert_eq!(boot(&disk, &mut users), Ok(Some(6)));
    assert_eq!(users.kept, []);
}

#[test]
fn a_new_counter_is_adopted_only_when_users_says_so() {
    let (disk, _) = used(3);
    let mut users = owner(90);
    assert_eq!(boot(&disk, &mut users), Err(OUT_OF_STEP));
    users.adopt = true;
    assert_eq!(boot(&disk, &mut users), Ok(Some(91)));
    users.adopt = false;
    assert_eq!(boot(&disk, &mut users), Ok(Some(92)));
}

#[test]
fn a_counter_that_does_not_move_opens_nothing() {
    let (disk, mut users) = used(1);
    users.stuck = true;
    let refused = boot(&disk, &mut users);
    assert_eq!(refused, Err(&b"files cannot move the boot counter"[..]));
    users.stuck = false;
    assert_eq!(boot(&disk, &mut users), Ok(Some(users.counter)));
}

#[test]
fn a_changed_header_is_stored_in_its_copy_first_and_users_is_told_how_it_went() {
    for place in [0, 1] {
        let (disk, mut users) = used(1);
        users.header = Some((place, CHANGED.into()));
        disk.0.borrow_mut().broken = place * COPY_BLOCKS..(place + 1) * COPY_BLOCKS;
        assert_eq!(boot(&disk, &mut users), Ok(Some(6)));
        assert!(disk.starts_with(0, FINISHED) && disk.starts_with(1, FINISHED));
        disk.0.borrow_mut().broken = 0..0;
        assert_eq!(boot(&disk, &mut users), Ok(Some(7)));
        assert!(disk.starts_with(0, CHANGED) && disk.starts_with(1, CHANGED));
        assert_eq!(users.kept, [false, true, false]);
    }
}

#[test]
fn the_console_is_told_how_storing_a_header_went() {
    for (broken, line) in [
        (0..0, "files replaced the volume header"),
        (
            COPY_BLOCKS..2 * COPY_BLOCKS,
            "files replaced the volume header, but the disk keeps an old copy",
        ),
        (0..COPY_BLOCKS, "files cannot replace the volume header"),
    ] {
        let (disk, mut users) = used(0);
        users.header = Some((0, CHANGED.into()));
        disk.0.borrow_mut().broken = broken;
        let machine = Machine::default();
        open(disk, &header(), &mut users, &machine).unwrap();
        assert_eq!(*machine.said.borrow(), [line.as_bytes()]);
    }
}

/// Up to this many unflushed writes, a power loss is tried with each choice of
/// those kept; past it, as when a file system is made, with one.
const FEW: usize = 8;

#[test]
#[cfg_attr(miri, ignore = "a boot for each of thousands of writes takes too long")]
fn power_lost_at_any_write_of_a_setup_or_a_boot_never_loses_the_volume() {
    let (used_disk, mut before) = used(1);
    before.header = Some((0, CHANGED.into()));
    for (disk, counter) in [(Ram::new(), 4), (used_disk, before.counter)] {
        for writes in 0.. {
            let cut = disk.copy();
            cut.lose_power_after(writes);
            let mut users = owner(counter);
            users.header = before.header.clone();
            let whole = boot(&cut, &mut users).is_ok() && cut.0.borrow().writes_left > 0;
            let unflushed = cut.0.borrow().unflushed.len();
            let orders: [&dyn Fn(usize) -> bool; 5] = [
                &|_| true,
                &|_| false,
                &|at| at + 1 == unflushed,
                &|at| at > 0,
                &|at| at % 2 == 0,
            ];
            for (order, keeps) in orders.iter().enumerate() {
                if unflushed > FEW && order != writes % orders.len() {
                    continue;
                }
                let again = cut.after_power_loss(keeps);
                let mut users = owner(users.counter);
                let reopened = boot(&again, &mut users);
                assert!(reopened.is_ok(), "{writes}, {order}: {reopened:?}");
            }
            if whole {
                break;
            }
        }
    }
}

#[test]
fn a_disk_that_does_not_open_says_why() {
    let (disk, mut users) = used(1);
    let refusal = |held: &Held, disk: &Ram, users: &mut Owner| {
        open(disk.clone(), held, users, &Machine::default())
            .map(|_| ())
            .unwrap_err()
    };
    for held in [Held::Older, Held::Unknown] {
        let refused = refusal(&held, &disk, &mut users);
        assert_eq!(refused, b"files cannot open that disk");
    }
    users.refuses = true;
    assert_eq!(refusal(&header(), &disk, &mut users), NO_KEY);
    assert_eq!(refusal(&Held::Scratch, &Ram::new(), &mut users), NO_KEY);
    users.refuses = false;
    users.key = 8;
    let refused = refusal(&header(), &disk, &mut users);
    assert!(refused.starts_with(b"files cannot mount the volume"));
    let machine = Machine {
        no_entropy: true,
        ..Machine::default()
    };
    let new = Ram::new();
    let refused = open(new.clone(), &Held::Scratch, &mut users, &machine).map(|_| ());
    assert_eq!(refused, Err(NOT_FORMATTED));
    assert!(new.starts_with(0, disk::SCRATCH) && new.starts_with(1, FIRST));
}

#[test]
fn a_setup_whose_headers_the_disk_refuses_is_not_opened() {
    let begun = Ram::new();
    begun.0.borrow_mut().broken = COPY_BLOCKS..2 * COPY_BLOCKS;
    assert_eq!(boot(&begun, &mut owner(4)), Err(NOT_FORMATTED));
    let made = Ram::new();
    let machine = Machine {
        breaks: Some(made.clone()),
        ..Machine::default()
    };
    let refused = open(made.clone(), &Held::Scratch, &mut owner(4), &machine).map(|_| ());
    assert_eq!(refused, Err(NOT_FORMATTED));
    assert!(made.starts_with(0, disk::SCRATCH));
}

#[test]
fn the_volume_is_encrypted_and_sealed_as_disks_in_use_are() {
    let (disk, _) = used(0);
    let key = Secret::new([7; KEY]);
    let seal = *block_seal_key(key.expose()).expose();
    assert!(Fs::mount_sealed(Volume::new(disk.clone(), &key), seal).is_ok());
    let mut volume = Volume::new(disk.clone(), &key);
    assert!(volume.write(9, &[1; BLOCK]));
    let mut sealed = [1; BLOCK];
    Xts::new(key.expose()).encrypt(9, &mut sealed);
    assert_eq!(disk.0.borrow().blocks[2 * COPY_BLOCKS + 9], sealed);
}

#[test]
fn a_volume_that_is_not_sealed_is_refused() {
    let disk = Ram::new();
    let key = Secret::new([7; KEY]);
    let volume = Volume::new(disk.clone(), &key);
    Fs::format(volume, 100).unwrap();
    let refused = open(disk, &header(), &mut owner(4), &Machine::default()).map(|_| ());
    assert_eq!(refused, Err(unmounted(Error::Denied)));
}

#[test]
fn blocks_read_together_are_those_written_one_by_one_and_a_failing_disk_shows() {
    let disk = Ram::new();
    let mut volume = Volume::new(disk.clone(), &Secret::new([7; KEY]));
    let written = [[1; BLOCK], [2; BLOCK], [3; BLOCK]];
    for (block, data) in (4..).zip(&written) {
        assert!(volume.write(block, data));
    }
    let mut read = [[0; BLOCK]; 3];
    assert!(volume.read_blocks(4, &mut read));
    assert_eq!(read, written);
    assert!(!volume.read_blocks(BLOCKS as u64, &mut read));
    assert!(!volume.read_blocks(u64::MAX, &mut read));
    assert!(!volume.write(u64::MAX, &written[0]));
    assert!(volume.flush());
    disk.lose_power_after(0);
    assert!(!volume.flush());
}

#[test]
fn each_reason_a_volume_does_not_mount_has_its_line() {
    for (error, line) in [
        (
            Error::Denied,
            "files refused an encrypted volume that is not sealed",
        ),
        (
            Error::Device,
            "files cannot mount the volume: the disk failed to read or write it",
        ),
        (
            Error::Corrupt,
            "files cannot mount the volume: it is damaged",
        ),
        (Error::Full, "files cannot mount the volume"),
    ] {
        assert_eq!(unmounted(error), line.as_bytes());
    }
}
