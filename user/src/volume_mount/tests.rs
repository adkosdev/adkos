#![cfg(not(miri))]

use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use adkos_fs::v7::files::ROOT;
use adkos_fs::v7::superblock::Superblock;
use adkos_vault::header::{COPY, Header, State, Suite};

use super::*;

/// Blocks a copy of the header takes.
const COPY_BLOCKS: usize = COPY / BLOCK;
const BLOCKS: usize = 2 * COPY_BLOCKS + 1100;
const PARTITION: u64 = BLOCKS as u64 * BLOCK_BYTES;
const KEY_BYTES: [u8; KEY] = [7; KEY];

fn made() -> Header {
    let len = disk::file_system_len(PARTITION).unwrap();
    Header::new(Suite::AesXts, [1; 32], len)
}

/// The header of a volume being made.
fn first() -> Vec<u8> {
    made().encode_first(&KEY_BYTES).unwrap()
}

/// The one that replaces it once the volume is made.
fn finished() -> Vec<u8> {
    let mut ready = made();
    ready.state = State::Ready;
    ready.finish(&first(), PARTITION, &KEY_BYTES).unwrap()
}

/// The one that `users` replaces it by later.
fn changed() -> Vec<u8> {
    after(&finished())
}

/// The one that `users` replaces `header` by.
fn after(header: &[u8]) -> Vec<u8> {
    let copies = header::read([header, &[]], PARTITION).unwrap();
    let proved = copies.prove(&KEY_BYTES).unwrap();
    let mut other = proved.header().clone();
    other.key_generation = other.key_generation.checked_add(1).unwrap();
    proved.replace(&other, &KEY_BYTES).unwrap().1
}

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
    /// Nothing is read once a write to them failed.
    dies: bool,
    is_dead: bool,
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
            dies: false,
            is_dead: false,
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

    /// Whether both copies are `header`.
    fn holds(&self, header: &[u8]) -> bool {
        [0, 1].iter().all(|place| self.starts_with(*place, header))
    }
}

impl Ram {
    fn read_block(&self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let platter = self.0.borrow();
        let found = platter.blocks.get(usize::try_from(block).unwrap());
        *data = *found.unwrap_or(&[0; BLOCK]);
        found.is_some() && !platter.is_dead
    }

    fn write_block(&self, block: u64, data: &[u8; BLOCK]) -> bool {
        let mut platter = self.0.borrow_mut();
        let block = usize::try_from(block).unwrap();
        if platter.broken.contains(&block) || block >= BLOCKS {
            platter.is_dead = platter.dies;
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
}

impl disk::Disk for Ram {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool {
        (offset / BLOCK_BYTES..)
            .zip(data.as_chunks_mut().0)
            .all(|(block, data)| self.read_block(block, data))
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> bool {
        (offset / BLOCK_BYTES..)
            .zip(data.as_chunks().0)
            .all(|(block, data)| self.write_block(block, data))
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

impl Part for Ram {
    fn bytes(&self) -> u64 {
        PARTITION
    }
}

/// The person who may have a volume adopt the counter's value.
#[derive(Default)]
struct Person {
    agrees: bool,
    /// How often they were asked.
    asked: usize,
    /// They agree to a volume that is only read.
    reads: bool,
    /// Whether the header was kept, each time they were asked that.
    asked_to_read: Vec<bool>,
}

/// `users` with a boot counter, which moves on once in each boot.
struct Owner {
    counter: u64,
    key: u8,
    refuses: bool,
    header: Option<(usize, Vec<u8>)>,
    adopt: bool,
    /// How often it was asked to seal the disk again, when it does so once the
    /// volume took its header.
    reseals: Option<usize>,
    person: Person,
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
        reseals: None,
        person: Person::default(),
        kept: Vec::new(),
        stuck: false,
        shown: Vec::new(),
    }
}

impl Owner {
    fn settled(&self) -> Settled {
        Settled {
            header: self.header.clone(),
            epoch: self.counter,
            adopt: self.adopt,
        }
    }
}

impl Users for Owner {
    fn new_volume(&mut self, partition: u64) -> Option<New> {
        assert_eq!(partition, PARTITION);
        (!self.refuses).then(|| New {
            key: Secret::new([self.key; KEY]),
            first: first(),
            finished: finished(),
            epoch: self.counter,
        })
    }

    fn open(&mut self, partition: u64, copies: &[Vec<u8>; 2]) -> Option<Opened> {
        assert_eq!(partition, PARTITION);
        self.shown.push(copies.clone());
        (!self.refuses).then(|| Opened {
            key: Secret::new([self.key; KEY]),
            settled: self.reseals.is_none().then(|| self.settled()),
        })
    }

    fn reseal(&mut self) -> Option<Settled> {
        self.reseals = self.reseals.map(|times| times.saturating_add(1));
        (!self.stuck).then(|| self.settled())
    }

    fn adopt(&mut self) -> bool {
        self.person.asked = self.person.asked.saturating_add(1);
        self.person.agrees
    }

    fn only_read(&mut self, kept: bool) -> bool {
        self.person.asked_to_read.push(kept);
        self.person.reads || self.counter == 0
    }

    fn advance(&mut self, kept: bool) -> Option<u64> {
        self.kept.push(kept);
        let moves = self.counter != 0 && !self.stuck;
        self.counter = self.counter.saturating_add(u64::from(moves));
        Some(self.counter)
    }
}

const DATE: u64 = 1_798_761_600_000_000_000;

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

    fn date(&self) -> u64 {
        DATE
    }

    fn say(&self, line: &[u8]) {
        self.said.borrow_mut().push(line.into());
    }
}

fn header() -> Held {
    Held::Header([finished(), finished()])
}

/// What `disk` holds, as `files` finds it.
fn held(disk: &Ram) -> Held {
    let held = disk::find(&mut disk.clone()).unwrap();
    if held.is_unfinished(PARTITION) {
        Held::Scratch
    } else {
        held
    }
}

fn superblock(files: &mut Volume<Ram>) -> Superblock {
    *files.superblock().unwrap()
}

/// Sets the disk up when it asks for it, and opens it otherwise, as a boot
/// does; answers the epoch the volume then holds.
fn boot(disk: &Ram, users: &mut Owner) -> Result<u64, Refusal> {
    open(disk.clone(), &held(disk), users, &Machine::default())
        .map(|mut files| superblock(&mut files).epoch)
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
    assert_eq!(boot(&disk, &mut users), Ok(4));
    assert!(disk.starts_with(0, &finished()) && disk.starts_with(1, &finished()));
    assert_eq!(users.kept, []);
    for counter in 5..8 {
        assert_eq!(boot(&disk, &mut users), Ok(counter));
        assert_eq!(users.counter, counter);
    }
    assert_eq!(users.kept, [false; 3]);
    let shown = users.shown[0]
        .each_ref()
        .map(|copy| &copy[..finished().len()]);
    assert_eq!(shown, [finished(), finished()]);
}

#[test]
fn nothing_of_the_volume_is_on_the_disk_in_the_clear() {
    let disk = Ram::new();
    let held = Held::Scratch;
    let mut files = open(disk.clone(), &held, &mut owner(4), &Machine::default()).unwrap();
    files.create_with("/note", &[0x5a; 3 * BLOCK], 0).unwrap();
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
    users.header = Some((0, changed()));
    let refused = earlier.copy();
    assert_eq!(boot(&refused, &mut users), Err(OUT_OF_STEP));
    assert!(refused.starts_with(0, &finished()));
}

#[test]
fn an_epoch_is_in_step_with_the_counter_or_one_ahead() {
    for counter in [1, 5, u64::MAX - 2] {
        let next = Ok(Some(counter + 1));
        assert_eq!(next_epoch(counter, counter), next);
        assert_eq!(next_epoch(counter + 1, counter), next);
        for recorded in [counter - 1, counter + 2, u64::MAX] {
            assert_eq!(next_epoch(recorded, counter), Err(OUT_OF_STEP));
        }
    }
    for recorded in [0, 9] {
        assert_eq!(next_epoch(recorded, 0), Ok(None));
    }
    assert_eq!(next_epoch(u64::MAX, u64::MAX), Err(OUT_OF_STEP));
}

#[test]
fn without_a_tpm_the_counter_is_neither_checked_nor_moved() {
    let (disk, _) = used(2);
    let mut users = owner(0);
    assert_eq!(boot(&disk, &mut users), Ok(6));
    assert_eq!(users.kept, [false]);
}

#[test]
fn a_disk_that_takes_no_writes_after_a_power_loss_is_still_read_without_a_tpm() {
    let (disk, _) = used(1);
    for writes in 0.. {
        let disk = disk.copy();
        let (held, system) = (held(&disk), Machine::default());
        let mut files = open(disk.clone(), &held, &mut owner(0), &system).unwrap();
        let generation = superblock(&mut files).header_generation;
        disk.lose_power_after(writes);
        let recorded = files.record_boot(99, generation).is_ok();
        disk.lose_power_after(0);
        assert!(boot(&disk, &mut owner(0)).is_ok(), "cut after {writes}");
        if recorded {
            assert!(writes > 3, "{writes}");
            return;
        }
    }
}

/// Turns on a feature this release does not know, which lets it only read.
fn use_a_later_feature(disk: &Ram) {
    let finished = finished();
    let copies = header::read([&finished, &[]], PARTITION).unwrap();
    let (keys, identity) = copies
        .prove(&KEY_BYTES)
        .unwrap()
        .header()
        .file_system(&KEY_BYTES);
    let mut volume = volume::Volume::mount(Blocks(disk.clone()), keys, identity).unwrap();
    volume.superblock_mut().unwrap().flags.ro_compat = 1 << 40;
    volume.commit().unwrap();
}

#[test]
fn a_volume_to_read_only_opens_when_the_boot_has_nothing_to_record() {
    let (disk, mut users) = used(1);
    use_a_later_feature(&disk);
    let counter = users.counter;
    assert_eq!(boot(&disk, &mut users), Err(READ_ONLY));
    users.person.reads = true;
    assert_eq!(boot(&disk, &mut users), Ok(counter));
    assert_eq!(users.person.asked_to_read, [false; 2]);
    assert_eq!(users.counter, counter);
    let held = held(&disk);
    let mut files = open(disk, &held, &mut owner(0), &Machine::default()).unwrap();
    assert!(files.lookup("/").is_ok());
    assert_eq!(files.create_with("/a", b"a", 0), Err(Error::ReadOnly));
}

#[test]
fn a_new_counter_is_adopted_only_when_users_says_so() {
    let (disk, _) = used(3);
    let mut users = owner(90);
    assert_eq!(boot(&disk, &mut users), Err(OUT_OF_STEP));
    assert_eq!(users.person.asked, 1);
    users.adopt = true;
    assert_eq!(boot(&disk, &mut users), Ok(91));
    users.adopt = false;
    assert_eq!(boot(&disk, &mut users), Ok(92));
    assert_eq!(users.person.asked, 1);
}

#[test]
fn a_volume_put_back_goes_on_once_the_person_agrees() {
    let (disk, mut users) = used(1);
    let earlier = disk.copy();
    for _ in 0..3 {
        boot(&disk, &mut users).unwrap();
    }
    users.person.agrees = true;
    users.header = Some((0, changed()));
    let machine = Machine::default();
    let mut files = open(earlier.clone(), &header(), &mut users, &machine).unwrap();
    assert_eq!(superblock(&mut files).epoch, 9);
    assert_eq!((users.counter, users.person.asked), (9, 1));
    let said = [
        &b"files found a volume out of step with the boot counter"[..],
        b"files replaced the volume header",
    ];
    assert_eq!(*machine.said.borrow(), said);
    users.person.agrees = false;
    users.header = None;
    assert_eq!(boot(&earlier, &mut users), Ok(10));
    assert_eq!(boot(&disk, &mut users), Err(OUT_OF_STEP));
}

#[test]
fn a_counter_that_does_not_move_opens_nothing() {
    let (disk, mut users) = used(1);
    users.stuck = true;
    let refused = boot(&disk, &mut users);
    assert_eq!(refused, Err(&b"files cannot move the boot counter"[..]));
    users.stuck = false;
    assert_eq!(boot(&disk, &mut users), Ok(users.counter));
}

#[test]
fn a_changed_header_is_stored_in_its_copy_first_and_users_is_told_how_it_went() {
    for place in [0, 1] {
        let (disk, mut users) = used(1);
        users.header = Some((place, changed()));
        disk.0.borrow_mut().broken = place * COPY_BLOCKS..(place + 1) * COPY_BLOCKS;
        assert_eq!(boot(&disk, &mut users), Ok(6));
        assert!(disk.starts_with(0, &finished()) && disk.starts_with(1, &finished()));
        disk.0.borrow_mut().broken = 0..0;
        assert_eq!(boot(&disk, &mut users), Ok(7));
        assert!(disk.starts_with(0, &changed()) && disk.starts_with(1, &changed()));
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
        users.header = Some((0, changed()));
        disk.0.borrow_mut().broken = broken;
        let machine = Machine::default();
        open(disk, &header(), &mut users, &machine).unwrap();
        assert_eq!(*machine.said.borrow(), [line.as_bytes()]);
    }
}

/// Up to this many unflushed writes, a power loss is tried with each choice of
/// those kept; past it, as when a file system is made, with one.
const FEW: usize = 8;

/// Which of the unflushed writes a power loss keeps, by the place of each and
/// how many they are.
const ORDERS: &[fn(usize, usize) -> bool] = &[
    |_, _| true,
    |_, _| false,
    |at, unflushed| at + 1 == unflushed,
    |at, _| at > 0,
    |at, _| at % 2 == 0,
];

#[test]
#[cfg_attr(miri, ignore = "a boot for each of thousands of writes takes too long")]
fn power_lost_at_any_write_of_a_setup_or_a_boot_never_loses_the_volume() {
    let (used_disk, mut before) = used(1);
    before.header = Some((0, changed()));
    let past = before.counter + 5;
    let disks = [
        (Ram::new(), 4),
        (used_disk.copy(), before.counter),
        (used_disk, past),
    ];
    for (disk, counter) in disks {
        for writes in 0.. {
            let cut = disk.copy();
            cut.lose_power_after(writes);
            let mut users = owner(counter);
            users.header = before.header.clone();
            users.person.agrees = counter == past;
            let whole = boot(&cut, &mut users).is_ok() && cut.0.borrow().writes_left > 0;
            let unflushed = cut.0.borrow().unflushed.len();
            for (order, keeps) in ORDERS.iter().enumerate() {
                if unflushed > FEW && order != writes % ORDERS.len() {
                    continue;
                }
                let again = cut.after_power_loss(|at| keeps(at, unflushed));
                let mut users = owner(users.counter);
                users.person.agrees = counter == past;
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
#[cfg_attr(miri, ignore = "a boot for each write takes too long")]
fn power_lost_while_a_new_counter_is_adopted_asks_for_no_code() {
    const NEW_COUNTER: u64 = 90;
    let adopts = |disk: &Ram, counter: u64| {
        let mut users = owner(counter);
        if !disk.starts_with(0, &changed()) && !disk.starts_with(1, &changed()) {
            users.header = Some((0, changed()));
            users.adopt = true;
        }
        users
    };
    let (disk, _) = used(1);
    for writes in 0.. {
        let cut = disk.copy();
        cut.lose_power_after(writes);
        let mut users = adopts(&cut, NEW_COUNTER);
        let whole = boot(&cut, &mut users).is_ok() && cut.0.borrow().writes_left > 0;
        for keeps in [true, false] {
            let again = cut.after_power_loss(|_| keeps);
            let mut users = adopts(&again, users.counter);
            let reopened = boot(&again, &mut users);
            assert!(reopened.is_ok(), "{writes}, {keeps}: {reopened:?}");
            assert_eq!(users.person.asked, 0, "{writes}, {keeps}");
        }
        if whole {
            break;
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
    let machine = Machine {
        no_entropy: true,
        ..Machine::default()
    };
    let new = Ram::new();
    let refused = open(new.clone(), &Held::Scratch, &mut users, &machine).map(|_| ());
    assert_eq!(refused, Err(NOT_FORMATTED));
    assert!(new.starts_with(0, disk::SCRATCH) && new.starts_with(1, &first()));
}

#[test]
fn a_new_volume_has_the_date_it_was_made() {
    let machine = Machine::default();
    let mut files = open(Ram::new(), &Held::Scratch, &mut owner(4), &machine).unwrap();
    assert_eq!(files.open(ROOT).unwrap().created, DATE);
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
fn a_header_older_than_its_volume_is_refused() {
    let (disk, mut users) = used(1);
    let old = disk.0.borrow().blocks[..2 * COPY_BLOCKS].to_vec();
    users.header = Some((0, changed()));
    boot(&disk, &mut users).unwrap();
    users.header = None;
    assert!(boot(&disk, &mut users).is_ok());
    disk.0.borrow_mut().blocks[..2 * COPY_BLOCKS].copy_from_slice(&old);
    let before = users.counter;
    for reseals in [None, Some(0)] {
        users.reseals = reseals;
        assert_eq!(boot(&disk, &mut users), Err(OLD_HEADER));
        assert_eq!((users.counter, users.reseals), (before, reseals));
    }
}

#[test]
fn a_disk_is_sealed_again_once_its_volume_took_the_header() {
    let (disk, mut users) = used(1);
    users.header = Some((0, changed()));
    users.reseals = Some(0);
    let mut files = open(disk.clone(), &held(&disk), &mut users, &Machine::default()).unwrap();
    assert_eq!(superblock(&mut files).header_generation, 3);
    assert_eq!(users.reseals, Some(1));
    drop(files);

    let (disk, mut users) = used(1);
    (users.reseals, users.stuck) = (Some(0), true);
    assert_eq!(boot(&disk, &mut users), Err(NO_SEAL));
}

/// The rest of the disk takes writes, but the volume is only read, in step with
/// the counter as it stays, whether or not that one is new.
#[test]
fn a_disk_that_refuses_the_header_it_is_sealed_again_with_is_only_read() {
    for counter in [None, Some(40)] {
        let (disk, mut users) = with_a_file();
        users.adopt = counter.is_some();
        users.counter = counter.unwrap_or(users.counter);
        let counter = users.counter;
        users.header = Some((0, changed()));
        users.reseals = Some(0);
        disk.0.borrow_mut().broken = 0..COPY_BLOCKS;
        assert_eq!(boot(&disk, &mut users), Err(NOT_SEALED));
        users.person.reads = true;
        let machine = Machine::default();
        let mut files = open(disk.clone(), &held(&disk), &mut users, &machine).unwrap();
        assert_eq!(users.person.asked_to_read, [true; 2]);
        assert_eq!((users.counter, users.kept.len()), (counter, 2));
        assert_eq!(content(&mut files), b"kept");
        let refused = files.create_with("/b", b"b", 0);
        assert_eq!(refused, Err(Error::ReadOnly));
        drop(files);
        disk.0.borrow_mut().broken = 0..0;
        users.adopt = false;
        assert_eq!(boot(&disk, &mut users), Ok(counter + 1));
    }
}

#[test]
fn a_volume_records_the_generation_of_the_header_on_the_disk() {
    let recorded = |broken: core::ops::Range<usize>| {
        let (disk, mut users) = used(1);
        users.header = Some((0, changed()));
        disk.0.borrow_mut().broken = broken;
        let files = open(disk.clone(), &held(&disk), &mut users, &Machine::default());
        superblock(&mut files.unwrap()).header_generation
    };
    assert_eq!(recorded(0..0), 3);
    assert_eq!(recorded(COPY_BLOCKS..2 * COPY_BLOCKS), 3);
    assert_eq!(recorded(0..COPY_BLOCKS), 2);
}

/// The disk of a volume used in one boot and mounted, with these `copies` of
/// its header, and its users.
fn mounted(copies: [&[u8]; 2]) -> (Ram, Owner, Volume<Ram>) {
    let (disk, mut users) = used(1);
    let files = open(disk.clone(), &held(&disk), &mut users, &Machine::default());
    for (place, copy) in copies.iter().enumerate() {
        let mut platter = disk.0.borrow_mut();
        let blocks = platter.blocks.chunks_mut(COPY_BLOCKS).nth(place).unwrap();
        blocks.fill([0; BLOCK]);
        blocks.as_flattened_mut()[..copy.len()].copy_from_slice(copy);
    }
    disk.0.borrow_mut().unflushed.clear();
    (disk, users, files.unwrap())
}

#[test]
fn a_mounted_volume_takes_only_the_header_that_follows_its_own() {
    let (one, two, three) = (finished(), changed(), after(&changed()));
    for (copies, places, next, generation) in [
        ([&one[..], &one[..]], &[0, 1][..], &two, 3),
        ([&one, &[]], &[1], &two, 3),
        ([&[], &one], &[0], &two, 3),
        ([&one, &two], &[0], &three, 4),
        ([&two, &one], &[1], &three, 4),
    ] {
        let (disk, mut users, mut files) = mounted(copies);
        let machine = Machine::default();
        let mut damaged = next.clone();
        damaged[40] ^= 1;
        let later = after(next);
        for header in [&one, &first(), &damaged, &later, &next[..100], &[]] {
            let refused = replace_header(&mut files, places[0], header, &machine);
            assert_eq!(refused, Err(NotReplaced::BadHeader));
        }
        for place in (0..=u8::MAX).filter(|place| !places.contains(place)) {
            let refused = replace_header(&mut files, place, next, &machine);
            assert_eq!(refused, Err(NotReplaced::BadHeader), "{place}");
        }
        assert!(disk.starts_with(0, copies[0]) && disk.starts_with(1, copies[1]));
        assert!(!files.is_written());

        let epoch = superblock(&mut files).epoch;
        assert_eq!(
            replace_header(&mut files, places[0], next, &machine),
            Ok(())
        );
        assert!(disk.holds(next));
        let recorded = superblock(&mut files);
        let expected = (epoch, generation);
        assert_eq!((recorded.epoch, recorded.header_generation), expected);
        assert!(files.is_written(), "it is anchored soon");
        let again = replace_header(&mut files, places[0], next, &machine);
        assert_eq!(again, Err(NotReplaced::BadHeader));
        drop(files);

        assert!(boot(&disk.copy(), &mut owner(users.counter)).is_ok());
        disk.0.borrow_mut().blocks[..one.len().div_ceil(BLOCK)].as_flattened_mut()[..one.len()]
            .copy_from_slice(&one);
        disk.0.borrow_mut().blocks[COPY_BLOCKS..2 * COPY_BLOCKS].fill([0; BLOCK]);
        assert_eq!(boot(&disk, &mut users), Err(OLD_HEADER));
    }
}

#[test]
fn a_header_the_disk_refuses_is_said_not_to_be_stored() {
    let (disk, _, mut files) = mounted([&finished(), &finished()]);
    disk.0.borrow_mut().broken = COPY_BLOCKS..2 * COPY_BLOCKS;
    let machine = Machine::default();
    let refused = replace_header(&mut files, 1, &changed(), &machine);
    assert_eq!(refused, Err(NotReplaced::Device));
    assert!(disk.holds(&finished()));
    disk.0.borrow_mut().broken = 2 * COPY_BLOCKS..BLOCKS;
    let stored = replace_header(&mut files, 1, &changed(), &machine);
    assert_eq!(stored, Ok(()), "the next boot records it");
    disk.0.borrow_mut().broken = 0..BLOCKS;
    assert_eq!(superblock(&mut files).header_generation, 2);
}

#[test]
fn without_a_tpm_a_volume_that_takes_no_writes_is_only_read_unasked() {
    let (disk, users) = used(1);
    use_a_later_feature(&disk);
    let mut alone = owner(0);
    alone.header = Some((1, changed()));
    let machine = Machine::default();
    let mut files = open(disk.clone(), &held(&disk), &mut alone, &machine).unwrap();
    assert!(files.is_only_read());
    assert_eq!(superblock(&mut files).epoch, users.counter);
    assert_eq!(machine.said.borrow()[1..], [READ_ONLY, SERVED_TO_READ]);
    assert_eq!(alone.person.asked_to_read, [false], "the header is stored");
    assert!(disk.holds(&changed()));

    disk.0.borrow_mut().broken = 0..BLOCKS;
    let mut files = open(disk.clone(), &held(&disk), &mut alone, &machine).unwrap();
    assert!(files.is_only_read());
    assert_eq!(alone.person.asked_to_read, [false, true]);
    assert_eq!(alone.kept, [], "it moves no counter");
    let refused = replace_header(&mut files, 1, &changed(), &machine);
    assert_eq!(refused, Err(NotReplaced::Device));
}

#[test]
#[cfg_attr(miri, ignore = "a boot for each write takes too long")]
fn power_lost_at_any_write_of_a_new_header_leaves_one_that_opens() {
    let (one, two, three) = (finished(), changed(), after(&changed()));
    for (copies, place, next) in [
        ([&one[..], &one[..]], 0, &two),
        ([&one, &one], 1, &two),
        ([&one, &[]], 1, &two),
        ([&[], &one], 0, &two),
        ([&one, &two], 0, &three),
        ([&two, &one], 1, &three),
    ] {
        let mut old_and_new = [false; 2];
        let generation = |disk: &Ram| {
            let Held::Header([one, other]) = &held(disk) else {
                panic!("no header");
            };
            let copies = header::read([one, other], PARTITION).unwrap();
            copies.claims().generation()
        };
        for writes in 0.. {
            let (disk, users, mut files) = mounted(copies);
            let before = generation(&disk);
            disk.lose_power_after(writes);
            let done = replace_header(&mut files, place, next, &Machine::default());
            let whole = disk.0.borrow().writes_left > 0;
            let unflushed = disk.0.borrow().unflushed.len();
            for (order, keeps) in ORDERS.iter().enumerate() {
                let again = disk.after_power_loss(|at| keeps(at, unflushed));
                let is_new = generation(&again) > before;
                assert!(is_new || generation(&again) == before);
                assert!(is_new || done.is_err(), "{writes}: told and lost");
                old_and_new[usize::from(is_new)] = true;
                let reopened = boot(&again, &mut owner(users.counter));
                assert!(reopened.is_ok(), "{writes}, {order}: {reopened:?}");
            }
            if whole {
                break;
            }
        }
        assert_eq!(old_and_new, [true; 2]);
    }
}

#[test]
fn a_header_the_key_does_not_prove_opens_nothing() {
    let (disk, mut users) = used(1);
    users.key = 8;
    assert_eq!(boot(&disk, &mut users), Err(NO_HEADER));
    let (disk, mut users) = used(1);
    users.header = Some((0, vec![1; BLOCK]));
    assert_eq!(boot(&disk, &mut users), Err(NO_HEADER));
    assert!(disk.starts_with(0, &finished()) && disk.starts_with(1, &finished()));
}

#[test]
fn blocks_go_after_the_header_and_a_failing_disk_shows() {
    let disk = Ram::new();
    let mut blocks = Blocks(disk.clone());
    let written = [[1; BLOCK], [2; BLOCK], [3; BLOCK]];
    assert!(blocks.write(4, &written));
    assert_eq!(disk.0.borrow().blocks[2 * COPY_BLOCKS + 4..][..3], written);
    let mut read = [[0; BLOCK]; 3];
    assert!(blocks.read(4, &mut read));
    assert_eq!(read, written);
    for past in [BLOCKS as u64, u64::MAX / BLOCK_BYTES, u64::MAX] {
        assert!(!blocks.read(past, &mut read));
        assert!(!blocks.write(past, &written));
    }
    assert!(blocks.flush());
    disk.lose_power_after(0);
    assert!(!blocks.flush());
}

#[test]
fn each_reason_a_volume_does_not_mount_has_its_line() {
    for (error, line) in [
        (
            Error::Device,
            "files cannot mount the volume: the disk failed to read or write it",
        ),
        (
            Error::Refused(Refused::Corrupt),
            "files cannot mount the volume: it is damaged",
        ),
        (
            Error::Refused(Refused::Unsupported),
            "files cannot mount the volume: a newer release made it",
        ),
        (Error::Full, "files cannot mount the volume"),
    ] {
        assert_eq!(unmounted(error), line.as_bytes());
    }
}

/// A disk with a file, booted once more, and its `users`.
fn with_a_file() -> (Ram, Owner) {
    let (disk, mut users) = used(1);
    let system = Machine::default();
    let mut files = open(disk.clone(), &held(&disk), &mut users, &system).unwrap();
    files.create_with("/a", b"kept", 0).unwrap();
    (disk, users)
}

fn content(files: &mut Volume<Ram>) -> Vec<u8> {
    let (file, _) = files.lookup("/a").unwrap();
    let mut content = vec![0; 9];
    let len = files.read(file, 0, &mut content).unwrap();
    content.truncate(len);
    content
}

#[test]
fn a_disk_that_refuses_writes_is_only_read_once_the_person_agrees() {
    let (disk, mut users) = with_a_file();
    let counter = users.counter;
    disk.0.borrow_mut().broken = 0..BLOCKS;
    let before = disk.0.borrow().blocks.clone();
    assert_eq!(boot(&disk, &mut users), Err(NOT_WRITTEN));
    users.person.reads = true;
    let machine = Machine::default();
    let mut files = open(disk.clone(), &held(&disk), &mut users, &machine).unwrap();
    assert_eq!(content(&mut files), b"kept");
    assert_eq!(*machine.said.borrow(), [NOT_WRITTEN, SERVED_TO_READ]);
    assert_eq!(users.person.asked_to_read, [false; 2]);
    assert_eq!((users.counter, users.kept.len()), (counter, 2));

    disk.0.borrow_mut().broken = 0..0;
    let refused = files.create_with("/b", b"b", 0);
    assert_eq!(refused, Err(Error::ReadOnly), "the disk takes writes again");
    let refused = files.record_boot(counter + 1, 1);
    assert_eq!(refused, Err(Error::ReadOnly));
    let refused = replace_header(&mut files, 1, &changed(), &machine);
    assert_eq!(refused, Err(NotReplaced::Device));
    assert_eq!(disk.0.borrow().blocks, before);
    drop(files);
    assert_eq!(boot(&disk, &mut users), Ok(counter + 1));
    assert_eq!(users.counter, counter + 1);
}

#[test]
fn an_older_copy_is_no_less_out_of_step_on_a_disk_that_refuses_writes() {
    let (disk, mut users) = with_a_file();
    let earlier = disk.copy();
    for _ in 0..3 {
        boot(&disk, &mut users).unwrap();
    }
    earlier.0.borrow_mut().broken = 0..BLOCKS;
    users.person.reads = true;
    let recorded = superblock_of(&earlier).epoch;
    assert_eq!(boot(&earlier, &mut users), Err(OUT_OF_STEP));
    assert_eq!(users.person.asked_to_read, []);
    users.person.agrees = true;
    users.header = Some((0, changed()));
    assert_eq!(boot(&earlier, &mut users), Ok(recorded));
    assert_eq!(users.person.asked_to_read, [true]);
    assert!(earlier.holds(&finished()));
    users.person.agrees = false;
    assert_eq!(boot(&earlier, &mut users), Err(OUT_OF_STEP));
}

/// The superblock on `disk`, which a machine without a TPM reads.
fn superblock_of(disk: &Ram) -> Superblock {
    let disk = disk.copy();
    let mut files = open(
        disk.clone(),
        &held(&disk),
        &mut owner(0),
        &Machine::default(),
    );
    superblock(files.as_mut().unwrap())
}

#[test]
fn a_header_older_than_its_volume_is_not_even_read() {
    let (disk, mut users) = used(1);
    users.header = Some((0, changed()));
    boot(&disk, &mut users).unwrap();
    users.header = None;
    let old = finished();
    for place in [0, COPY_BLOCKS] {
        disk.0.borrow_mut().blocks[place..place + old.len().div_ceil(BLOCK)].as_flattened_mut()
            [..old.len()]
            .copy_from_slice(&old);
    }
    disk.0.borrow_mut().broken = 0..BLOCKS;
    users.person.reads = true;
    assert_eq!(boot(&disk, &mut users), Err(OLD_HEADER));
    assert_eq!(users.person.asked_to_read, []);
}

#[test]
fn a_disk_that_no_longer_reads_either_is_not_offered() {
    let (disk, mut users) = with_a_file();
    users.person.reads = true;
    disk.0.borrow_mut().broken = 0..BLOCKS;
    disk.0.borrow_mut().dies = true;
    let refused = boot(&disk, &mut users);
    assert_eq!(refused, Err(unmounted(Error::Device)));
    assert_eq!(users.person.asked_to_read, []);
}

/// The disk stops taking writes at each write of a boot, as one that wears out
/// then does, with what it had from before in its journal.
#[test]
#[cfg_attr(miri, ignore = "a boot for each write takes too long")]
fn a_disk_worn_out_at_any_write_of_a_boot_is_still_read() {
    for reseals in [None, Some(0)] {
        wears_out_at_each_write(reseals);
    }
}

fn wears_out_at_each_write(reseals: Option<usize>) {
    let (disk, before) = with_a_file();
    let mut told = [false; 2];
    for writes in 0.. {
        let disk = disk.copy();
        let mut users = owner(before.counter);
        users.header = Some((0, changed()));
        users.reseals = reseals;
        users.person.reads = true;
        disk.lose_power_after(writes);
        let mut has_asked = false;
        for _ in 0..2 {
            let system = Machine::default();
            let opened = open(disk.clone(), &held(&disk), &mut users, &system);
            let mut files = opened.unwrap_or_else(|refusal| panic!("{writes}: {refusal:?}"));
            if let Some(kept) = users.person.asked_to_read.pop() {
                assert!(kept || disk.starts_with(0, &changed()), "{writes}");
                told[usize::from(kept)] = true;
                has_asked = true;
            }
            assert_eq!(content(&mut files), b"kept", "{writes}");
        }
        if !has_asked {
            assert_eq!(told, [true; 2]);
            return;
        }
        disk.0.borrow_mut().writes_left = usize::MAX;
        assert!(boot(&disk, &mut users).is_ok(), "{writes}");
    }
}

#[test]
fn no_disk_counts_after_one_that_could_not_be_looked_at() {
    let made = core::cell::Cell::new(0);
    let looks = |looks: &[Result<Option<u8>, u8>]| {
        made.set(0);
        before_unseen(looks.iter().map(|look| {
            made.set(made.get() + 1);
            *look
        }))
    };
    assert_eq!(
        looks(&[Ok(None), Ok(Some(1)), Ok(Some(2))]),
        (vec![1, 2], None)
    );
    let unseen = [Ok(Some(1)), Err(8), Ok(Some(3)), Err(9)];
    assert_eq!(looks(&unseen), (vec![1], Some(8)));
    assert_eq!(made.get(), 4);
}
