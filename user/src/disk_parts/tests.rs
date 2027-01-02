use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use adkos_gpt::Slot;
use adkos_gpt::installed::{self, PARTITIONS};
use adkos_serve::block::Disk as _;

use super::*;

/// The sizes of the partitions of [`installed_disk`], in blocks.
const SIZES: [u64; PARTITIONS] = [64, 64, 64, 32, 100];

/// A disk in memory, whose blocks are zeros until they are written.
pub(super) struct Ram {
    /// The most blocks it moves at once.
    most: usize,
    blocks: RefCell<BTreeMap<u64, [u8; BLOCK]>>,
    /// The first block and the number of them in each transfer.
    moved: RefCell<Vec<(u64, u64)>>,
    /// How many more writes and flushes work.
    pub(super) left: Cell<Option<u32>>,
    pub(super) dead: Cell<bool>,
    /// The block that takes no write.
    pub(super) stuck: Cell<Option<u64>>,
    /// The block that cannot be read.
    pub(super) unread: Cell<Option<u64>>,
    /// The first block of each write, and `None` for a flush.
    pub(super) writes: RefCell<Vec<Option<u64>>>,
}

impl Default for Ram {
    fn default() -> Self {
        Self {
            most: MAX_SECTORS,
            blocks: RefCell::default(),
            moved: RefCell::default(),
            left: Cell::default(),
            dead: Cell::default(),
            stuck: Cell::default(),
            unread: Cell::default(),
            writes: RefCell::default(),
        }
    }
}

impl Driver for Rc<Ram> {
    fn most(&self) -> usize {
        self.most.saturating_mul(BLOCK)
    }

    fn transfer(&self, write: bool, sector: u64, data: &mut [u8]) -> bool {
        let (blocks, rest) = data.as_chunks_mut::<BLOCK>();
        assert!(rest.is_empty() && (1..=self.most).contains(&blocks.len()));
        if self.dead.get() || (write && !self.spend()) {
            return false;
        }
        let places = (sector..).zip(blocks.iter()).map(|(at, _)| at);
        let refused = if write { &self.stuck } else { &self.unread };
        if places.map(Some).any(|at| at == refused.get()) {
            return false;
        }
        if write {
            self.writes.borrow_mut().push(Some(sector));
        }
        self.moved.borrow_mut().push((sector, blocks.len() as u64));
        let mut held = self.blocks.borrow_mut();
        for (at, block) in (sector..).zip(blocks) {
            if write {
                held.insert(at, *block);
            } else {
                *block = held.get(&at).copied().unwrap_or([0; BLOCK]);
            }
        }
        true
    }

    fn flush(&self) -> bool {
        self.writes.borrow_mut().push(None);
        !self.dead.get() && self.spend()
    }
}

impl Ram {
    /// Whether one more write or flush works.
    fn spend(&self) -> bool {
        let left = self.left.get();
        self.left.set(left.map(|left| left.saturating_sub(1)));
        left != Some(0)
    }
}

#[derive(Default)]
struct Console(RefCell<Vec<Vec<u8>>>);

impl System for Console {
    fn random(&self, _: &mut [u8]) -> bool {
        false
    }

    fn date(&self) -> u64 {
        0
    }

    fn say(&self, line: &[u8]) {
        self.0.borrow_mut().push(line.into());
    }
}

pub(super) fn span(ram: &Rc<Ram>, start: u64, len: u64) -> Span<Rc<Ram>> {
    Span {
        client: Rc::new(Rc::clone(ram)),
        start,
        len,
    }
}

/// An installed disk with base slot B on trial, its sectors and where each
/// partition starts.
fn installed_disk() -> (Rc<Ram>, u64, [u64; PARTITIONS]) {
    changed_disk(|_| ())
}

/// The same disk, once `change` was made to the entries of its table.
fn changed_disk(
    change: impl FnOnce(&mut [u8; installed::TABLE]),
) -> (Rc<Ram>, u64, [u64; PARTITIONS]) {
    let mut parts = SIZES.map(|blocks| installed::Part {
        blocks,
        unique: [0; 16],
        attributes: 0,
    });
    for (part, id) in parts.iter_mut().zip(1..) {
        part.unique[..8].fill(id);
    }
    let trial = Slot {
        trying: true,
        successful: false,
        ..installed::CONFIRMED
    };
    parts[2].attributes = trial.attributes(0);
    let mut entries = [0; installed::TABLE];
    let (starts, sectors) = installed::table(&mut entries, &parts).unwrap();
    change(&mut entries);
    let ram = Rc::new(Ram::default());
    installed::seal(&mut span(&ram, 0, sectors), &entries, [9; 16]).unwrap();
    (ram, sectors, starts)
}

/// The token and the state of each base slot on the disk.
fn slots(ram: &Rc<Ram>, sectors: u64) -> [(u64, Slot); 2] {
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut span(ram, 0, sectors), &mut buffer).unwrap();
    let mut slots = table
        .slots()
        .map(|(_, slot)| (slot.token(), Slot::from_attributes(slot.attributes)));
    [slots.next().unwrap(), slots.next().unwrap()]
}

#[test]
fn a_driver_that_names_no_limit_moves_what_every_driver_does() {
    struct Plain;

    impl Driver for Plain {
        fn transfer(&self, _: bool, _: u64, _: &mut [u8]) -> bool {
            true
        }

        fn flush(&self) -> bool {
            true
        }
    }

    assert_eq!(Plain.most(), MAX_SECTORS * SECTOR);
}

#[test]
fn nothing_past_the_end_of_a_part_is_reached() {
    let ram = Rc::new(Ram::default());
    let part = span(&ram, 10, 20);
    assert_eq!(part.bytes(), 20 * BLOCK_BYTES);
    assert_eq!(adkos_gpt::Disk::last_block(&part), 19);
    for (block, count, inside) in [
        (0, 1, true),
        (0, 20, true),
        (19, 1, true),
        (20, 1, false),
        (19, 2, false),
        (0, 21, false),
        (u64::MAX - 9, 1, false),
        (u64::MAX, 1, false),
    ] {
        let mut data = vec![1; count * BLOCK];
        let before = ram.moved.borrow().len();
        assert_eq!(part.read_from(block, &mut data), inside, "{block}");
        assert_eq!(part.write_from(block, &data), inside);
        assert_eq!(ram.moved.borrow().len() > before, inside, "{block}");
    }
    let inside = |&(first, count): &(u64, u64)| first >= 10 && first + count <= 30;
    assert!(ram.moved.borrow().iter().all(inside));
    let far = span(&ram, u64::MAX, u64::MAX);
    for block in [0, 1] {
        assert!(!far.read_from(block, &mut [0; BLOCK]));
    }
    assert_eq!(far.bytes(), u64::MAX);
}

#[test]
fn a_long_transfer_goes_in_pieces_and_arrives_whole() {
    let pieces = [MAX_SECTORS, 2 * MAX_SECTORS]
        .into_iter()
        .flat_map(|most| [1, most - 1, most, most + 1, 3 * most + 3].map(|count| (most, count)));
    for (most, count) in pieces {
        let ram = Rc::new(Ram {
            most,
            ..Ram::default()
        });
        let mut part = span(&ram, 5, 4000);
        let written: Vec<u8> = (0..count * BLOCK)
            .map(|at| (at / 7).to_le_bytes()[0])
            .collect();
        let offset = 3 * BLOCK_BYTES;
        assert!(disk::Disk::write(&mut part, offset, &written));
        assert_eq!(ram.moved.borrow().len(), count.div_ceil(most));
        assert_eq!(ram.blocks.borrow().len(), count);
        assert!(ram.blocks.borrow().contains_key(&8));
        let mut read = vec![0; count * BLOCK];
        assert!(disk::Disk::read(&mut part, offset, &mut read));
        assert_eq!(read, written);
    }
}

#[test]
fn a_disk_without_a_table_is_used_whole() {
    let ram = Rc::new(Ram::default());
    let console = Console::default();
    let (disk, staging) = split(Rc::clone(&ram), 300, 1, &console);
    assert_eq!((disk.start, disk.len), (0, 300));
    assert!(staging.is_none() && console.0.borrow().is_empty());
}

#[test]
fn an_installed_disk_gives_its_data_and_staging_and_neither_reaches_the_other() {
    let (ram, sectors, starts) = installed_disk();
    let (data, staging) = split(Rc::clone(&ram), sectors, 0, &Console::default());
    let mut staging = staging.unwrap();
    assert_eq!((data.start, data.len), (starts[4], SIZES[4]));
    assert_eq!(staging.disk.sectors(), sectors);
    assert_eq!((staging.first, staging.sectors()), (starts[3], SIZES[3]));
    ram.moved.borrow_mut().clear();
    for block in [0, SIZES[4] - 1] {
        assert!(data.write_from(block, &[4; BLOCK]));
    }
    assert!(!data.write_from(SIZES[4], &[4; BLOCK]));
    for sector in [0, SIZES[3] - 1] {
        assert_eq!(staging.transfer(true, sector, &mut [3; BLOCK]), Ok(()));
    }
    assert!(staging.transfer(true, SIZES[3], &mut [3; BLOCK]).is_err());
    let moved = [
        (starts[4], 1),
        (starts[4] + SIZES[4] - 1, 1),
        (starts[3], 1),
        (starts[3] + SIZES[3] - 1, 1),
    ];
    assert_eq!(*ram.moved.borrow(), moved);
    let mut back = [0; BLOCK];
    assert_eq!(staging.transfer(false, 0, &mut back), Ok(()));
    assert_eq!(back, [3; BLOCK]);
}

#[test]
fn a_dead_disk_is_told_to_whoever_uses_a_part_of_it() {
    let (ram, sectors, _) = installed_disk();
    let (mut data, staging) = split(Rc::clone(&ram), sectors, 0, &Console::default());
    let mut staging = staging.unwrap();
    assert!(disk::Disk::flush(&mut data));
    assert!(adkos_gpt::Disk::flush(&mut data));
    assert_eq!(staging.flush(), Ok(()));
    ram.dead.set(true);
    assert!(!disk::Disk::flush(&mut data));
    assert!(!adkos_gpt::Disk::flush(&mut data));
    assert_eq!(staging.flush(), Err(Error::PeerClosed));
    let read = staging.transfer(false, 0, &mut [0; BLOCK]);
    assert_eq!(read, Err(Error::PeerClosed));
}

#[test]
fn a_partition_missing_repeated_or_overlapped_is_not_used() {
    const ENTRY: usize = 128;
    let entry = |index: usize| index * ENTRY..(index + 1) * ENTRY;
    let whole = |ram: &Rc<Ram>, sectors| {
        let (disk, staging) = split(Rc::clone(ram), sectors, 0, &Console::default());
        assert!(staging.is_none());
        (disk.start, disk.len) == (0, sectors)
    };
    let (ram, sectors, _) = changed_disk(|entries| entries[entry(4)].fill(0));
    assert!(whole(&ram, sectors));
    for (from, to) in [(4, 5), (4, 0)] {
        let (ram, sectors, _) =
            changed_disk(|entries| entries.copy_within(entry(from), entry(to).start));
        assert!(whole(&ram, sectors));
    }
    let (ram, sectors, _) = changed_disk(|entries| entries[entry(3)].fill(0));
    assert!(!whole(&ram, sectors));
    let (ram, sectors, _) = changed_disk(|entries| entries.copy_within(entry(3), entry(5).start));
    assert!(!whole(&ram, sectors));
    let (ram, sectors, _) = changed_disk(|entries| {
        let first = entry(4).start + 32;
        entries.copy_within(first..first + 8, entry(3).start + 40);
    });
    assert!(whole(&ram, sectors));
}

#[test]
fn only_the_slot_on_trial_that_booted_is_confirmed() {
    let (ram, sectors, _) = installed_disk();
    let [slot_a, (token, trial)] = slots(&ram, sectors);
    let others = [slot_a.0, token + 1, 0, u64::MAX];
    let others = &others[..if cfg!(miri) { 2 } else { others.len() }];
    let written = ram.blocks.borrow().clone();
    for &other in others {
        let console = Console::default();
        split(Rc::clone(&ram), sectors, other, &console);
        assert!(*ram.blocks.borrow() == written, "token {other}");
        assert!(console.0.borrow().is_empty());
    }
    let confirmed = [slot_a, (token, trial.confirmed())];
    let console = Console::default();
    split(Rc::clone(&ram), sectors, token, &console);
    assert_eq!(slots(&ram, sectors), confirmed);
    split(Rc::clone(&ram), sectors, token, &console);
    assert_eq!(*console.0.borrow(), [b"files confirmed base slot 2"]);
}

#[test]
fn a_disk_that_fails_while_a_slot_is_confirmed_keeps_both_slots() {
    let (installed, sectors, _) = installed_disk();
    let [slot_a, (token, trial)] = slots(&installed, sectors);
    for works in (0..).step_by(if cfg!(miri) { 4 } else { 1 }) {
        let ram = Rc::new(Ram {
            blocks: installed.blocks.clone(),
            ..Ram::default()
        });
        let console = Console::default();
        ram.left.set(Some(works));
        split(Rc::clone(&ram), sectors, token, &console);
        let spared = ram.left.replace(None) != Some(0);
        let [after_a, (after, slot)] = slots(&ram, sectors);
        assert_eq!((after_a, after), (slot_a, token));
        assert!(slot == trial || slot == trial.confirmed());
        if spared {
            break;
        }
        let said = console.0.borrow();
        if *said == [b"files confirmed base slot 2"] {
            assert_eq!(slot, trial.confirmed());
        } else {
            assert_eq!(*said, [b"files cannot confirm the base slot"]);
        }
    }
}
