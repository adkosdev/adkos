#![allow(
    clippy::arithmetic_side_effects,
    reason = "sizes and offsets the test sets itself"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use super::super::{Header, Kind, State, Suite, read};
use super::*;
use crate::Key;

const KEY: Key = [7; 64];
const SECTOR: usize = 512;
const PARTITION: u64 = FILE_SYSTEM + 4096;
/// The record that makes a header longer than one unit; Miri hashes slowly.
const RECORD: usize = if cfg!(miri) { UNIT } else { 2 * UNIT };
/// Miri, far slower, tries one in this many places to lose power.
const MIRI_STRIDE: usize = if cfg!(miri) { 23 } else { 1 };

/// A disk that loses power after `writes_left` sectors, and fails to read
/// the copy `bad`.
struct Cut {
    bytes: Vec<u8>,
    writes_left: usize,
    bad: Option<usize>,
}

impl Cut {
    fn new(bytes: Vec<u8>, writes_left: usize) -> Self {
        Self {
            bytes,
            writes_left,
            bad: None,
        }
    }

    fn whole() -> Self {
        Self::new(vec![0xee; 2 * COPY], usize::MAX)
    }
}

impl Disk for Cut {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool {
        let at = usize::try_from(offset).unwrap();
        assert!(at.is_multiple_of(UNIT) && data.len().is_multiple_of(UNIT) && !data.is_empty());
        data.copy_from_slice(&self.bytes[at..at + data.len()]);
        self.bad != Some(at / COPY)
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> bool {
        let at = usize::try_from(offset).unwrap();
        assert!(at.is_multiple_of(UNIT) && data.len().is_multiple_of(UNIT) && !data.is_empty());
        for (index, sector) in data.chunks(SECTOR).enumerate() {
            if self.writes_left == 0 {
                return false;
            }
            self.writes_left -= 1;
            self.bytes[at + index * SECTOR..][..SECTOR].copy_from_slice(sector);
        }
        true
    }

    fn flush(&mut self) -> bool {
        self.writes_left != 0
    }
}

fn is_all(bytes: &[u8], byte: u8) -> bool {
    bytes == vec![byte; bytes.len()]
}

/// A header longer than one unit.
fn header() -> Header {
    let mut header = Header::new(Suite::AesXts, [9; 32], 4096);
    assert!(header.set_record(Kind::Boot, 0, vec![3; RECORD]));
    header
}

fn copies(disk: &mut Cut) -> [Vec<u8>; 2] {
    match find(disk) {
        Some(Held::Header(copies)) => copies,
        other => panic!("{other:?}"),
    }
}

/// The headers a setup writes, made once for all the disks of a test.
struct Setup {
    first: Vec<u8>,
    finished: Vec<u8>,
}

impl Setup {
    fn new() -> Self {
        let first = header().encode_first(&KEY).unwrap();
        let begun = read([&[], &first], u64::MAX).unwrap();
        let begun = begun.prove(&KEY).unwrap();
        let mut ready = header();
        ready.state = State::Ready;
        let (place, finished) = begun.replace(&ready, &KEY).unwrap();
        assert_eq!(place, 0);
        let both = read([&finished, &first], u64::MAX).unwrap();
        let both = both.prove(&KEY).unwrap();
        assert_eq!(both.repair(), Some((1, &finished[..])));
        Self { first, finished }
    }

    /// Sets `disk` up as `files` does: the first header, the file system and
    /// then the finished header in both copies.
    fn run(&self, disk: &mut Cut) -> bool {
        begin(disk, &self.first) && store_both(disk, 0, &self.finished) == Stored::Whole
    }
}

/// What a disk asks for: a setup (`None`), or the volume it holds.
fn asks(disk: &mut Cut) -> Option<Header> {
    let found = find(disk);
    if found == Some(Held::Scratch)
        || found
            .as_ref()
            .is_some_and(|held| held.is_unfinished(PARTITION))
    {
        return None;
    }
    let Some(Held::Header([first, second])) = found else {
        panic!("a disk with no way out: {found:?}");
    };
    let copies = read([&first, &second], u64::MAX).unwrap();
    let header = copies.prove(&KEY).unwrap().header().clone();
    assert_eq!(header.state, State::Ready);
    Some(header)
}

/// A volume of an earlier installation, at a generation above a new one's.
fn earlier() -> Vec<u8> {
    let mut disk = Cut::whole();
    let mut old = header();
    (old.generation, old.state) = (9, State::Ready);
    let bytes = old.encode(&KEY).unwrap();
    assert_eq!(store_both(&mut disk, 0, &bytes), Stored::Whole);
    disk.bytes
}

#[test]
fn a_whole_setup_leaves_the_finished_header_in_both_copies() {
    let mut disk = Cut::new(earlier(), usize::MAX);
    assert!(Setup::new().run(&mut disk));
    let found = asks(&mut disk).unwrap();
    assert_eq!((found.generation(), found.state), (2, State::Ready));
    let (first, second) = disk.bytes.split_at(COPY);
    assert!(first == second);
    let used = found.encode(&KEY).unwrap().len();
    assert!(is_all(&first[used..], 0));
}

#[test]
fn a_cut_setup_still_asks_for_a_setup() {
    let start = {
        let mut disk = Cut::new(earlier(), usize::MAX);
        assert!(mark_scratch(&mut disk));
        disk.bytes
    };
    let setup = Setup::new();
    let sectors = 2 * UNIT / SECTOR + 3 * COPY / SECTOR;
    let near = |step: usize| {
        let step = step * COPY / SECTOR + 2 * UNIT / SECTOR;
        step.saturating_sub(20)..step + 40
    };
    let cuts = (0..3).flat_map(near).step_by(MIRI_STRIDE);
    for writes in cuts.chain([sectors - 1, sectors + 1]) {
        let mut disk = Cut::new(start.clone(), writes);
        let done = setup.run(&mut disk);
        assert_eq!(done, writes > sectors, "{writes}");
        disk.writes_left = usize::MAX;
        match asks(&mut disk) {
            Some(header) => assert_eq!(header.generation(), 2),
            None => assert!(setup.run(&mut disk), "{writes}"),
        }
    }
}

#[test]
fn only_a_header_being_made_is_an_unfinished_setup() {
    let being_made = header().encode_first(&KEY).unwrap();
    let begun = read([&[], &being_made], PARTITION).unwrap();
    let mut ready = header();
    ready.state = State::Ready;
    let (_, ready) = begun.prove(&KEY).unwrap().replace(&ready, &KEY).unwrap();
    let held = |first: &[u8], second: &[u8]| Held::Header([first.to_vec(), second.to_vec()]);
    assert!(held(&[], &being_made).is_unfinished(PARTITION));
    assert!(!held(&ready, &being_made).is_unfinished(PARTITION));
    assert!(!held(&[], &being_made).is_unfinished(FILE_SYSTEM));
    assert!(!Held::Scratch.is_unfinished(PARTITION));
}

#[test]
fn a_file_system_takes_the_whole_blocks_past_the_header() {
    assert_eq!(file_system_len(FILE_SYSTEM + 4096 + 4095), Some(4096));
    for none in [0, FILE_SYSTEM - 1, FILE_SYSTEM, FILE_SYSTEM + 4095] {
        assert_eq!(file_system_len(none), None);
    }
    assert_eq!(
        file_system_len(u64::MAX),
        Some(u64::MAX - FILE_SYSTEM - 4095)
    );
}

#[test]
fn a_mark_cut_after_its_first_sector_hides_the_old_volume() {
    let old = earlier();
    for writes in 1..=16 {
        let mut disk = Cut::new(old.clone(), writes);
        assert!(!mark_scratch(&mut disk));
        assert_eq!(find(&mut disk), Some(Held::Scratch), "{writes}");
    }
}

#[test]
fn what_a_disk_holds_is_told_by_its_start() {
    let mut disk = Cut::whole();
    assert_eq!(find(&mut disk), Some(Held::Unknown));
    for magic in OLDER {
        disk.bytes[..magic.len()].copy_from_slice(magic);
        assert_eq!(find(&mut disk), Some(Held::Older));
    }
    assert!(mark_scratch(&mut disk));
    assert_eq!(find(&mut disk), Some(Held::Scratch));
}

#[test]
fn a_copy_the_disk_cannot_read_leaves_the_other() {
    let mut disk = Cut::new(earlier(), usize::MAX);
    let both = copies(&mut disk);
    assert!(both.iter().all(|copy| copy.len() == RECORD + UNIT));
    for bad in [0, 1] {
        disk.bad = Some(bad);
        let found = copies(&mut disk);
        assert_eq!(found[bad], []);
        assert_eq!(found[1 - bad], both[1 - bad]);
    }
}

#[test]
fn a_disk_that_reads_nothing_holds_nothing_known() {
    struct Dead;
    impl Disk for Dead {
        fn read(&mut self, _: u64, _: &mut [u8]) -> bool {
            false
        }
        fn write(&mut self, _: u64, _: &[u8]) -> bool {
            false
        }
        fn flush(&mut self) -> bool {
            false
        }
    }
    assert_eq!(find(&mut Dead), None);
    assert!(!mark_scratch(&mut Dead));
}

#[test]
fn only_a_header_that_fits_is_stored_in_a_copy() {
    let mut disk = Cut::whole();
    let most = vec![1; MAX_HEADER];
    assert_eq!(store(&mut disk, 1, &most), Stored::Whole);
    assert!(is_all(&disk.bytes[2 * COPY - UNIT..], 0));
    assert!(is_all(&disk.bytes[..COPY], 0xee));
    for (place, bytes) in [(0, &vec![1; MAX_HEADER + 1][..]), (0, &[]), (2, &[1])] {
        assert_eq!(store(&mut disk, place, bytes), Stored::Failed);
    }
    assert!(is_all(&disk.bytes[..COPY], 0xee));
}

/// A disk that refuses to write the units that hold these offsets.
struct Worn {
    disk: Cut,
    refused: Vec<usize>,
    flushes: bool,
}

impl Worn {
    /// A disk that holds `bytes` and then wears out.
    fn new(bytes: Vec<u8>, refused: &[usize]) -> Self {
        Self {
            disk: Cut::new(bytes, usize::MAX),
            refused: refused.to_vec(),
            flushes: true,
        }
    }
}

impl Disk for Worn {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool {
        self.disk.read(offset, data)
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> bool {
        let at = usize::try_from(offset).unwrap();
        let hit = self
            .refused
            .iter()
            .any(|bad| (at..at + data.len()).contains(bad));
        !hit && self.disk.write(offset, data)
    }

    fn flush(&mut self) -> bool {
        self.flushes
    }
}

#[test]
fn a_worn_block_never_costs_the_header_the_other_copy_holds() {
    let mut changed = header();
    (changed.generation, changed.state) = (10, State::Ready);
    let bytes = changed.encode(&KEY).unwrap();
    let old = earlier();
    let last = COPY - UNIT;
    for (refused, stored, generation) in [
        (&[][..], Stored::Whole, 10),
        (&[last], Stored::OldLeft, 10),
        (&[COPY], Stored::OldLeft, 10),
        (&[COPY + last], Stored::OldLeft, 10),
        (&[last, COPY], Stored::OldLeft, 10),
        (&[0], Stored::Failed, 9),
        (&[RECORD], Stored::Failed, 9),
    ] {
        let mut disk = Worn::new(old.clone(), refused);
        assert_eq!(store_both(&mut disk, 0, &bytes), stored, "{refused:?}");
        let found = asks(&mut disk.disk).unwrap();
        assert_eq!(found.generation(), generation, "{refused:?}");
    }
}

#[test]
fn a_refused_first_copy_leaves_the_other_untouched() {
    let mut disk = Worn::new(earlier(), &[COPY]);
    let before = disk.disk.bytes[..COPY].to_vec();
    assert_eq!(store_both(&mut disk, 1, &[1]), Stored::Failed);
    assert!(disk.disk.bytes[..COPY] == before);
    disk.refused.clear();
    disk.flushes = false;
    assert_eq!(store_both(&mut disk, 1, &[1]), Stored::Failed);
    assert!(disk.disk.bytes[..COPY] == before);
}

#[test]
fn zeros_go_on_past_a_worn_block() {
    let mut disk = Worn::new(earlier(), &[UNIT]);
    assert_eq!(store(&mut disk, 0, &[1]), Stored::OldLeft);
    let copy = &disk.disk.bytes[..COPY];
    assert!(copy[UNIT..2 * UNIT].iter().any(|byte| *byte != 0));
    assert!(is_all(&copy[2 * UNIT..], 0));
}

#[test]
fn a_setup_ends_with_one_finished_copy_on_a_worn_disk() {
    let first = header().encode_first(&KEY).unwrap();
    let mut ready = header();
    ready.state = State::Ready;
    let finished = ready.finish(&first, u64::MAX, &KEY).unwrap();
    let mut disk = Worn::new(earlier(), &[COPY + 100 * UNIT]);
    assert!(begin(&mut disk, &first));
    assert_eq!(store_both(&mut disk, 0, &finished), Stored::OldLeft);
    assert_eq!(asks(&mut disk.disk).unwrap().state, State::Ready);
}

#[test]
fn a_copy_that_is_not_whole_takes_one_unit() {
    let mut disk = Cut::new(earlier(), usize::MAX);
    let whole = copies(&mut disk);
    let most = if cfg!(miri) { 8 * UNIT } else { MAX_HEADER };
    let longest = u32::try_from(most - 48).unwrap();
    disk.bytes[24..28].copy_from_slice(&longest.to_le_bytes());
    let found = copies(&mut disk);
    assert_eq!((found[0].len(), &found[1]), (UNIT, &whole[1]));
    assert!(read([&found[0], &found[1]], PARTITION).is_ok());
}
