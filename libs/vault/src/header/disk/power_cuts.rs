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

/// A header longer than one unit.
fn header() -> Header {
    let mut header = Header::new(Suite::AesXts, [9; 32], 4096);
    assert!(header.set_record(Kind::Boot, 0, vec![3; 2 * UNIT]));
    header
}

fn copies(disk: &mut Cut) -> [Vec<u8>; 2] {
    match find(disk) {
        Some(Held::Header(copies)) => copies,
        other => panic!("{other:?}"),
    }
}

/// Sets a disk up as `files` does: the first header, the file system and
/// then the finished header in both copies.
fn set_up(disk: &mut Cut) -> bool {
    let first = header().encode_first(&KEY).unwrap();
    let begun = read([&[], &first], u64::MAX).unwrap();
    let begun = begun.prove(&KEY).unwrap();
    let mut ready = header();
    ready.state = State::Ready;
    let (place, finished) = begun.replace(&ready, &KEY).unwrap();
    assert_eq!(place, 0);
    let both = read([&finished, &first], u64::MAX).unwrap();
    let (other, repaired) = both.prove(&KEY).unwrap().repair().unwrap();
    assert_eq!(other, 1);
    begin(disk, &first) && store(disk, place, &finished) && store(disk, other, repaired)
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
    old.generation = 9;
    let bytes = old.encode(&KEY).unwrap();
    assert!(store(&mut disk, 0, &bytes) && store(&mut disk, 1, &bytes));
    disk.bytes
}

#[test]
fn a_whole_setup_leaves_the_finished_header_in_both_copies() {
    let mut disk = Cut::new(earlier(), usize::MAX);
    assert!(set_up(&mut disk));
    let found = asks(&mut disk).unwrap();
    assert_eq!((found.generation(), found.state), (2, State::Ready));
    let (first, second) = disk.bytes.split_at(COPY);
    assert!(first == second);
    let used = found.encode(&KEY).unwrap().len();
    assert!(first[used..].iter().all(|byte| *byte == 0));
}

#[test]
fn a_cut_setup_still_asks_for_a_setup() {
    let start = {
        let mut disk = Cut::new(earlier(), usize::MAX);
        assert!(mark_scratch(&mut disk));
        disk.bytes
    };
    let sectors = 2 * UNIT / SECTOR + 3 * COPY / SECTOR;
    let near = |step: usize| {
        let step = step * COPY / SECTOR + 2 * UNIT / SECTOR;
        step.saturating_sub(20)..step + 40
    };
    for writes in (0..3).flat_map(near).chain([sectors - 1, sectors + 1]) {
        let mut disk = Cut::new(start.clone(), writes);
        let done = set_up(&mut disk);
        assert_eq!(done, writes > sectors, "{writes}");
        disk.writes_left = usize::MAX;
        match asks(&mut disk) {
            Some(header) => assert_eq!(header.generation(), 2),
            None => assert!(set_up(&mut disk), "{writes}"),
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
    for writes in 1..=16 {
        let mut disk = Cut::new(earlier(), writes);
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
    assert!(both.iter().all(|copy| copy.len() == 3 * UNIT));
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
    assert!(store(&mut disk, 1, &most));
    assert!(disk.bytes[2 * COPY - UNIT..].iter().all(|byte| *byte == 0));
    assert!(disk.bytes[..COPY].iter().all(|byte| *byte == 0xee));
    assert!(!store(&mut disk, 0, &vec![1; MAX_HEADER + 1]));
    assert!(!store(&mut disk, 0, &[]));
    assert!(!store(&mut disk, 2, &[1]));
    assert!(disk.bytes[..COPY].iter().all(|byte| *byte == 0xee));
}

#[test]
fn a_write_or_flush_the_disk_refuses_is_a_header_not_stored() {
    /// Refuses the write at this offset, or the flush.
    struct Refusing(Option<u64>);
    impl Disk for Refusing {
        fn read(&mut self, _: u64, _: &mut [u8]) -> bool {
            true
        }
        fn write(&mut self, offset: u64, _: &[u8]) -> bool {
            self.0 != Some(offset)
        }
        fn flush(&mut self) -> bool {
            self.0.is_some()
        }
    }
    assert!(store(&mut Refusing(Some(1)), 0, &[1]));
    for refused in [Some(0), Some(4096), Some((1 << 20) - 4096), None] {
        assert!(!store(&mut Refusing(refused), 0, &[1]), "{refused:?}");
    }
}
