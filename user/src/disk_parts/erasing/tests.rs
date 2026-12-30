#![cfg(not(miri))]

use alloc::rc::Rc;
use alloc::vec;

use adkos_gpt::ESP;
use adkos_gpt::installed::{self, PARTITIONS, Part};
use adkos_vault::header::COPY;
use adkos_vault::header::disk::{Disk as _, SCRATCH, mark_scratch};

use super::super::tests::{Ram, span};
use super::*;

/// What starts the header of a volume in the oldest format, which is all it
/// takes to tell that there is one.
const HEADER: &[u8] = b"adkos-crypt\0";
/// The sizes of the partitions of [`installed_disk`], in blocks.
const SIZES: [u64; PARTITIONS] = [64, 64, 64, 32, HEADERS + 100];
const GUID: [u8; 16] = [7; 16];

/// A disk whose table has [`SIZES`], the partitions of `kinds` a data one too,
/// its sectors and where each partition starts.
fn installed_disk(kinds: &[usize]) -> (Rc<Ram>, u64, [u64; PARTITIONS]) {
    let mut sizes = SIZES;
    for &index in kinds {
        sizes[index] = HEADERS + 8;
    }
    let parts = sizes.map(|blocks| Part {
        blocks,
        unique: [1; 16],
        attributes: 0,
    });
    let mut entries = [0; TABLE];
    let (starts, sectors) = installed::table(&mut entries, &parts).unwrap();
    for &index in kinds {
        let (entries, _) = entries.as_chunks_mut::<{ TABLE / installed::ENTRIES }>();
        entries[index][..16].copy_from_slice(&DATA);
    }
    let ram = Rc::new(Ram::default());
    seal(&mut span(&ram, 0, sectors), &entries, [9; 16]).unwrap();
    (ram, sectors, starts)
}

fn bytes(blocks: u64) -> usize {
    usize::try_from(blocks).unwrap().checked_mul(BLOCK).unwrap()
}

/// Fills the `blocks` from `start` with ones, which begin like a header.
fn fill(ram: &Rc<Ram>, start: u64, blocks: u64) {
    let mut ones = vec![1; bytes(blocks)];
    ones[..HEADER.len()].copy_from_slice(HEADER);
    assert!(span(ram, start, blocks).write_from(0, &ones));
}

/// How many of the `blocks` from `start` are only zeros.
fn cleared(ram: &Rc<Ram>, start: u64, blocks: u64) -> usize {
    let mut held = vec![1; bytes(blocks)];
    assert!(span(ram, start, blocks).read_from(0, &mut held));
    let (blocks, _) = held.as_chunks::<BLOCK>();
    blocks.iter().filter(|&&block| block == [0; BLOCK]).count()
}

/// How many partitions the table of the disk holds, `None` without a table.
fn partitions(ram: &Rc<Ram>, sectors: u64) -> Option<usize> {
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut span(ram, 0, sectors), &mut buffer)?;
    Some(
        (0..installed::ENTRIES)
            .filter_map(|at| table.partition(at))
            .count(),
    )
}

#[test]
fn erasing_a_disk_leaves_no_header_of_any_volume_and_an_empty_table() {
    let (ram, sectors, starts) = installed_disk(&[1]);
    for start in [starts[1], starts[4]] {
        fill(&ram, start, HEADERS + 8);
    }
    assert_eq!(partitions(&ram, sectors), Some(PARTITIONS));
    assert_eq!(contents(&ram, sectors), Contents::Volume);

    assert_eq!(erase(&ram, sectors, GUID), Some(Contents::Volume));

    for start in [starts[1], starts[4]] {
        assert_eq!(cleared(&ram, start, HEADERS + 8) as u64, HEADERS);
    }
    assert_eq!(partitions(&ram, sectors), Some(0));
    assert_eq!(contents(&ram, sectors), Contents::None);
    let mut backup = [0; BLOCK];
    assert!(span(&ram, 0, sectors).read_from(sectors - 1, &mut backup));
    assert!(backup.starts_with(b"EFI PART"));
    assert_eq!(backup[56..72], GUID);
}

#[test]
fn a_volume_that_takes_a_whole_disk_is_erased() {
    let (ram, sectors) = (Rc::new(Ram::default()), HEADERS + 200);
    fill(&ram, 0, sectors);
    assert_eq!(contents(&ram, sectors), Contents::Volume);
    assert_eq!(erase(&ram, sectors, GUID), Some(Contents::Volume));
    assert_eq!(cleared(&ram, 34, HEADERS - 34) as u64, HEADERS - 34);
    assert_eq!(contents(&ram, sectors), Contents::None);
    assert_eq!(partitions(&ram, sectors), Some(0));
}

#[test]
fn a_data_partition_shorter_than_its_headers_is_erased_to_its_end_only() {
    let mut entries = [0; TABLE];
    let first = 2 * HEADERS;
    let next = first + 11;
    for (index, (kind, places)) in [(DATA, (first, next - 1)), (ESP, (next, next + 7))]
        .into_iter()
        .enumerate()
    {
        adkos_gpt::entry(&mut entries, index, kind, [1; 16], places, 0).unwrap();
    }
    let (ram, sectors) = (Rc::new(Ram::default()), first + 100);
    seal(&mut span(&ram, 0, sectors), &entries, [9; 16]).unwrap();
    fill(&ram, first, 19);
    assert_eq!(erase(&ram, sectors, GUID), Some(Contents::Volume));
    assert_eq!(cleared(&ram, first, 11), 11);
    assert_eq!(cleared(&ram, next, 8), 0);
}

#[test]
fn only_a_header_or_a_disk_that_cannot_be_read_counts_as_a_volume() {
    let (ram, sectors, starts) = installed_disk(&[]);
    let data = |ram| span(ram, starts[4], SIZES[4]);
    assert_eq!(contents(&ram, sectors), Contents::None);
    assert!(mark_scratch(&mut data(&ram)));
    assert_eq!(contents(&ram, sectors), Contents::None);
    let mut start = vec![0; disk_unit()];
    assert!(data(&ram).read(0, &mut start) && start.starts_with(SCRATCH));
    let mut second = vec![0; disk_unit()];
    second[..HEADER.len()].copy_from_slice(HEADER);
    assert!(data(&ram).write(COPY as u64, &second));
    assert_eq!(contents(&ram, sectors), Contents::Volume);
    ram.dead.set(true);
    assert_eq!(contents(&ram, sectors), Contents::Unlisted);
}

const fn disk_unit() -> usize {
    adkos_vault::header::disk::UNIT
}

#[test]
fn power_lost_at_any_write_keeps_the_table_until_no_header_is_left() {
    let (whole, mut cuts, mut kept) = (u32::MAX, 0, 0);
    for left in (0..whole).step_by(5) {
        let (ram, sectors, starts) = installed_disk(&[1]);
        for start in [starts[1], starts[4]] {
            fill(&ram, start, HEADERS);
        }
        ram.left.set(Some(left));
        let erased = erase(&ram, sectors, GUID);
        ram.left.set(None);
        if erased.is_some() {
            break;
        }
        cuts += 1;
        let clean = [starts[1], starts[4]]
            .iter()
            .all(|&start| cleared(&ram, start, HEADERS) as u64 == HEADERS);
        if !clean {
            kept += 1;
            assert_eq!(partitions(&ram, sectors), Some(PARTITIONS), "{left}");
        }
        assert!(erase(&ram, sectors, GUID).is_some());
        assert_eq!(partitions(&ram, sectors), Some(0));
        for start in [starts[1], starts[4]] {
            assert_eq!(cleared(&ram, start, HEADERS) as u64, HEADERS, "{left}");
        }
    }
    assert!(kept > 0 && cuts > kept);
}

#[test]
fn a_header_copy_the_disk_refuses_to_clear_keeps_the_table_and_clears_the_other() {
    let (ram, sectors, starts) = installed_disk(&[]);
    let start = starts[4];
    fill(&ram, start, HEADERS);
    ram.stuck.set(Some(start));
    assert_eq!(erase(&ram, sectors, GUID), None);
    assert_eq!(partitions(&ram, sectors), Some(PARTITIONS));
    let copy = (COPY / BLOCK) as u64;
    assert_eq!(cleared(&ram, start + copy, copy) as u64, copy);
}

/// Zeroes the copy of the table at the `end` of the disk, 0 or 1.
fn lose_table(ram: &Rc<Ram>, sectors: u64, end: usize) {
    let ends = installed::ENDS;
    let zeros = vec![0; bytes(ends)];
    let start = [0, sectors.checked_sub(ends).unwrap()][end];
    assert!(span(ram, start, ends).write_from(0, &zeros));
}

/// Checks that the disk is said, before it is erased and after, to hold maybe a
/// volume that was not found.
fn assert_unlisted(ram: &Rc<Ram>, sectors: u64) {
    assert_eq!(contents(ram, sectors), Contents::Unlisted);
    assert_eq!(erase(ram, sectors, GUID), Some(Contents::Unlisted));
}

#[test]
fn a_disk_whose_table_is_gone_is_said_to_hold_maybe_a_volume() {
    let (ram, sectors, starts) = installed_disk(&[]);
    fill(&ram, starts[4], HEADERS);
    lose_table(&ram, sectors, 0);
    lose_table(&ram, sectors, 1);
    assert_unlisted(&ram, sectors);
    assert_eq!(cleared(&ram, starts[4], HEADERS), 0);
}

#[test]
fn a_table_that_cannot_be_read_is_never_taken_for_no_table() {
    for unread in [1, installed::ENDS - 1] {
        let (ram, sectors, starts) = installed_disk(&[]);
        fill(&ram, starts[4], HEADERS);
        lose_table(&ram, sectors, 1);
        ram.unread.set(Some(unread));
        assert_unlisted(&ram, sectors);
    }
    let (ram, sectors, starts) = installed_disk(&[]);
    fill(&ram, starts[4], HEADERS);
    ram.unread.set(Some(sectors - 1));
    assert_unlisted(&ram, sectors);
    assert_eq!(cleared(&ram, starts[4], HEADERS) as u64, HEADERS);
}

#[test]
fn a_volume_that_only_one_copy_of_the_table_lists_is_erased() {
    for old in [0, 1] {
        let (ram, sectors, starts) = installed_disk(&[]);
        fill(&ram, starts[4], HEADERS);
        let ends = installed::ENDS;
        let start = [0, sectors - ends][old];
        let mut copy = vec![0; bytes(ends)];
        assert!(span(&ram, start, ends).read_from(0, &mut copy));
        seal(&mut span(&ram, 0, sectors), &[0; TABLE], [9; 16]).unwrap();
        assert_eq!(contents(&ram, sectors), Contents::None);
        assert!(span(&ram, start, ends).write_from(0, &copy));
        assert_eq!(contents(&ram, sectors), Contents::Volume);
        assert_eq!(erase(&ram, sectors, GUID), Some(Contents::Volume));
        assert_eq!(cleared(&ram, starts[4], HEADERS) as u64, HEADERS);
    }
}

#[test]
fn a_disk_copied_onto_one_of_another_size_still_lists_its_volume() {
    let (ram, sectors, starts) = installed_disk(&[]);
    fill(&ram, starts[4], HEADERS);
    let larger = sectors + 5000;
    assert_eq!(contents(&ram, larger), Contents::Volume);
    assert_eq!(erase(&ram, larger, GUID), Some(Contents::Volume));
    assert_eq!(cleared(&ram, starts[4], HEADERS) as u64, HEADERS);

    let (ram, _, starts) = installed_disk(&[1]);
    fill(&ram, starts[1], HEADERS);
    let smaller = starts[4] + 100;
    assert_eq!(erase(&ram, smaller, GUID), Some(Contents::Volume));
    assert_eq!(cleared(&ram, starts[1], HEADERS) as u64, HEADERS);
}

#[test]
fn a_disk_too_small_for_a_second_header_copy_is_empty_once_erased() {
    let (ram, sectors) = (Rc::new(Ram::default()), 2 * installed::ENDS);
    assert_eq!(contents(&ram, sectors), Contents::Unlisted);
    assert_eq!(erase(&ram, sectors, GUID), Some(Contents::Unlisted));
    assert_eq!(contents(&ram, sectors), Contents::None);
}

#[test]
fn a_disk_with_one_header_copy_that_cannot_be_read_may_hold_a_volume() {
    for place in [0, COPY / BLOCK] {
        let (ram, sectors, starts) = installed_disk(&[]);
        assert_eq!(contents(&ram, sectors), Contents::None);
        ram.unread.set(Some(starts[4] + place as u64));
        assert_eq!(contents(&ram, sectors), Contents::Volume, "{place}");
    }
}

#[test]
fn no_header_waits_in_the_disks_cache_when_its_table_goes() {
    let (ram, sectors, starts) = installed_disk(&[1]);
    ram.writes.borrow_mut().clear();
    assert_eq!(erase(&ram, sectors, GUID), Some(Contents::None));
    let writes = ram.writes.borrow();
    let last_header = writes
        .iter()
        .rposition(|&at| at.is_some_and(|at| at >= starts[1] && at < sectors - installed::ENDS));
    let table = writes.iter().position(|&at| at == Some(0)).unwrap();
    let between = &writes[last_header.unwrap()..table];
    assert!(between.contains(&None), "{between:?}");
    assert_eq!(writes.last(), Some(&None));
}
