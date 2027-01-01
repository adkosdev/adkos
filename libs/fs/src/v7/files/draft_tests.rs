//! Files made aside that are in memory, and their only commit, with the power
//! cut at each of its writes. Miri would take hours over it.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use super::super::BLOCK;
use super::super::extents::Owner;
use super::super::groups::MIN_BLOCKS;
use super::super::inode::Kind;
use super::super::volume::tests::{Disk, identity, keys, mounted};
use super::tree_props::{BLOCKS, check_whole, fresh, read_all};
use super::*;

const OLD: &[u8] = &[1; 2 * BLOCK + 9];

/// A file aside with `bytes`, on the disk or in memory.
fn aside(files: &mut Files<&mut Disk>, bytes: &[u8]) -> Owner {
    let aside = files.make_aside(1).unwrap();
    files.write(aside, 0, bytes, 1).unwrap();
    aside
}

fn all(files: &mut Files<&mut Disk>, owner: Owner) -> Vec<u8> {
    let size = usize::try_from(files.open(owner).unwrap().size).unwrap();
    let mut bytes = vec![0xee; size + 1];
    assert_eq!(files.read(owner, 0, &mut bytes), Ok(size));
    bytes.truncate(size);
    bytes
}

/// Gives a new file `new`, made aside, the name `name`, in the place of the one
/// that has it, if any does.
fn put(files: &mut Files<&mut Disk>, name: &str, new: &[u8]) -> Result<(), Error> {
    let aside = aside(files, new);
    match files.lookup(name) {
        Ok((owner, _)) => files.place(aside, owner, 2),
        Err(_) => files.place_in(aside, ROOT, name.as_bytes(), 2).map(|_| ()),
    }
}

/// Each way in which the last `pending` writes of a disk may land: none, all,
/// each alone, all but each, and every other.
fn landings(pending: usize) -> Vec<u64> {
    let each = (0..pending).flat_map(|bit| [1 << bit, !(1 << bit)]);
    let mut landings = vec![0, u64::MAX, u64::MAX / 3, u64::MAX / 3 * 2];
    landings.extend(each);
    landings
}

/// Cuts the power at every write and flush of `put`, and at one of the mount
/// after it, and gives how many of them there were.
fn cut_at_each_step(name: &str, old: Option<&[u8]>, new: &[u8]) -> usize {
    let mut settled = Disk::default();
    let mut files = fresh(&mut settled, BLOCKS);
    files.create_with("kept", OLD, 1).unwrap();
    files.create_with("old", OLD, 1).unwrap();
    drop(files);
    settled.settle();
    for left in 0.. {
        for torn in [0, 512, BLOCK - 1] {
            let mut cut = settled.clone();
            let mut files = Files::mount(mounted(&mut cut, BLOCKS)).unwrap();
            files.volume.device().left = Some(left);
            files.volume.device().torn = torn;
            let done = put(&mut files, name, new);
            drop(files);
            for lands in landings(cut.pending()) {
                let mut disk = cut.clone();
                disk.lands = lands;
                disk.lose_power();
                (disk.left, disk.lands) = (Some(left % 7), !lands);
                drop(Volume::mount(&mut disk, keys(), identity(BLOCKS)).map(Files::mount));
                disk.lose_power();
                disk.left = None;
                let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
                check_whole(&mut files);
                let found = files
                    .lookup(name)
                    .ok()
                    .map(|(owner, _)| all(&mut files, owner));
                let is_new = found.as_deref() == Some(new);
                assert!(is_new || (done.is_err() && found.as_deref() == old));
                let kept = files.lookup("kept").unwrap().0;
                assert!(all(&mut files, kept) == OLD);
                assert_eq!(
                    read_all(&mut files).len(),
                    2 + usize::from(old.is_none() && is_new)
                );
            }
            if done.is_ok() {
                return left;
            }
        }
    }
    unreachable!()
}

#[test]
fn a_power_cut_at_each_step_of_placing_keeps_the_old_file_or_the_new() {
    for len in [0, 1, 3 * BLOCK + 5, MAX_DRAFT] {
        let new = vec![7; len];
        let steps = cut_at_each_step("old", Some(OLD), &new);
        assert!(steps > len / BLOCK, "{steps}");
        let steps = cut_at_each_step("new", None, &new);
        assert!(steps > len / BLOCK, "{steps}");
    }
}

#[test]
fn a_small_file_made_aside_takes_one_flush() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    for (name, len) in [
        ("a", 9),
        ("a", 9),
        ("a", MAX_DRAFT),
        ("b", MAX_DRAFT),
        ("b", 0),
    ] {
        let before = files.volume.device().flushes;
        put(&mut files, name, &vec![3; len]).unwrap();
        assert_eq!(files.volume.device().flushes, before + 1, "{name} {len}");
    }
    check_whole(&mut files);
}

#[test]
fn extreme_past_max_draft_or_max_drafts_a_file_aside_goes_to_the_disk() {
    const WHOLE: usize = 64 << 10;
    assert_eq!((MAX_DRAFT, MAX_DRAFTS), (WHOLE, 4 * WHOLE));
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let before = files.volume.device().operations;
    let whole = vec![5; WHOLE];
    let in_memory: Vec<_> = (0..4).map(|_| aside(&mut files, &whole)).collect();
    assert_eq!(files.volume.device().operations, before);
    assert_eq!(files.aside.len(), 0);
    let none_left = aside(&mut files, &[6]);
    assert_eq!(files.aside.len(), 1);
    files.write(in_memory[0], 9, &[4; 9], 1).unwrap();
    assert_eq!(files.aside.len(), 1);
    files.write(in_memory[0], WHOLE as u64, &[4], 1).unwrap();
    assert_eq!(files.aside.len(), 2);
    files.resize(in_memory[1], u64::MAX / 2, 1).unwrap_err();
    files.resize(in_memory[2], WHOLE as u64 * 10, 1).unwrap();
    assert!(files.aside.len() > 2);
    assert_eq!(
        files.write(none_left, u64::MAX, &[1], 1),
        Err(Error::TooLarge)
    );
    let mut expected = whole.clone();
    expected[9..18].fill(4);
    expected.push(4);
    assert!(all(&mut files, in_memory[0]) == expected);
    let mut expected = whole.clone();
    expected.resize(WHOLE * 10, 0);
    assert!(all(&mut files, in_memory[2]) == expected);
    assert!(all(&mut files, in_memory[3]) == whole);
    assert_eq!(all(&mut files, none_left), [6]);
    check_whole(&mut files);
}

#[test]
fn a_file_aside_is_the_same_in_memory_and_on_the_disk() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    for is_on_disk in [false, true] {
        let aside = files.make_aside(1).unwrap();
        if is_on_disk {
            files.moved_to_disk(aside).unwrap();
        }
        assert_eq!(files.open(aside).unwrap().content_changed, 1);
        files.write(aside, 3, &[2; 4], 5).unwrap();
        files.write(aside, MAX_DRAFT as u64 + 9, &[], 6).unwrap();
        assert_eq!(files.open(aside).unwrap().content_changed, 5);
        assert_eq!(files.aside.len(), usize::from(is_on_disk));
        assert_eq!(all(&mut files, aside), [0, 0, 0, 2, 2, 2, 2]);
        let mut few = [0xee; 3];
        assert_eq!(files.read(aside, 5, &mut few), Ok(2));
        assert_eq!(few, [2, 2, 0xee]);
        assert_eq!(files.read(aside, u64::MAX, &mut few), Ok(0));
        files.resize(aside, 4, 7).unwrap();
        files.resize(aside, 6, 8).unwrap();
        assert_eq!(all(&mut files, aside), [0, 0, 0, 2, 0, 0]);
        files.set_date(aside, 3, 9).unwrap();
        let inode = files.open(aside).unwrap();
        let dates = (inode.created, inode.content_changed, inode.inode_changed);
        assert_eq!((inode.kind, dates), (Kind::Orphan, (1, 3, 9)));
        if !is_on_disk {
            assert_eq!(inode.generation, aside.generation);
        }
        files.replace(aside, &[8; 2], 10).unwrap();
        assert_eq!(all(&mut files, aside), [8, 8]);
        assert_eq!(files.open(aside).unwrap().content_changed, 10);
        let other = files.make_aside(1).unwrap();
        assert_eq!(files.place(aside, other, 11), Err(Error::NotFound));
        let directory = files.place_in(aside, other, b"a", 11);
        assert_eq!(directory, Err(Error::NotFound));
        assert_eq!(files.list(aside, 0, 1).err(), Some(Error::NotFound));
        let stale = Owner {
            generation: aside.generation + 1,
            ..aside
        };
        assert_eq!(files.open(stale), Err(Error::NotFound));
        assert_eq!(files.set_date(stale, 1, 1), Err(Error::NotFound));
        assert_eq!(files.write(stale, 0, &[1], 1), Err(Error::NotFound));
        assert_eq!(files.place(stale, ROOT, 1), Err(Error::NotFound));
        files.drop_aside(stale);
        assert_eq!(all(&mut files, aside), [8, 8]);
        files.drop_aside(aside);
        files.drop_aside(other);
        assert_eq!(files.open(aside), Err(Error::NotFound));
    }
    check_whole(&mut files);
}

#[test]
fn what_is_aside_counts_the_blocks_that_the_disk_needs_for_it() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    assert_eq!(files.drafts.reserved(), 0);
    for (len, reserved) in [(0, 2), (1, 3), (2 * BLOCK, 4), (2 * BLOCK + 1, 6)] {
        let aside = aside(&mut files, &vec![1; len]);
        assert_eq!(files.drafts.reserved(), reserved, "{len}");
        files.drop_aside(aside);
    }
    for _ in 0..17 {
        files.make_aside(1).unwrap();
    }
    assert_eq!(files.drafts.reserved(), 3);
}

#[test]
fn a_file_aside_refused_for_room_leaves_nothing_and_fits_after_a_removal() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    fill(&mut files);
    while files.allocate(0, 1).is_ok() {}
    files.volume.commit().unwrap();
    assert_eq!(files.make_aside(1), Err(Error::Full));
    assert_eq!(files.drafts.reserved(), 0);
    files.remove("large", 1).unwrap();
    assert!(files.volume.is_logged() || !files.freed.is_empty());
    files.make_aside(1).unwrap();
}

/// Takes every block that the volume still gives.
fn fill(files: &mut Files<&mut Disk>) {
    let large = files.create("large", Kind::File, 1).unwrap();
    let mut len = 64 * BLOCK;
    while len > 0 {
        let end = files.open(large).unwrap().size;
        match files.write(large, end, &vec![3; len], 1) {
            Ok(()) => {}
            Err(error) => {
                assert_eq!(error, Error::Full);
                len /= 2;
            }
        }
    }
}

#[test]
fn what_is_aside_keeps_its_room_on_a_volume_that_fills_up() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let small = files.create_with("small", &[1], 1).unwrap();
    let last = aside(&mut files, &vec![8; 3 * BLOCK]);
    let sizes = [9 * BLOCK, MAX_DRAFT, 1, 0, 2 * BLOCK + 1, MAX_DRAFT];
    let mut kept: Vec<_> = (1..)
        .zip(sizes)
        .map(|(byte, len)| (aside(&mut files, &vec![byte; len]), vec![byte; len]))
        .collect();
    fill(&mut files);
    let blocks = (4..16).map(|len| files.resize(last, len * BLOCK as u64, 1));
    assert_eq!(blocks.last(), Some(Err(Error::Full)));
    for (at, size) in [(0, 9 * BLOCK as u64), (3, 0)] {
        let (owner, bytes) = &kept[at];
        assert_eq!(files.write(*owner, size, &[1], 9), Err(Error::Full));
        assert!(all(&mut files, *owner) == *bytes);
        assert_eq!(files.open(*owner).unwrap().content_changed, 1);
    }
    files.moved_to_disk(kept[1].0).unwrap();
    files.write(kept[0].0, 5, &[9], 1).unwrap();
    kept[0].1[5] = 9;
    assert_eq!(files.replace(small, &[2], 2), Ok(()));
    let (owner, bytes) = kept.pop().unwrap();
    files.place(owner, small, 2).unwrap();
    assert!(all(&mut files, small) == bytes);
    for (at, (owner, bytes)) in kept.iter().enumerate() {
        let name = [b'0' + u8::try_from(at).unwrap()];
        let placed = files.place_in(*owner, ROOT, &name, 2).unwrap();
        assert!(all(&mut files, placed) == *bytes);
    }
    check_whole(&mut files);
    files.remove("large", 2).unwrap();
    files.make_aside(2).unwrap();
}

#[test]
fn a_disk_that_fails_to_take_a_file_aside_leaves_it_in_memory() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let whole = vec![5; MAX_DRAFT];
    let aside = aside(&mut files, &whole);
    for left in 0..200 {
        files.volume.device().left = Some(left);
        let moved = files.write(aside, MAX_DRAFT as u64, &[5], 1);
        files.volume.device().left = None;
        files.finish().unwrap();
        check_whole(&mut files);
        if moved.is_ok() {
            assert_eq!(files.aside.len(), 1);
            assert!(left > 30);
            return;
        }
        assert_eq!(moved, Err(Error::Device));
        let is_moved = files.drafts.content(aside).is_none();
        assert_eq!(files.aside.len(), usize::from(is_moved));
        assert!(all(&mut files, aside) == whole);
    }
    unreachable!()
}

#[test]
fn extreme_files_aside_in_memory_and_on_the_disk_count_together() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    for at in 0..MAX_ASIDE {
        let aside = files.make_aside(1).unwrap();
        if at % 2 == 0 {
            files.moved_to_disk(aside).unwrap();
        }
    }
    assert_eq!(files.make_aside(1), Err(Error::TooManyAside));
}

#[test]
fn a_file_aside_that_goes_to_the_disk_keeps_its_dates() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let aside = files.make_aside(1).unwrap();
    files.write(aside, 0, &[1], 5).unwrap();
    files.moved_to_disk(aside).unwrap();
    let inode = files.open(aside).unwrap();
    assert_eq!((inode.created, inode.content_changed), (1, 5));
}

#[test]
fn extreme_a_file_aside_cut_to_nothing_holds_no_memory() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let held =
        |files: &Files<&mut Disk>, owner| files.drafts.content(owner).unwrap().bytes.capacity();
    let all: Vec<_> = (0..MAX_ASIDE)
        .map(|_| files.make_aside(1).unwrap())
        .collect();
    for owner in &all {
        for size in [40_000, MAX_DRAFT as u64, 1] {
            files.resize(*owner, size, 1).unwrap();
            files.resize(*owner, 0, 1).unwrap();
        }
        assert_eq!(held(&files, *owner), 0);
    }
    for at in 0..MAX_DRAFT as u64 {
        files.write(all[0], at, &[1], 1).unwrap();
    }
    assert_eq!(held(&files, all[0]), MAX_DRAFT);
}

#[test]
fn a_volume_only_read_takes_no_file_aside() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let aside = aside(&mut files, &[1]);
    files.only_read();
    assert_eq!(files.make_aside(1), Err(Error::ReadOnly));
    assert_eq!(files.write(aside, 0, &[2], 1), Err(Error::ReadOnly));
    assert_eq!(files.set_date(aside, 2, 1), Err(Error::ReadOnly));
    assert_eq!(files.place_in(aside, ROOT, b"a", 1), Err(Error::ReadOnly));
    assert_eq!(all(&mut files, aside), [1]);
}
