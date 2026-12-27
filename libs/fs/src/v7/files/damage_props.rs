//! A damaged block takes nothing else with it. Miri would take hours over them.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "small numbers of a test volume"
)]

extern crate std;

use core::ops::Range;
use std::vec;
use std::vec::Vec;

use super::super::BLOCK;
use super::super::groups::{ARITY, GROUP, bitmap, tree_node};
use super::super::inode::{Extent, Kind};
use super::super::volume::tests::{Disk, mounted};
use super::tree_props::{BLOCKS, flip, fresh};
use super::*;

/// The files of a volume whose blocks from 1024 on are free, after a mount that
/// finds those of the `damaged` leaves of tags damaged.
fn with_damaged_leaves(disk: &mut Disk, damaged: Range<u64>) -> Files<&mut Disk> {
    let mut files = fresh(disk, BLOCKS);
    files.create("first", Kind::File, 1).unwrap();
    let before = 1024 - files.allocate(0, 1).unwrap().first;
    files.abort();
    for (name, blocks) in [("before", before as usize), ("free", 15_300)] {
        let content = vec![1; blocks * BLOCK];
        files.create_with(name, &content, 1).unwrap();
    }
    files.remove("free", 1).unwrap();
    drop(files);
    for leaf in damaged {
        flip(disk, tree_node(0, leaf * ARITY));
    }
    Files::mount(mounted(disk, BLOCKS)).unwrap()
}

#[test]
fn a_run_of_free_blocks_ends_where_damage_starts() {
    let mut disk = Disk::default();
    let mut files = with_damaged_leaves(&mut disk, 9..11);
    let written = vec![4; 90 * BLOCK];
    let mut ends = Vec::new();
    for name in ["a", "b"] {
        let owner = files.create_with(name, &written, 1).unwrap();
        let mut content = vec![0; 90 * BLOCK];
        assert_eq!(files.read(owner, 0, &mut content), Ok(90 * BLOCK));
        assert!(content == written);
        let extents = files.open(owner).unwrap().extents;
        ends.extend(extents.into_iter().flatten().map(Extent::physical_end));
    }
    assert!(ends.contains(&(9 * ARITY)), "{ends:?}");
}

/// A search looks for the damage only once.
#[test]
fn many_damaged_leaves_of_tags_do_not_slow_every_file_down() {
    let mut disk = Disk::default();
    let mut files = with_damaged_leaves(&mut disk, 8..127);
    let mut reads = Vec::new();
    for name in ["a", "b", "c"] {
        let before = files.volume.device().reads;
        files.create_with(name, &[4; 9], 1).unwrap();
        reads.push(files.volume.device().reads - before);
    }
    assert!(
        reads[0] < 600 && reads[1] < 30 && reads[2] < 30,
        "{reads:?}"
    );
}

/// The commit meets the damage above a leaf that is in memory.
#[test]
fn damage_after_the_mount_stops_no_new_file() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, 4 * GROUP);
    files.create("first", Kind::File, 1).unwrap();
    files.volume.put(bitmap(0), &[0xff; BLOCK]).unwrap();
    files.commit().unwrap();
    let a = files.create_with("a", &[1; 9], 1).unwrap();
    let place = files.open(a).unwrap().extents[0].unwrap().physical;
    assert_eq!(place / GROUP, 1);
    let far = files.allocate(3 * GROUP + 122 * ARITY, 1).unwrap().first;
    files.volume.write(far, &[[1; BLOCK]]).unwrap();
    files.commit().unwrap();
    flip(files.volume.device(), tree_node(1, GROUP));
    files.create_with("b", &[2; 9], 1).unwrap();
}

#[test]
fn a_damaged_leaf_of_tags_keeps_only_its_own_blocks_from_being_discarded() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let near = files.allocate(GROUP + 700, 1).unwrap().first;
    files.volume.write(near, &[[1; BLOCK]]).unwrap();
    let far = files.allocate(GROUP + 5000, 200).unwrap();
    let content = vec![[1; BLOCK]; 200];
    files.volume.write(far.first, &content).unwrap();
    files.commit().unwrap();
    drop(files);
    flip(&mut disk, tree_node(0, near));
    let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
    files.release(far).unwrap();
    files.commit().unwrap();
    assert_eq!(files.discard_some(), Ok(false));
    let discarded = &files.volume.device().discarded;
    let mut blocks = discarded.iter().flat_map(|(at, len)| *at..at + len);
    assert!(blocks.clone().all(|block| block / ARITY != near / ARITY));
    assert_eq!(blocks.find(|block| *block == far.first), Some(far.first));
    let total: u64 = discarded.iter().map(|(_, len)| len).sum();
    let of_the_volume = 136;
    assert_eq!(total, GROUP - of_the_volume - ARITY);
}

/// Files with free blocks to discard in the second group, next to one in use
/// that its bitmap has as free.
fn with_a_wrong_bitmap(disk: &mut Disk) -> (Files<&mut Disk>, u64) {
    let mut files = fresh(disk, BLOCKS);
    let freed = files.allocate(GROUP + 700, 3).unwrap();
    files.volume.write(freed.first, &[[1; BLOCK]; 3]).unwrap();
    files.commit().unwrap();
    let used = files.allocate(GROUP + 5000, 1).unwrap().first;
    files.volume.write(used, &[[1; BLOCK]]).unwrap();
    files.abort();
    files.volume.write(used, &[[1; BLOCK]]).unwrap();
    files.release(freed).unwrap();
    files.commit().unwrap();
    (files, used)
}

#[test]
fn a_block_in_use_that_its_bitmap_has_as_free_is_not_discarded() {
    let mut disk = Disk::default();
    let (mut files, used) = with_a_wrong_bitmap(&mut disk);
    assert_eq!(files.discard_some(), Ok(false));
    let discarded = &files.volume.device().discarded;
    let has = |block| {
        let mut runs = discarded.iter();
        runs.any(|(at, len)| (*at..at + len).contains(&block))
    };
    assert!(has(used - 1) && !has(used) && has(used + 1));
}

#[test]
fn a_group_is_discarded_later_when_the_disk_fails_first() {
    for read in 1.. {
        let mut disk = Disk::default();
        let (mut files, _) = with_a_wrong_bitmap(&mut disk);
        files.volume.device().left = Some(0);
        let _forgets_the_tree = files.create("a", Kind::File, 1);
        let disk = files.volume.device();
        disk.left = None;
        let refused = disk.reads + read;
        disk.refused_read = Some(refused);
        let done = files.discard_some();
        if files.volume.device().reads < refused {
            assert_eq!(done, Ok(false));
            assert_ne!(read, 1);
            break;
        }
        assert_eq!(done, Err(Error::Device), "{read}");
        assert!(files.volume.device().discarded.is_empty());
        assert_eq!(files.discard_some(), Ok(false));
        assert!(!files.volume.device().discarded.is_empty());
    }
}

/// The leaf in memory says nothing of the node above it on the disk.
#[test]
fn a_volume_grows_when_a_node_above_a_leaf_in_memory_is_damaged() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, 131 * GROUP - 3000);
    let last = files.allocate(130 * GROUP, 1).unwrap().first;
    files.volume.write(last, &[[1; BLOCK]]).unwrap();
    files.commit().unwrap();
    drop(files);
    disk.settle();
    for other in (128 * GROUP..131 * GROUP - 3000).step_by(ARITY as usize) {
        let mut disk = disk.clone();
        let mut files = Files::mount(mounted(&mut disk, 140 * GROUP)).unwrap();
        files.volume.read(bitmap(last), &mut [0; BLOCK]).unwrap();
        let _its_leaf_may_take_the_place_of_the_node = files.volume.is_free(other);
        flip(files.volume.device(), tree_node(1, last));
        assert_eq!(files.grow(), Ok(true), "{other}");
    }
}
