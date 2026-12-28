//! A damaged block takes nothing else with it, also when the log names what it
//! had. Miri would take hours over them.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "small numbers of a test volume"
)]

extern crate std;

use core::ops::Range;
use std::collections::BTreeSet;
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::super::extents::Owner;
use super::super::groups::{ARITY, GROUP, MIN_BLOCKS, bitmap, tree_node};
use super::super::inode::{Extent, Kind};
use super::super::volume::tests::{Disk, mounted};
use super::super::{BLOCK, Refused};
use super::tree_props::{BLOCKS, flip, fresh};
use super::*;

/// Files with the directories `names`, and "bad" with something in it.
fn with_directories<'d>(disk: &'d mut Disk, names: &[&str]) -> Files<&'d mut Disk> {
    let mut files = fresh(disk, MIN_BLOCKS);
    for name in ["bad"].iter().chain(names) {
        files.create(name, Kind::Directory, 1).unwrap();
    }
    files.create("bad/z", Kind::File, 1).unwrap();
    files.commit_blocks().unwrap();
    files
}

/// The block with the names of the directory `path`.
fn names_of(files: &mut Files<&mut Disk>, path: &str) -> u64 {
    files.lookup(path).unwrap().1.extents[0].unwrap().physical
}

fn content(files: &mut Files<&mut Disk>, path: &str) -> Result<Vec<u8>, Error> {
    let (owner, inode) = files.lookup(path)?;
    let mut content = vec![0; inode.size as usize];
    files.read(owner, 0, &mut content)?;
    Ok(content)
}

/// The files on `disk`, whose block `block` is damaged since.
fn damaged<'d>(
    files: &mut Files<&mut Disk>,
    block: u64,
    disk: &'d mut Disk,
) -> Files<&'d mut Disk> {
    let blocks = files.volume.superblock().unwrap().space.blocks();
    disk.clone_from(files.volume.device());
    flip(disk, block);
    Files::mount(mounted(disk, blocks)).unwrap()
}

#[test]
fn a_directory_is_removed_only_when_it_is_empty() {
    for (bad, to) in [("bad", "bad/x"), ("d", "x")] {
        let (mut disk, mut copy) = (Disk::default(), Disk::default());
        let mut files = with_directories(&mut disk, &["d"]);
        let x = files.create_with("d/x", &[7; 10], 1).unwrap();
        files.commit_blocks().unwrap();
        let names = names_of(&mut files, bad);
        files.rename("d/x", to, 2).unwrap();
        files.remove("d", 3).unwrap();
        assert_eq!(files.volume.log_len(), 2);
        let mut files = damaged(&mut files, names, &mut copy);
        assert!(files.open(x).is_ok());
        assert_eq!(files.lookup("d").unwrap().1.kind, Kind::Directory);
        assert_eq!(files.lookup("d/x").is_ok(), bad == "bad");
    }
}

#[test]
fn a_directory_never_goes_below_itself() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = with_directories(&mut disk, &["p", "p/q", "e"]);
    files.create("p/q/y", Kind::File, 1).unwrap();
    files.commit_blocks().unwrap();
    files.rename("p/q", "bad/q", 2).unwrap();
    files.rename("p", "bad/q/p", 3).unwrap();
    files.create("e/new", Kind::Directory, 3).unwrap();
    assert_eq!(files.volume.log_len(), 3);
    let names = names_of(&mut files, "bad");
    let mut files = damaged(&mut files, names, &mut copy);
    for path in ["p/q/y", "e/new"] {
        assert!(files.lookup(path).is_ok(), "{path}");
    }
}

/// Without a rename that made room, the names after it need more blocks than
/// the log had counted.
#[test]
fn a_log_that_no_longer_fits_in_a_commit_is_still_mounted() {
    let long = |at: usize| format!("{at:03}{}", "l".repeat(247));
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = fresh(&mut disk, 4 * GROUP);
    files.create("bad", Kind::Directory, 1).unwrap();
    files.create("bad/z", Kind::File, 1).unwrap();
    for at in 0..160 {
        files.create(&format!("{at}"), Kind::Directory, 1).unwrap();
        for name in 0..15 {
            let path = format!("{at}/{}", long(name));
            files.create(&path, Kind::File, 1).unwrap();
        }
    }
    files.commit_blocks().unwrap();
    let names = names_of(&mut files, "bad");
    let mut at = 0;
    while at == 0 || files.volume.log_len() != 0 {
        copy.clone_from(files.volume.device());
        let from = format!("{at}/{}", long(0));
        files.rename(&from, &format!("bad/{at}"), 2).unwrap();
        at += 1;
        let path = format!("{}/{}", at - 1, long(99));
        files.create(&path, Kind::File, 2).unwrap();
    }
    assert!(at > 100, "{at}");
    flip(&mut copy, names);
    let mut files = Files::mount(mounted(&mut copy, 4 * GROUP)).unwrap();
    assert!(files.lookup(&format!("0/{}", long(99))).is_ok());
    files.commit_blocks().unwrap();
}

#[test]
fn files_after_a_whole_block_of_inodes_not_made_are_there() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = fresh(&mut disk, 4 * GROUP);
    files.create("bad", Kind::Directory, 1).unwrap();
    files.create("bad/z", Kind::File, 1).unwrap();
    let mut count = 0;
    while files.volume.superblock().unwrap().first_free != 0 {
        files.create(&format!("{count}"), Kind::File, 1).unwrap();
        count += 1;
    }
    files.commit_blocks().unwrap();
    for at in 0..16 {
        files.create(&format!("bad/{at}"), Kind::File, 1).unwrap();
    }
    let new = files.create_with("new", &[1; 10], 1).unwrap();
    assert_eq!(files.volume.log_len(), 17);
    let names = names_of(&mut files, "bad");
    let mut files = damaged(&mut files, names, &mut copy);
    assert_eq!(files.lookup("new").unwrap().0, new);
}

/// After a failed commit the log is read again, while what was open stays so.
#[test]
fn an_open_file_that_was_left_out_is_no_other_file() {
    let mut disk = Disk::default();
    let mut files = with_directories(&mut disk, &[]);
    let names = names_of(&mut files, "bad");
    let gone = files.create_with("bad/x", &[7; 10], 1).unwrap();
    flip(files.volume.device(), names);
    files.volume.device().left = Some(0);
    assert_eq!(files.create("k", Kind::File, 1), Err(Error::Device));
    files.volume.device().left = None;
    assert_eq!(files.lookup("k"), Err(Error::NotFound));
    files.commit_blocks().unwrap();
    let other = files.create_with("other", &[1; 10], 1).unwrap();
    assert_eq!(other.inode, gone.inode);
    assert!(files.write(gone, 0, &[7; 10], 2).is_err());
}

#[test]
fn the_list_of_free_inodes_goes_on_after_one_not_made() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = with_directories(&mut disk, &[]);
    for at in 0..40 {
        files.create(&format!("{at}"), Kind::File, 1).unwrap();
    }
    for at in 0..40 {
        files.remove(&format!("{at}"), 1).unwrap();
    }
    files.commit_blocks().unwrap();
    for name in ["bad/x", "bad/y", "a"] {
        files.create(name, Kind::File, 1).unwrap();
    }
    files.remove("bad/y", 1).unwrap();
    files.create("b", Kind::File, 1).unwrap();
    let inodes = files.volume.superblock().unwrap().inodes;
    let names = names_of(&mut files, "bad");
    let mut files = damaged(&mut files, names, &mut copy);
    files.commit_blocks().unwrap();
    let mut free = files.volume.superblock().unwrap().first_free;
    let mut listed = BTreeSet::new();
    while free != 0 {
        assert!(listed.insert(free));
        free = files.load(free).unwrap().next;
    }
    let is_free = |number: &u64| files.load(*number).unwrap().kind == Kind::Free;
    let all: BTreeSet<u64> = (1..inodes).filter(is_free).collect();
    assert_eq!(listed, all);
}

#[test]
fn a_file_whose_inode_is_damaged_stays_removed() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = with_directories(&mut disk, &[]);
    for at in 0..16 {
        files.create(&format!("{at}"), Kind::File, 1).unwrap();
    }
    let (last, _) = files.lookup("15").unwrap();
    files.commit_blocks().unwrap();
    let inode_file = files.volume.superblock().unwrap().inode_file;
    let first = inode_file.extents[0].unwrap();
    let block = inode_file.extents[1].map_or(first.physical + 1, |second| second.physical);
    files.remove("15", 1).unwrap();
    let mut files = damaged(&mut files, block, &mut copy);
    let refused = Err(Error::Refused(Refused::Corrupt));
    assert_eq!(files.load(last.inode).map(drop), refused);
    let listed = files.list(ROOT, 0, usize::MAX).unwrap();
    assert!(listed.iter().all(|listed| listed.name != b"15"));
}

/// The damaged node is above a leaf that is still in memory.
#[test]
fn damage_after_the_mount_never_reaches_the_log() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, 4 * GROUP);
    files.create("first", Kind::File, 1).unwrap();
    files.volume.put(bitmap(0), &[0xff; BLOCK]).unwrap();
    files.commit_blocks().unwrap();
    files.create_with("a", &[1; 9], 1).unwrap();
    let far = 3 * GROUP + 122 * ARITY;
    let run = files.allocate(far, 1).unwrap();
    files.volume.write(run.first, &[[1; BLOCK]]).unwrap();
    files.commit_blocks().unwrap();
    flip(files.volume.device(), tree_node(1, GROUP));
    files.volume.read(far, &mut [0; BLOCK]).unwrap();
    files.create_with("b", &[2; 9], 1).unwrap();
    assert_eq!(files.volume.log_len(), 1);
    files.commit_blocks().unwrap();
    assert!(files.lookup("b").is_ok());
}

/// The damaged block belongs only to a directory that was removed.
#[test]
fn a_new_file_outlives_damage_in_a_removed_directory() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("old", Kind::Directory, 1).unwrap();
    files.create("old/x", Kind::File, 1).unwrap();
    files.remove("old/x", 1).unwrap();
    files.commit_blocks().unwrap();
    let names = names_of(&mut files, "old");
    files.remove("old", 2).unwrap();
    files.create_with("precious", &[7; 10], 3).unwrap();
    assert_eq!(files.volume.log_len(), 2);
    let mut files = damaged(&mut files, names, &mut copy);
    assert_eq!(content(&mut files, "precious"), Ok(vec![7; 10]));
}

#[test]
fn a_new_file_outlives_a_removal_that_was_left_out() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("bad", Kind::Directory, 1).unwrap();
    files.create("good", Kind::Directory, 1).unwrap();
    files.create_with("bad/x", &[1; 10], 1).unwrap();
    files.commit_blocks().unwrap();
    let names = names_of(&mut files, "bad");
    files.remove("bad/x", 2).unwrap();
    files.create_with("good/new", &[7; 10], 3).unwrap();
    let mut files = damaged(&mut files, names, &mut copy);
    assert_eq!(content(&mut files, "good/new"), Ok(vec![7; 10]));
}

#[test]
fn a_rename_of_a_file_left_out_moves_no_old_one() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("bad", Kind::Directory, 1).unwrap();
    files.create_with("bad/b", &[1; 10], 1).unwrap();
    files.create_with("a", &[2; 10], 1).unwrap();
    files.create_with("cfg", &[3; 10], 1).unwrap();
    files.commit_blocks().unwrap();
    let names = names_of(&mut files, "bad");
    files.rename("bad/b", "a", 2).unwrap();
    files.remove("a", 3).unwrap();
    files.create("k", Kind::File, 4).unwrap();
    files.create_with("a", &[4; 10], 5).unwrap();
    files.rename("a", "cfg", 6).unwrap();
    let mut files = damaged(&mut files, names, &mut copy);
    let kept = content(&mut files, "cfg");
    assert!(
        kept == Ok(vec![3; 10]) || kept == Ok(vec![4; 10]),
        "{kept:?}"
    );
}

/// Fills the leaf of tags in use, and gives the next one.
fn fill_leaf(files: &mut Files<&mut Disk>) -> u64 {
    let first = files.allocate(0, 1).unwrap().first;
    files.abort();
    let end = first.next_multiple_of(ARITY);
    let content = vec![5; (end + 1 - first) as usize * BLOCK];
    files.create_with("fill", &content, 1).unwrap();
    files.commit_blocks().unwrap();
    tree_node(0, end)
}

#[test]
fn a_rename_never_replaces_a_file_by_one_whose_content_was_left_out() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create_with("cfg", &[1; 10], 1).unwrap();
    let leaf = fill_leaf(&mut files);
    let new = files.create("tmp", Kind::File, 2).unwrap();
    files.write(new, 0, &[2; 10], 2).unwrap();
    files.rename("tmp", "cfg", 2).unwrap();
    assert_eq!(files.volume.log_len(), 3);
    let mut files = damaged(&mut files, leaf, &mut copy);
    let kept = content(&mut files, "cfg");
    assert!(
        kept == Ok(vec![1; 10]) || kept == Ok(vec![2; 10]),
        "{kept:?}"
    );
}

#[test]
fn a_removed_file_gives_back_its_healthy_blocks() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let big = files.create_with("big", &vec![1; 40 * BLOCK], 1).unwrap();
    let leaf = fill_leaf(&mut files);
    let place = files.open(big).unwrap().extents[0].unwrap().physical;
    files.write(big, 40 * BLOCK as u64, &[2; 10], 2).unwrap();
    files.remove("big", 3).unwrap();
    assert_eq!(files.volume.log_len(), 2);
    let mut files = damaged(&mut files, leaf, &mut copy);
    files.commit_blocks().unwrap();
    assert!(files.lookup("big").is_err());
    assert_eq!(files.volume.is_free(place), Ok(true));
}

#[test]
fn a_directory_left_out_takes_no_file_of_others() {
    let (mut disk, mut copy) = (Disk::default(), Disk::default());
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for name in ["bad", "m", "p"] {
        files.create(name, Kind::Directory, 1).unwrap();
    }
    files.create("bad/z", Kind::File, 1).unwrap();
    files.commit_blocks().unwrap();
    let names = names_of(&mut files, "bad");
    files.rename("m", "bad/m", 2).unwrap();
    files.rename("p", "p.old", 3).unwrap();
    files.create("p", Kind::Directory, 4).unwrap();
    files.create_with("p/new", &[7; 10], 5).unwrap();
    assert_eq!(files.volume.log_len(), 4);
    let mut files = damaged(&mut files, names, &mut copy);
    assert_eq!(content(&mut files, "p/new"), Ok(vec![7; 10]));
}

/// Renames that are left out make later names need more room than there is.
#[test]
fn what_had_a_file_open_that_was_left_out_for_room_reaches_no_other() {
    let long = |at: usize| format!("{at:03}{}", "l".repeat(247));
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, 4 * GROUP);
    files.create("bad", Kind::Directory, 1).unwrap();
    files.create("bad/z", Kind::File, 1).unwrap();
    for at in 0..160 {
        files.create(&format!("{at}"), Kind::Directory, 1).unwrap();
        for name in 0..15 {
            let path = format!("{at}/{}", long(name));
            files.create(&path, Kind::File, 1).unwrap();
        }
    }
    files.commit_blocks().unwrap();
    let names = names_of(&mut files, "bad");
    let mut opened = Vec::new();
    for at in 0..140 {
        let from = format!("{at}/{}", long(0));
        files.rename(&from, &format!("bad/{at}"), 2).unwrap();
        let path = format!("{at}/{}", long(99));
        let owner = files.create(&path, Kind::File, 2).unwrap();
        opened.push((path, owner));
    }
    assert_eq!(files.volume.log_len(), 2 * 140);
    flip(files.volume.device(), names);
    files.volume.device().left = Some(0);
    assert_eq!(files.create("k", Kind::File, 1), Err(Error::Device));
    files.volume.device().left = None;
    opened.retain(|(path, owner)| files.lookup(path).map(|found| found.0) != Ok(*owner));
    assert_ne!(opened.len(), 0);
    files.commit_blocks().unwrap();
    for at in 0..400 {
        let new = files.create(&format!("other{at}"), Kind::File, 3).unwrap();
        assert!(opened.iter().all(|(_, owner)| *owner != new));
    }
}

/// Nothing was left out, so the log does all that was done.
#[test]
fn a_directory_moved_with_what_it_has_stays_there_after_a_mount() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for name in ["d", "e"] {
        files.create(name, Kind::Directory, 1).unwrap();
    }
    files.create_with("d/a", &[7; 10], 1).unwrap();
    files.commit_blocks().unwrap();
    files.rename("d", "e/d", 2).unwrap();
    assert_eq!(files.volume.log_len(), 1);
    drop(files);
    disk.settle();
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    assert_eq!(content(&mut files, "e/d/a"), Ok(vec![7; 10]));
    assert_eq!(files.lookup("d"), Err(Error::NotFound));
    assert_eq!(files.lost(), 0);
}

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
    files.commit_blocks().unwrap();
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
    files.commit_blocks().unwrap();
    drop(files);
    flip(&mut disk, tree_node(0, near));
    let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
    files.release(far).unwrap();
    files.commit_blocks().unwrap();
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
    files.commit_blocks().unwrap();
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

#[derive(Debug, Clone)]
enum Step {
    Make(u8, u8, usize),
    MakeDirectory(u8),
    Write(u8, u8, usize),
    Remove(u8, u8),
    RemoveDirectory(u8),
    Move((u8, u8), (u8, u8)),
    MoveDirectory(u8, u8),
}

const DIRECTORIES: &[&str] = &["", "d", "e", "d/s", "e/s"];

fn step() -> impl Strategy<Value = Step> {
    let (at, name, len) = (0..5_u8, 0..6_u8, 1..5 * BLOCK);
    let file = (at.clone(), name);
    prop_oneof![
        4 => (file.clone(), len.clone()).prop_map(|((at, name), len)| Step::Make(at, name, len)),
        2 => at.clone().prop_map(Step::MakeDirectory),
        2 => (file.clone(), len).prop_map(|((at, name), len)| Step::Write(at, name, len)),
        2 => file.clone().prop_map(|(at, name)| Step::Remove(at, name)),
        1 => at.clone().prop_map(Step::RemoveDirectory),
        2 => (file.clone(), file).prop_map(|(from, to)| Step::Move(from, to)),
        1 => (at.clone(), at).prop_map(|(from, to)| Step::MoveDirectory(from, to)),
    ]
}

fn directory(at: u8) -> &'static str {
    DIRECTORIES[usize::from(at)]
}

fn path(at: u8, name: u8) -> String {
    format!("{}/{name}{}", directory(at), "n".repeat(230))
}

/// Does `step`, whose content is all `fill`.
fn run(files: &mut Files<&mut Disk>, step: &Step, fill: u8) -> Result<(), Error> {
    match *step {
        Step::Make(at, name, len) => files
            .create_with(&path(at, name), &vec![fill; len], 1)
            .map(drop),
        Step::MakeDirectory(at) => files.create(directory(at), Kind::Directory, 1).map(drop),
        Step::Write(at, name, len) => {
            let (owner, _) = files.lookup(&path(at, name))?;
            files.replace(owner, &vec![fill; len], 1)
        }
        Step::Remove(at, name) => files.remove(&path(at, name), 1),
        Step::RemoveDirectory(at) => files.remove(directory(at), 1),
        Step::Move(from, to) => files.rename(&path(from.0, from.1), &path(to.0, to.1), 1),
        Step::MoveDirectory(from, to) => files.rename(directory(from), directory(to), 1),
    }
}

/// What can be read, once it is sure that no inode has two names, that a file is
/// not a mix of two contents and, when all of the names can be read, that every
/// inode has one.
fn seen(files: &mut Files<&mut Disk>) -> Vec<(String, Owner, Option<u8>)> {
    let (mut found, mut inodes, mut is_partial) = (Vec::new(), BTreeSet::from([1]), false);
    let mut waiting = vec![(String::new(), ROOT)];
    while let Some((above, owner)) = waiting.pop() {
        let listed = files.list(owner, 0, usize::MAX);
        is_partial |= listed.is_err();
        for listed in listed.unwrap_or_default() {
            let path = format!("{above}/{}", String::from_utf8(listed.name).unwrap());
            let Ok((owner, inode)) = files.lookup(&path) else {
                is_partial = true;
                continue;
            };
            assert!(inodes.insert(owner.inode), "{path} has two names");
            let mut content = vec![0; inode.size as usize];
            let mut fill = None;
            if inode.kind == Kind::Directory {
                waiting.push((path.clone(), owner));
            } else if files.read(owner, 0, &mut content).is_ok() {
                fill = content.first().copied();
                assert!(content.iter().all(|byte| Some(*byte) == fill), "{path}");
            }
            found.push((path, owner, fill));
        }
    }
    for number in 1..files.volume.superblock().unwrap().inodes {
        let kind = files.load(number).map(|inode| inode.kind);
        let has_name = inodes.contains(&number) || is_partial;
        let needs_name = matches!(kind, Ok(Kind::File | Kind::Directory));
        assert!(has_name || !needs_name, "{number}");
    }
    found
}

proptest! {
    /// Whatever block is damaged, a volume with a log is mounted, twice with the
    /// same files, and takes more.
    #[test]
    fn a_damaged_block_never_breaks_the_replay(
        before in prop::collection::vec(step(), 0..30),
        logged in prop::collection::vec(step(), 1..24),
        victim in any::<prop::sample::Index>(),
    ) {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        for at in 1..5 {
            files.create(directory(at), Kind::Directory, 1).unwrap();
        }
        for (step, fill) in before.iter().zip(1..) {
            let _done = run(&mut files, step, fill);
        }
        files.commit_blocks().unwrap();
        for (step, fill) in logged.iter().zip(100..) {
            let _done = run(&mut files, step, fill);
        }
        drop(files);
        disk.settle();
        let is_of_files = |block: &u64| (1..ARITY).contains(block) || *block >= bitmap(0);
        let journal = super::super::groups::Journal::for_volume(MIN_BLOCKS).blocks();
        let blocks = disk.blocks.keys().copied().filter(is_of_files);
        let blocks: Vec<u64> = blocks.filter(|block| !journal.contains(block)).collect();
        let victim = *victim.get(&blocks);
        flip(&mut disk, victim);
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        let first = seen(&mut files);
        drop(files);
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        let second = seen(&mut files);
        prop_assert!(second == first, "{} {:?} {:?}", victim, first, second);
        files.commit_blocks().unwrap();
        let second = seen(&mut files);
        prop_assert!(second == first, "{} {:?} {:?}", victim, first, second);
        for (step, fill) in logged.iter().zip(200..) {
            let _done = run(&mut files, step, fill);
        }
        seen(&mut files);
    }
}
