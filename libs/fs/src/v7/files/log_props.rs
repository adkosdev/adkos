//! The log of small operations: what it saves, and that a mount always finds in
//! it what they did. Miri would take hours over them.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::super::directory::Entry as Name;
use super::super::extents::{Owner, PER_LEAF};
use super::super::groups::{GROUP, MIN_BLOCKS, bitmap, tree_node};
use super::super::inode::{Extent, FILE_KEY, INLINE, Inode, Kind};
use super::super::log::Entry;
use super::super::volume::tests::{Disk, mounted};
use super::super::{BLOCK, Refused, TAG};
use super::record::{Growth, Record};
use super::tree_props::{Model, check_whole, fresh, read_all};
use super::*;

fn generation(files: &mut Files<&mut Disk>) -> u64 {
    files.volume.superblock().unwrap().generation
}

/// The files as a mount of the same disk finds them.
fn after_a_mount(files: &mut Files<&mut Disk>) -> Model {
    let blocks = files.volume.superblock().unwrap().space.blocks();
    let mut disk = files.volume.device().clone();
    let before = disk.operations;
    let mut files = Files::mount(mounted(&mut disk, blocks)).unwrap();
    assert_eq!(files.lost(), 0);
    check_whole(&mut files);
    let found = read_all(&mut files);
    assert_eq!(files.volume.device().operations, before);
    files.commit_blocks().unwrap();
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, blocks)).unwrap();
    assert!(!files.volume.is_logged());
    check_whole(&mut files);
    assert_eq!(read_all(&mut files), found);
    found
}

type Operation = fn(&mut Files<&mut Disk>) -> Result<(), Error>;

/// Each small operation, and the blocks it writes besides that of the log.
const SMALL: [(Operation, usize); 12] = [
    (|files| files.create("d", Kind::Directory, 1).map(drop), 0),
    (|files| files.create("e", Kind::File, 2).map(drop), 0),
    (|files| files.create_with("a", &[1; 5], 3).map(drop), 1),
    (
        |files| {
            let (a, _) = files.lookup("a")?;
            files.write(a, 5, &[2; 3 * BLOCK], 4)
        },
        4,
    ),
    (
        |files| {
            let (a, _) = files.lookup("a")?;
            files.replace(a, &[3; 6000], 5)
        },
        2,
    ),
    (
        |files| {
            let (a, _) = files.lookup("a")?;
            files.resize(a, 90_000, 6)
        },
        0,
    ),
    (
        |files| {
            let (a, _) = files.lookup("a")?;
            files.resize(a, 4096, 7)
        },
        0,
    ),
    (|files| files.rename("a", "d/b", 8), 0),
    (|files| files.rename("e", "d/b", 9), 0),
    (|files| files.create_with("d/c", &[4; 90], 10).map(drop), 1),
    (|files| files.remove("d/c", 11), 0),
    (|files| files.remove("d/b", 12), 0),
];

#[test]
fn a_small_operation_writes_its_data_and_one_block() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let before = generation(&mut files);
    for (at, (operation, blocks)) in SMALL.into_iter().enumerate() {
        let done = files.volume.device().operations;
        operation(&mut files).unwrap();
        let done = files.volume.device().operations - done;
        assert_eq!(done, blocks + 2, "{at}");
        assert_eq!(generation(&mut files), before, "{at}");
        assert_eq!(files.volume.log_len() as usize, at + 1);
        let found = read_all(&mut files);
        check_whole(&mut files);
        assert_eq!(after_a_mount(&mut files), found, "{at}");
    }
}

#[test]
fn the_log_does_not_take_what_needs_a_block_commit() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let refused: [Operation; 4] = [
        |files| files.create_with("a", &vec![1; 130 * BLOCK], 1).map(drop),
        |files| {
            let (a, _) = files.lookup("a")?;
            files.resize(a, 9 * BLOCK as u64 + 5, 2)
        },
        |files| {
            let (a, _) = files.lookup("a")?;
            for at in 0..4 {
                files.write(a, at * 2 * BLOCK as u64, &[1], 3)?;
            }
            files.commit_blocks()?;
            files.remove("a", 4)
        },
        |files| {
            files.create_with("b", &[1], 5)?;
            files.discard_some().map(drop)
        },
    ];
    for operation in refused {
        let before = generation(&mut files);
        operation(&mut files).unwrap();
        assert_ne!(generation(&mut files), before);
        assert_eq!(files.volume.log_len(), 0);
    }
}

#[test]
fn extreme_a_full_log_goes_on_after_a_block_commit() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let log = files.volume.superblock().unwrap().space.journal().log();
    let a = files.create("a", Kind::File, 1).unwrap();
    let before = generation(&mut files);
    for at in 0..u64::from(10 * log) {
        files.write(a, at, &[7], at).unwrap();
        assert!(files.volume.log_len() <= log);
    }
    let commits = generation(&mut files) - before;
    assert!((9..=20).contains(&commits), "{commits}");
    let found = read_all(&mut files);
    assert_eq!(after_a_mount(&mut files), found);
}

#[test]
fn a_new_inode_with_a_key_waits_in_the_log() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let mut key = [7; FILE_KEY];
    key[2..8].fill(0);
    let inode = Inode {
        kind: Kind::File,
        created: 1,
        key,
        ..Inode::default()
    };
    files.new_inode(inode).unwrap();
    assert!(files.record.entries().is_some());
}

/// The most blocks that the log then has to choose, of a file that had `inline`
/// extents in its inode, or a tree of `levels`, and got `added` more.
fn chosen(inline: usize, levels: Option<u8>, added: usize) -> Option<usize> {
    let mut record = Record::new();
    record.add(&Entry::Free(ROOT));
    record.start_growth(5, Growth::from(inline, levels));
    for _ in 0..added {
        record.grow(5);
    }
    record.entries().map(|(_, chosen)| chosen)
}

#[test]
fn a_tree_made_in_the_log_is_one_block() {
    assert_eq!(chosen(0, None, INLINE), Some(0));
    assert_eq!(chosen(1, None, INLINE), Some(1));
    assert_eq!(chosen(1, None, PER_LEAF - 1), Some(1));
    assert_eq!(chosen(1, None, PER_LEAF), None);
    assert_eq!(chosen(0, Some(2), PER_LEAF), Some(3 * PER_LEAF));
}

/// The log takes a change only while there is room to choose other blocks when it
/// is carried out: here two for the leaves of a directory that splits, and
/// one for the block of extents it may need, besides those it took itself.
#[test]
fn a_split_waits_in_the_log_only_with_blocks_to_spare() {
    let long = |at: u32| format!("{at}{}", "l".repeat(250 - at as usize / 10));
    let mut logged = Vec::new();
    for spare in 0..5 {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        for at in 0..15 {
            files.create(&long(at), Kind::File, 1).unwrap();
        }
        fill(&mut files, 3 + spare);
        for count in 0..9 {
            assert_eq!(files.has_free(count), Ok(count <= 3 + spare));
        }
        let before = generation(&mut files);
        files.create(&long(15), Kind::File, 1).unwrap();
        logged.push(generation(&mut files) == before);
        let mut disk = files.volume.device().clone();
        let mut mounted = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        mounted.commit_blocks().unwrap();
        assert_eq!(read_all(&mut mounted), read_all(&mut files));
    }
    assert_eq!(logged, [false, false, false, true, true]);
}

/// A block that a logical commit freed keeps its content until a block commit,
/// since a mount still checks it, and the space comes back when it is needed.
#[test]
fn a_full_disk_takes_the_space_that_the_log_frees() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for name in ["a", "b", "c", "d", "e", "f"] {
        files.create_with(name, &vec![1; 100 * BLOCK], 1).unwrap();
    }
    for round in 0..30_u8 {
        files.remove("a", 2).unwrap();
        files
            .create_with("a", &vec![round; 100 * BLOCK], 3)
            .unwrap();
    }
    let found = read_all(&mut files);
    assert_eq!(after_a_mount(&mut files), found);
}

#[test]
fn a_volume_to_read_only_shows_what_the_log_has() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.volume.superblock_mut().unwrap().flags.ro_compat = 1 << 40;
    files.commit_blocks().unwrap();
    files.volume.know();
    files.create_with("a", &[5; 5000], 1).unwrap();
    assert_eq!(files.volume.log_len(), 1);
    drop(files);
    disk.settle();
    let before = disk.operations;
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    let (a, _) = files.lookup("a").unwrap();
    let mut content = vec![0; 5001];
    assert_eq!(files.read(a, 0, &mut content), Ok(5000));
    assert_eq!(content[..5000], [5; 5000]);
    assert_eq!(files.write(a, 0, &[1], 2), Err(Error::ReadOnly));
    assert_eq!(files.remove("a", 2), Err(Error::ReadOnly));
    drop(files);
    assert_eq!(disk.operations, before);
}

/// The disk refuses a commit, at each of its writes, and the volume is then only
/// read: what it had is there, and nothing more reaches the disk.
#[test]
fn a_volume_only_read_after_a_failed_commit_writes_nothing_more() {
    for left in 0..30 {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        files.create_with("a", &[5; 5000], 1).unwrap();
        files.volume.device().left = Some(left);
        let is_recorded = files.record_boot(9, 9).is_ok();
        files.volume.device().left = None;
        assert!(!files.is_only_read());
        files.only_read();
        assert!(files.is_only_read());
        let before = files.volume.device().operations;
        let (a, _) = files.lookup("a").unwrap();
        let mut content = vec![0; 5001];
        assert_eq!(files.read(a, 0, &mut content), Ok(5000));
        assert_eq!(content[..5000], [5; 5000]);
        assert_eq!(files.write(a, 0, &[1], 2), Err(Error::ReadOnly));
        assert_eq!(files.create_with("b", &[1], 2), Err(Error::ReadOnly));
        assert_eq!(files.remove("a", 2), Err(Error::ReadOnly));
        assert_eq!(files.record_boot(10, 9), Err(Error::ReadOnly));
        assert_eq!(files.volume.device().operations, before, "{left}");
        assert!(!after_a_mount(&mut files).is_empty());
        if is_recorded {
            return;
        }
    }
    panic!("the commit never went through");
}

/// Once the log cannot be written nothing says what it has until it is read
/// again, and the files then have the last operation or not.
#[test]
fn a_disk_that_refuses_the_log_loses_nothing_before() {
    for left in 0..3 {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        files.create_with("a", &[1], 1).unwrap();
        files.volume.device().left = Some(left);
        assert_eq!(files.create_with("b", &[2], 2), Err(Error::Device));
        assert!(files.lookup("a").is_ok());
        assert_eq!(files.create_with("z", &[2], 2), Err(Error::Device));
        files.volume.device().left = None;
        assert!(files.lookup("a").is_ok());
        let has_b = files.lookup("b").is_ok();
        files.create_with("c", &[3], 3).unwrap();
        let names = read_all(&mut files);
        assert_eq!(names.len(), if has_b { 3 } else { 2 });
        check_whole(&mut files);
        assert_eq!(after_a_mount(&mut files), names);
    }
}

/// The disk refuses the flush of the last operation, which the volume finds in
/// its cache when it is mounted again: the next commit makes that safe first.
#[test]
fn what_only_the_cache_of_the_disk_has_is_flushed_before_it_is_kept() {
    for left in 0..40 {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        let a = files.create_with("a", &[1; 5000], 1).unwrap();
        files.commit_blocks().unwrap();
        files.create("z", Kind::File, 1).unwrap();
        files.volume.device().left = Some(3);
        assert_eq!(files.write(a, 0, &[2; 5000], 2), Err(Error::Device));
        drop(files);
        disk.left = None;
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        files.volume.device().left = Some(left);
        let _created = files.create("c", Kind::File, 3);
        drop(files);
        disk.lands = !0b11;
        disk.lose_power();
        disk.left = None;
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        assert_eq!(files.read(a, 0, &mut [0; 5000]), Ok(5000), "{left}");
    }
}

/// The log takes as much as a mount can carry out, and no more: here each
/// operation changes blocks that the ones before it changed too.
#[test]
fn a_mount_carries_out_the_fullest_log() {
    const DIRECTORIES: usize = 260;
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, 4 * GROUP);
    for at in 0..DIRECTORIES {
        files.create(&format!("d{at}"), Kind::Directory, 1).unwrap();
        for name in 0..15 {
            let path = format!("d{at}/{name}");
            files.create(&path, Kind::File, 1).unwrap();
        }
    }
    files.commit_blocks().unwrap();
    let mut longest = (0, disk_of(&mut files));
    for at in 0.. {
        let (directory, name) = (at % DIRECTORIES, at / DIRECTORIES);
        let from = format!("d{directory}/{name}");
        let to = format!("d{directory}/z{name}");
        files.rename(&from, &to, 2).unwrap();
        if files.volume.log_len() <= longest.0 {
            break;
        }
        longest = (files.volume.log_len(), disk_of(&mut files));
    }
    let (len, mut disk) = longest;
    let mut files = Files::mount(mounted(&mut disk, 4 * GROUP)).unwrap();
    assert!(len < files.volume.superblock().unwrap().space.journal().log());
}

fn disk_of(files: &mut Files<&mut Disk>) -> Disk {
    files.volume.device().clone()
}

/// A last operation without its data stays undone, also when the next one
/// writes the same data.
#[test]
fn an_operation_left_out_never_comes_back() {
    for discards in [false, true] {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        files.create("k", Kind::File, 1).unwrap();
        files.volume.device().settle();
        files.volume.device().left = Some(2);
        assert_eq!(files.create_with("a", &[5; 10], 1), Err(Error::Device));
        drop(files);
        (disk.left, disk.lands) = (None, 0b10);
        disk.lose_power();
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        assert_eq!(files.lookup("a"), Err(Error::NotFound));
        if discards {
            files.discard_some().unwrap();
            files.volume.device().settle();
        }
        files.volume.device().left = Some(1);
        assert_eq!(files.create_with("b", &[5; 10], 1), Err(Error::Device));
        drop(files);
        disk.settle();
        disk.left = None;
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        assert_eq!(files.lookup("a"), Err(Error::NotFound));
        assert!(files.lookup("k").is_ok());
    }
}

#[test]
fn an_operation_that_a_failed_disk_lost_leaves_an_old_log() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.volume.device().settle();
    files.volume.device().left = Some(2);
    assert_eq!(files.create_with("a", &[5; 10], 1), Err(Error::Device));
    let disk = files.volume.device();
    (disk.left, disk.lands) = (None, 0b10);
    disk.lose_power();
    assert_eq!(files.lookup("a"), Err(Error::NotFound));
    assert!(files.volume.is_logged());
    files.discard_some().unwrap();
    assert!(!files.volume.is_logged());
}

#[test]
fn a_log_that_only_names_damage_is_stale_before_anything_is_discarded() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let b = files.create_with("b", &[6; BLOCK], 1).unwrap();
    files.commit_blocks().unwrap();
    let first = files.volume.superblock().unwrap().inode_file.extents[0].unwrap();
    files.write(b, 0, &[7; BLOCK], 2).unwrap();
    files.write(b, BLOCK as u64, &[7], 2).unwrap();
    drop(files);
    let mut files = damaged(&mut disk, first.physical);
    assert_eq!(files.lost(), 1);
    files.discard_some().unwrap();
    assert!(!files.volume.is_logged());
    drop(files);
    let mut files = damaged(&mut disk, first.physical);
    let mut content = [0; BLOCK];
    assert_eq!(files.read(b, 0, &mut content), Ok(BLOCK));
    assert_eq!(content, [6; BLOCK]);
}

#[test]
fn a_damaged_bitmap_keeps_no_log_from_being_mounted() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create_with("old", &[1; 10], 1).unwrap();
    files.create("d", Kind::Directory, 1).unwrap();
    files.commit_blocks().unwrap();
    files.create("d/x", Kind::File, 1).unwrap();
    drop(files);
    let mut files = damaged(&mut disk, bitmap(0));
    let (old, _) = files.lookup("old").unwrap();
    assert_eq!(files.read(old, 0, &mut [0; 20]), Ok(10));
}

/// The disk shows an operation whose flush it refused, and then drops it.
#[test]
fn what_a_disk_drops_from_its_cache_takes_nothing_safe_with_it() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("k", Kind::File, 1).unwrap();
    files.volume.device().settle();
    files.volume.device().left = Some(1);
    for name in ["a", "b"] {
        assert_eq!(files.create(name, Kind::File, 1), Err(Error::Device));
    }
    let disk = files.volume.device();
    (disk.left, disk.lands) = (None, 0);
    disk.lose_power();
    assert!(files.lookup("k").is_ok());
    assert_eq!(files.lookup("a"), Err(Error::NotFound));
    files.create("c", Kind::File, 1).unwrap();
}

/// The files on `disk` once a byte of `block` changed there.
fn damaged(disk: &mut Disk, block: u64) -> Files<&mut Disk> {
    disk.settle();
    disk.blocks.get_mut(&block).unwrap()[9] ^= 1;
    Files::mount(mounted(disk, MIN_BLOCKS)).unwrap()
}

#[test]
fn damage_to_a_file_or_directory_in_the_log_is_theirs_alone() {
    for is_directory in [false, true] {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        files.create("d", Kind::Directory, 1).unwrap();
        files.create("d/x", Kind::File, 1).unwrap();
        let a = files.create("a", Kind::File, 1).unwrap();
        for at in 0..5 {
            files.write(a, 2 * at * BLOCK as u64, &[1], 1).unwrap();
        }
        files.commit_blocks().unwrap();
        let block = if is_directory {
            files.lookup("d").unwrap().1.extents[0].unwrap().physical
        } else {
            files.open(a).unwrap().extent_tree
        };
        files.write(a, 100 * BLOCK as u64, &[1], 1).unwrap();
        files.create("d/y", Kind::File, 1).unwrap();
        files.create_with("other", &[5; 10], 1).unwrap();
        assert_eq!(files.volume.log_len(), 3);
        drop(files);
        let mut files = damaged(&mut disk, block);
        assert_eq!(files.lost(), 1 + usize::from(is_directory));
        for _ in 0..2 {
            let (other, _) = files.lookup("other").unwrap();
            assert_eq!(files.read(other, 0, &mut [0; 20]), Ok(10));
            assert_eq!(files.lookup("d/y").is_ok(), !is_directory);
            let read = files.read(a, 100 * BLOCK as u64, &mut [0; 1]);
            assert_eq!(read == Ok(1), is_directory);
            files.create_with("more", &[1], 1).unwrap();
            files.remove("more", 1).unwrap();
        }
    }
}

/// Only the last logical commit may lack its data after a power loss.
#[test]
fn damage_to_what_the_log_names_takes_no_later_operation_back() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let gone = files.create_with("gone", &[1; 10], 1).unwrap();
    let block = files.open(gone).unwrap().extents[0].unwrap().physical;
    files.remove("gone", 1).unwrap();
    let mut last = 0;
    for name in ["b", "c"] {
        let owner = files.create_with(name, &[2; 10], 1).unwrap();
        last = files.open(owner).unwrap().extents[0].unwrap().physical;
    }
    drop(files);
    let mut other = disk.clone();
    let mut files = damaged(&mut other, block);
    assert_eq!(read_all(&mut files).len(), 2);
    let mut files = damaged(&mut disk, last);
    assert_eq!(read_all(&mut files).len(), 1);
}

/// The block commits while a file gets `extents` of them and loses them, once
/// for each slot of the journal.
fn commits_of_a_file_made_again(extents: u64) -> u64 {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, 128 * GROUP);
    let slots = files.volume.superblock().unwrap().space.journal().slots();
    let a = files.create("a", Kind::File, 1).unwrap();
    let before = generation(&mut files);
    for _ in 0..slots {
        for at in 0..extents {
            files.write(a, 2 * at * BLOCK as u64, &[1], 1).unwrap();
        }
        files.resize(a, 0, 1).unwrap();
    }
    generation(&mut files) - before
}

/// Each time a file is emptied its next tree counts again.
#[test]
fn trees_made_again_count_each_time() {
    let commits = commits_of_a_file_made_again(3);
    assert!((5..=9).contains(&commits), "{commits}");
}

#[test]
fn extents_that_went_away_do_not_count_as_a_tree() {
    assert_eq!(commits_of_a_file_made_again(INLINE as u64), 0);
}

#[test]
fn extreme_a_log_that_names_more_groups_than_fit_is_refused() {
    let blocks = 1 << 27;
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, blocks);
    let a = files.create("a", Kind::File, 1).unwrap();
    files.commit_blocks().unwrap();
    for part in 0..100_u64 {
        let mut entries = Vec::new();
        for at in part * 50..(part + 1) * 50 {
            let extent = Extent {
                logical: at,
                physical: (at + 1) * GROUP + 200,
                len: 1,
                unwritten: true,
            };
            let entry = Entry::AddExtent {
                inode: a.inode,
                extent,
                tags: vec![[0; TAG]],
            };
            entry.encode(&mut entries);
        }
        assert_eq!(files.volume.log(&entries, 0), Ok(true));
    }
    drop(files);
    let mut files = Files::new(mounted(&mut disk, blocks));
    assert_eq!(files.ready(), Err(Error::Refused(Refused::Corrupt)));
    assert!(files.freed.len() < 1000);
}

/// Entries that the files of the volume do not allow, under a right tag.
#[test]
fn an_entry_that_cannot_be_done_is_left_out() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create_with("a", &[1; 10], 1).unwrap();
    files.create("d", Kind::Directory, 1).unwrap();
    files.commit_blocks().unwrap();
    let superblock = *files.volume.superblock().unwrap();
    let free = Owner {
        inode: superblock.first_free,
        generation: 1,
    };
    let (d, inode) = files.lookup("d").unwrap();
    let used = files.open(a).unwrap().extents[0].unwrap();
    let set = |owner, size| Entry::Set {
        owner,
        size,
        created: 1,
        content_changed: 1,
        inode_changed: 1,
    };
    let make = |owner| Entry::Make {
        owner,
        created: 1,
        kind: Kind::GuestLink,
        key: [0; FILE_KEY],
    };
    let name = |inode, name: &[u8]| Name {
        inode,
        name: name.into(),
    };
    let next = Owner {
        generation: a.generation + 1,
        ..a
    };
    let add = |inode, logical, physical| Entry::AddExtent {
        inode,
        extent: Extent {
            logical,
            physical,
            len: 1,
            unwritten: true,
        },
        tags: vec![[0; TAG]],
    };
    let space = used.physical + 300;
    let wrong = [
        vec![set(next, 5)],
        vec![set(d, BLOCK as u64)],
        vec![set(free, 5)],
        vec![make(next)],
        vec![add(a.inode, 0, space)],
        vec![add(a.inode, 1, used.physical)],
        vec![add(d.inode, 0, space)],
        vec![Entry::Free(a)],
        vec![Entry::Free(next)],
        vec![Entry::Free(free)],
        vec![Entry::AddName {
            directory: a.inode,
            name: name(a.inode, b"b"),
        }],
        vec![Entry::AddName {
            directory: 1,
            name: name(free.inode, b"b"),
        }],
        vec![Entry::AddName {
            directory: 1,
            name: name(a.inode, b"a"),
        }],
        vec![Entry::RemoveName {
            directory: 1,
            name: name(d.inode, b"a"),
        }],
        vec![Entry::RemoveName {
            directory: 1,
            name: name(a.inode, b"b"),
        }],
    ];
    assert_eq!(inode.kind, Kind::Directory);
    let before = read_all(&mut files);
    drop(files);
    disk.settle();
    for entries in wrong {
        let mut disk = disk.clone();
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        files.volume.superblock_mut().unwrap().epoch += 1;
        files.commit_blocks().unwrap();
        let mut raw = Vec::new();
        for entry in &entries {
            entry.encode(&mut raw);
        }
        assert_eq!(files.volume.log(&raw, 0), Ok(true));
        drop(files);
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        assert_eq!(files.lost(), 1, "{entries:?}");
        assert_eq!(read_all(&mut files), before, "{entries:?}");
        check_whole(&mut files);
    }
}

/// The files of the volume on `disk` once its log has `entries` too.
fn with_logged<'d>(disk: &'d mut Disk, entries: &[Entry]) -> Files<&'d mut Disk> {
    let mut files = Files::mount(mounted(disk, MIN_BLOCKS)).unwrap();
    files.volume.superblock_mut().unwrap().epoch += 1;
    files.commit_blocks().unwrap();
    let mut raw = Vec::new();
    for entry in entries {
        entry.encode(&mut raw);
    }
    assert_eq!(files.volume.log(&raw, 0), Ok(true));
    drop(files);
    Files::mount(mounted(disk, MIN_BLOCKS)).unwrap()
}

fn made(inode: u64, generation: u64) -> Entry {
    Entry::Make {
        owner: Owner { inode, generation },
        created: 1,
        kind: Kind::File,
        key: [0; FILE_KEY],
    }
}

/// What the log made of it may still be open.
#[test]
fn a_number_that_could_not_be_reserved_goes_to_no_file() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create("a", Kind::File, 1).unwrap();
    files.create("b", Kind::File, 1).unwrap();
    files.commit_blocks().unwrap();
    files.remove("a", 1).unwrap();
    files.commit_blocks().unwrap();
    let superblock = *files.volume.superblock().unwrap();
    assert_eq!(superblock.first_free, a.inode);
    drop(files);
    disk.settle();
    let mut files = with_logged(&mut disk, &[made(a.inode, a.generation)]);
    assert_eq!(files.lookup("a"), Err(Error::NotFound));
    let new = files.create("c", Kind::File, 1).unwrap();
    assert_eq!(new.inode, superblock.inodes);
}

#[test]
fn an_inode_file_that_lacks_a_number_of_the_log_grows_no_more() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.commit_blocks().unwrap();
    let inodes = files.volume.superblock().unwrap().inodes;
    drop(files);
    disk.settle();
    let mut files = with_logged(&mut disk, &[made(inodes + 1, 1)]);
    let mut made = 0;
    let refused = loop {
        match files.create(&format!("{made}"), Kind::File, 1) {
            Ok(_) => made += 1,
            Err(error) => break error,
        }
        assert!(made < inodes);
    };
    assert_eq!(refused, Error::Full);
    assert_eq!(files.volume.superblock().unwrap().inodes, inodes);
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    files.create("new", Kind::File, 1).unwrap();
}

/// The list of free inodes would go on at one in use.
#[test]
fn a_number_that_is_not_the_first_free_one_is_not_made() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let first = files.volume.superblock().unwrap().first_free;
    drop(files);
    disk.settle();
    let mut files = with_logged(&mut disk, &[made(first + 1, 1), made(first, 1)]);
    files.commit_blocks().unwrap();
    check_whole(&mut files);
}

/// A number is used once between block commits.
#[test]
fn a_log_that_makes_an_inode_twice_is_refused() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.volume.superblock_mut().unwrap().epoch += 1;
    files.commit_blocks().unwrap();
    let number = files.volume.superblock().unwrap().first_free;
    for generations in [[1, 2], [2, 2]] {
        let mut disk = files.volume.device().clone();
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        files.volume.superblock_mut().unwrap().epoch += 1;
        files.commit_blocks().unwrap();
        let mut raw = Vec::new();
        for generation in generations {
            made(number, generation).encode(&mut raw);
        }
        assert_eq!(files.volume.log(&raw, 0), Ok(true));
        drop(files);
        let done = Files::mount(mounted(&mut disk, MIN_BLOCKS)).map(|_| ());
        assert_eq!(done, Err(Error::Refused(Refused::Corrupt)));
    }
}

/// A rename whose new name finds no free block leaves the old one.
#[test]
fn a_logical_commit_that_meets_damage_is_left_out_as_a_whole() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let old = files.create_with("old", &[1; 10], 1).unwrap();
    files.create("d", Kind::Directory, 1).unwrap();
    files.commit_blocks().unwrap();
    files.rename("old", "d/new", 2).unwrap();
    assert_eq!(files.volume.log_len(), 1);
    drop(files);
    let mut files = damaged(&mut disk, bitmap(0));
    assert_eq!(files.lookup("old").unwrap().0, old);
    assert_eq!(files.lookup("d/new"), Err(Error::NotFound));
    assert_eq!(files.lost(), 1);
}

/// The files after a mount whose log has what `change` does to the file "a",
/// whose blocks cannot be freed, since their tags are damaged.
fn with_damaged_tags(
    disk: &mut Disk,
    change: impl FnOnce(&mut Files<&mut Disk>, Owner),
) -> Files<&mut Disk> {
    let mut files = fresh(disk, MIN_BLOCKS);
    files.create("first", Kind::File, 1).unwrap();
    let mut made = Vec::new();
    for (name, blocks) in [("x", 200), ("a", 1), ("y", 200)] {
        let content = vec![1; blocks * BLOCK];
        made.push(files.create_with(name, &content, 1).unwrap());
    }
    files.commit_blocks().unwrap();
    let place = files.open(made[1]).unwrap().extents[0].unwrap().physical;
    change(&mut files, made[1]);
    assert_ne!(files.volume.log_len(), 0);
    drop(files);
    damaged(disk, tree_node(0, place))
}

#[test]
fn a_file_with_a_change_left_out_takes_no_later_one() {
    let mut disk = Disk::default();
    let mut files = with_damaged_tags(&mut disk, |files, a| {
        files.write(a, 0, &[2; BLOCK], 5).unwrap();
        files.write(a, 5 * BLOCK as u64, &[2], 7).unwrap();
        files.create_with("b", &[3; 10], 1).unwrap();
        files.rename("a", "c", 1).unwrap();
    });
    assert_eq!(files.lookup("c"), Err(Error::NotFound));
    let (_, a) = files.lookup("a").unwrap();
    assert_eq!((a.size, a.content_changed), (BLOCK as u64, 1));
    assert!(files.lookup("b").is_ok());
    assert_eq!(files.lost(), 1);
}

/// Damage found by a block commit would keep all of the log from being done.
#[test]
fn what_a_block_commit_cannot_do_never_goes_in_the_log() {
    let mut disk = Disk::default();
    let mut files = with_damaged_tags(&mut disk, |files, _| {
        files.create("b", Kind::File, 1).unwrap();
    });
    files.commit_blocks().unwrap();
    let (a, _) = files.lookup("a").unwrap();
    let refused = Err(Error::Refused(Refused::Corrupt));
    assert_eq!(files.write(a, 0, &[2; BLOCK], 2), refused);
    files.remove("a", 2).unwrap();
    files.create("a", Kind::File, 2).unwrap();
    files.commit_blocks().unwrap();
    assert_eq!(files.lost(), 1);
}

/// A failed commit has the log read again, whose last operation was safe.
#[test]
fn damage_to_the_last_operation_takes_no_safe_one_back() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create_with("a", &[1; 10], 1).unwrap();
    let block = files.open(a).unwrap().extents[0].unwrap().physical;
    let disk = files.volume.device();
    disk.settle();
    disk.blocks.get_mut(&block).unwrap()[9] ^= 1;
    disk.left = Some(0);
    assert_eq!(files.create("b", Kind::File, 1), Err(Error::Device));
    files.volume.device().left = None;
    assert_eq!(files.lookup("a").unwrap().0, a);
    files.create("b", Kind::File, 1).unwrap();
}

/// Its name goes to a new file, which the damage does not touch.
#[test]
fn a_damaged_file_removed_and_made_again_has_its_new_content() {
    for writes_before in [false, true] {
        let mut disk = Disk::default();
        let mut files = with_damaged_tags(&mut disk, |files, a| {
            if writes_before {
                files.write(a, 0, &[2; BLOCK], 1).unwrap();
            }
            files.remove("a", 1).unwrap();
            let new = files.create_with("a", &[3; 10], 1).unwrap();
            assert_ne!(new.inode, a.inode);
            files.write(new, 0, &[4; 5], 1).unwrap();
        });
        assert_eq!(files.lost(), 1);
        for _ in 0..2 {
            let (new, _) = files.lookup("a").unwrap();
            let mut content = [0; 20];
            assert_eq!(files.read(new, 0, &mut content), Ok(10));
            assert_eq!(content[..10], [4, 4, 4, 4, 4, 3, 3, 3, 3, 3]);
            files.commit_blocks().unwrap();
        }
    }
}

/// The inode of "d/y" is never made, and the list goes on after it.
#[test]
fn an_inode_not_made_keeps_no_later_file_out() {
    for grows in [false, true] {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        let d = files.create("d", Kind::Directory, 1).unwrap();
        files.create("d/x", Kind::File, 1).unwrap();
        let mut others = 0;
        while grows && files.volume.superblock().unwrap().first_free != 0 {
            files.create(&format!("{others}"), Kind::File, 1).unwrap();
            others += 1;
        }
        files.commit_blocks().unwrap();
        let block = files.open(d).unwrap().extents[0].unwrap().physical;
        files.create("d/y", Kind::File, 1).unwrap();
        files.create_with("a", &[1; 10], 1).unwrap();
        files.remove("d/y", 1).unwrap();
        files.create_with("b", &[2; 10], 1).unwrap();
        assert_eq!(files.volume.log_len(), 4);
        drop(files);
        let mut files = damaged(&mut disk, block);
        for name in ["a", "b"] {
            let (owner, _) = files.lookup(name).unwrap();
            assert_eq!(files.read(owner, 0, &mut [0; 20]), Ok(10));
        }
        files.create("c", Kind::File, 1).unwrap();
        assert_eq!(files.lost(), 2);
    }
}

#[test]
fn an_inode_made_again_has_its_date_and_key() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("a", Kind::File, 1).unwrap();
    files.commit_blocks().unwrap();
    let owner = Owner {
        inode: files.volume.superblock().unwrap().first_free,
        generation: 1,
    };
    drop(files);
    let mut key = [7; FILE_KEY];
    key[2..8].fill(0);
    let entry = Entry::Make {
        owner,
        created: 9,
        kind: Kind::File,
        key,
    };
    let made = with_logged(&mut disk, &[entry]).load(owner.inode).unwrap();
    assert_eq!((made.created, made.key), (9, key));
}

#[test]
fn a_size_no_guest_link_may_have_is_left_out() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("a", Kind::File, 1).unwrap();
    files.commit_blocks().unwrap();
    let owner = Owner {
        inode: files.volume.superblock().unwrap().first_free,
        generation: 1,
    };
    let mut raw = Vec::new();
    Entry::Make {
        owner,
        created: 1,
        kind: Kind::GuestLink,
        key: [0; FILE_KEY],
    }
    .encode(&mut raw);
    Entry::Set {
        owner,
        size: 1 << 40,
        created: 1,
        content_changed: 1,
        inode_changed: 1,
    }
    .encode(&mut raw);
    assert_eq!(files.volume.log(&raw, 0), Ok(true));
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    files.commit_blocks().unwrap();
    assert_eq!(files.load(owner.inode).unwrap().size, 0);
}

#[derive(Debug, Clone)]
enum Small {
    Create(u8),
    /// Many names in one directory, which splits.
    CreateLong(u8, u8),
    Write(u8, u8, u8),
    Cut(u8, u8),
    Remove(u8),
    Rename(u8, u8),
}

fn small() -> impl Strategy<Value = Small> {
    let at = 0..30_u8;
    prop_oneof![
        2 => at.clone().prop_map(Small::Create),
        4 => (at.clone(), 0..12_u8).prop_map(|(at, more)| Small::CreateLong(at, more)),
        6 => (0..4_u8, any::<u8>(), 1..6_u8).prop_map(|(at, block, len)| Small::Write(at, block, len)),
        1 => (0..4_u8, any::<u8>()).prop_map(|(at, block)| Small::Cut(at, block)),
        2 => at.clone().prop_map(Small::Remove),
        1 => (at.clone(), at).prop_map(|(from, to)| Small::Rename(from, to)),
    ]
}

fn path(at: u8) -> String {
    format!("{}{at}", "n".repeat(usize::from(at) * 8))
}

fn run(files: &mut Files<&mut Disk>, small: &Small) -> Result<(), Error> {
    match *small {
        Small::Create(at) => files.create(&path(at), Kind::File, 1).map(drop),
        Small::CreateLong(at, more) => (0..=more).try_for_each(|more| {
            let path = format!("{at}-{more}{}", "l".repeat(240));
            files.create(&path, Kind::File, 2).map(drop)
        }),
        Small::Write(at, block, len) => {
            let (owner, _) = files.lookup(&path(at))?;
            let data = vec![len; usize::from(len) * BLOCK - 1];
            files.write(owner, u64::from(block) * BLOCK as u64, &data, 3)
        }
        Small::Cut(at, block) => {
            let (owner, _) = files.lookup(&path(at))?;
            files.resize(owner, u64::from(block) * BLOCK as u64, 4)
        }
        Small::Remove(at) => files.remove(&path(at), 5),
        Small::Rename(from, to) => files.rename(&path(from), &path(to), 6),
    }
}

/// Takes free blocks until `left` are free, one of every two where it can, so
/// that nothing chosen later is beside what was before.
fn fill(files: &mut Files<&mut Disk>, left: usize) {
    let mut taken = Vec::new();
    while let Ok(run) = files.allocate(0, 1) {
        taken.push(run);
        if taken.len() % 50 == 0 {
            files.commit_blocks().unwrap();
        }
    }
    let gaps = taken.iter().step_by(2).take(left);
    for (at, run) in gaps.enumerate() {
        files.release(*run).unwrap();
        if at % 50 == 0 {
            files.commit_blocks().unwrap();
        }
    }
    files.commit_blocks().unwrap();
}

proptest! {
    /// On the smallest journal, with the free blocks apart and few of them, a
    /// mount after any operation carries out the log and finds the same.
    #[test]
    fn a_mount_always_carries_out_the_log(
        operations in prop::collection::vec(small(), 1..24),
        left in prop::option::of(5..300_usize),
        is_large in any::<bool>(),
    ) {
        let mut disk = Disk::default();
        let blocks = if is_large { 2 * GROUP } else { MIN_BLOCKS };
        let mut files = fresh(&mut disk, blocks);
        for at in 0..4 {
            files.create(&path(at), Kind::File, 1).unwrap();
        }
        if let (Some(left), false) = (left, is_large) {
            fill(&mut files, left);
        }
        for (at, operation) in operations.iter().enumerate() {
            let done = run(&mut files, operation);
            prop_assert!(
                !matches!(done, Err(Error::Device | Error::Refused(_) | Error::TooLarge)),
                "{:?} {:?}", operation, done
            );
            let mut disk = files.volume.device().clone();
            let mut mounted = Files::mount(mounted(&mut disk, blocks)).unwrap();
            prop_assert_eq!(mounted.lost(), 0);
            mounted.commit_blocks().unwrap();
            if at % 4 == 0 || at + 1 == operations.len() {
                if left.is_none() || is_large {
                    check_whole(&mut mounted);
                }
                prop_assert!(read_all(&mut mounted) == read_all(&mut files));
            }
        }
    }
}
