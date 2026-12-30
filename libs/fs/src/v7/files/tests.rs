//! Edges of the free space and of the extent tree, on a disk in memory. A
//! volume takes minutes to make under Miri.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::vec;

use super::super::extents::{Node, Owner, PER_LEAF};
use super::super::groups::{GROUP, MIN_BLOCKS};
use super::super::inode::{Extent, Inode, Kind, MAX_FILE_BLOCKS};
use super::super::volume::tests::{Disk, create, mounted};
use super::super::{BLOCK, MAX_FILE, Refused, Reserved};
use super::map::Spot;
use super::space::Run;
use super::*;

const OWNER: Owner = Owner {
    inode: 5,
    generation: 2,
};
const CORRUPT: Error = Error::Refused(Refused::Corrupt);
/// The first block of a volume of [`MIN_BLOCKS`] that nothing uses.
const FREE: u64 = 282;

fn file() -> Inode {
    Inode {
        kind: Kind::File,
        generation: 2,
        ..Inode::default()
    }
}

#[test]
fn a_cut_leaves_nothing_to_come_back() {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, MIN_BLOCKS));
    let owner = files.create_with("a", &[7; 9], 1).unwrap();
    files.resize(owner, 5, 1).unwrap();
    files.resize(owner, 9, 1).unwrap();
    let mut content = [1; 9];
    assert_eq!(files.read(owner, 0, &mut content), Ok(9));
    assert_eq!(content, [7, 7, 7, 7, 7, 0, 0, 0, 0]);
}

/// As a damaged file that left the list of files to free has.
#[test]
fn a_file_with_blocks_past_its_size_is_not_resized_to_the_same() {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, MIN_BLOCKS));
    let content = vec![7; 2 * BLOCK];
    let owner = files.create_with("a", &content, 1).unwrap();
    let mut inode = files.open(owner).unwrap();
    inode.size = 5;
    files.store(owner.inode, &inode).unwrap();
    files.commit_blocks().unwrap();
    assert_eq!(files.resize(owner, 5, 1), Err(CORRUPT));
}

#[test]
fn free_blocks_are_taken_near_and_the_longest_place_is_split_last() {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, MIN_BLOCKS));
    let run = |first, len| Ok(Run { first, len });
    assert_eq!(files.allocate(0, 4), run(FREE, 4));
    assert_eq!(files.allocate(300, 4), run(300, 4));
    assert_eq!(files.allocate(0, 14), run(FREE + 4, 14));
    assert_eq!(files.allocate(u64::MAX, 1), run(304, 1));
    assert_eq!(files.allocate(1020, 9), run(1020, 4));
    assert_eq!(files.allocate(1020, 1000), run(305, 1020 - 305));
    assert_eq!(files.allocate(0, 1), Err(Error::Full));
}

#[test]
fn a_freed_block_is_taken_only_after_the_commit() {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, MIN_BLOCKS));
    let all = files.allocate(0, u32::MAX).unwrap();
    assert_eq!(u64::from(all.len), MIN_BLOCKS - FREE);
    files.commit_blocks().unwrap();
    let one = Run { first: 500, len: 1 };
    files.release(one).unwrap();
    assert_eq!(files.release(one), Err(CORRUPT));
    assert_eq!(files.allocate(0, 1), Err(Error::Full));
    files.commit_blocks().unwrap();
    assert_eq!(files.allocate(0, 7), Ok(one));
    assert_eq!(files.allocate(0, 1), Err(Error::Full));
    files.abort();
    assert_eq!(files.allocate(0, 7), Ok(one));
}

#[test]
fn a_full_disk_keeps_what_it_had_and_takes_more_once_there_is_room() {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, MIN_BLOCKS));
    let mut inode = file();
    let content = vec![7; 700 * BLOCK];
    files.write_content(OWNER, &mut inode, 0, &content).unwrap();
    files.commit_blocks().unwrap();
    let mut other = file();
    let refused = files.write_content(OWNER, &mut other, 0, &content);
    assert_eq!(refused, Err(Error::Full));
    files.abort();
    let mut read = vec![0; content.len()];
    assert_eq!(files.read_content(&inode, 0, &mut read), Ok(content.len()));
    assert!(read == content);
    files.unmap(OWNER, &mut inode, 0..MAX_FILE_BLOCKS).unwrap();
    inode.size = 0;
    files.commit_blocks().unwrap();
    assert_eq!(inode, file());
    other = file();
    files.write_content(OWNER, &mut other, 0, &content).unwrap();
}

#[test]
fn a_file_of_one_block_is_replaced_in_a_full_volume() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, MIN_BLOCKS)).unwrap();
    let small = files.create("small", Kind::File, 1).unwrap();
    files.write(small, 0, &[1; 10], 1).unwrap();
    let large = files.create("large", Kind::File, 1).unwrap();
    files.write(large, 0, &[1; BLOCK + 1], 1).unwrap();
    let hole = files.create("hole", Kind::File, 1).unwrap();
    files.resize(hole, 5, 1).unwrap();
    let rest = files.create("rest", Kind::File, 1).unwrap();
    let mut size = 0;
    while files.write(rest, size, &[2; BLOCK], 1).is_ok() {
        size += BLOCK as u64;
    }
    for len in [4, BLOCK, 7] {
        files.replace(small, &vec![3; len], 9).unwrap();
        let mut read = vec![0; 2 * BLOCK];
        assert_eq!(files.read(small, 0, &mut read), Ok(len));
        assert!(read[..len].iter().all(|byte| *byte == 3));
        let inode = files.open(small).unwrap();
        assert_eq!((inode.content_changed, inode.inode_changed), (9, 9));
    }
    for (owner, len) in [(small, BLOCK + 1), (large, 5), (hole, 5)] {
        assert_eq!(files.replace(owner, &vec![4; len], 2), Err(Error::Full));
    }
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    let block = files.open(small).unwrap().extents[0].unwrap().physical;
    let mut content = [9; BLOCK];
    files.volume.read(block, &mut content).unwrap();
    assert!(content[..7] == [3; 7] && content[7..].iter().all(|byte| *byte == 0));
}

#[test]
fn extreme_a_file_past_max_file_is_refused() {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, MIN_BLOCKS));
    let mut inode = file();
    for (offset, len) in [
        (MAX_FILE, 1),
        (MAX_FILE - 1, 2),
        (u64::MAX, 1),
        (10 * MAX_FILE, 9),
    ] {
        let refused = files.write_content(OWNER, &mut inode, offset, &vec![1; len]);
        assert_eq!(refused, Err(Error::TooLarge));
        let resized = files.resize(OWNER, offset.max(MAX_FILE + 1), 1);
        assert_eq!(resized, Err(Error::TooLarge));
    }
    assert_eq!(inode, file());
    files
        .write_content(OWNER, &mut inode, MAX_FILE - 1, &[3])
        .unwrap();
    assert_eq!(inode.size, MAX_FILE);
    let mut last = [0; 3];
    assert_eq!(files.read_content(&inode, MAX_FILE - 2, &mut last), Ok(2));
    assert_eq!(last, [0, 3, 0]);
    assert_eq!(files.find(&inode, 0), Ok(Spot::Hole(MAX_FILE_BLOCKS - 1)));
}

/// A file whose tree has three levels, with an extent at each odd block.
fn deep(files: &mut Files<&mut Disk>, count: u64) -> Inode {
    let mut inode = file();
    for at in 0..count {
        files.add_extent(OWNER, &mut inode, single(at)).unwrap();
        if at % 5000 == 0 {
            files.commit_blocks().unwrap();
        }
    }
    files.commit_blocks().unwrap();
    inode
}

/// The extents point at the same few blocks, which nothing reads.
fn single(at: u64) -> Extent {
    Extent {
        logical: 2 * at + 1,
        physical: GROUP + 200 + 2 * (at % 100),
        len: 1,
        unwritten: false,
    }
}

#[test]
fn a_tree_grows_a_level_at_a_time_and_goes_away_when_empty() {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, 2 * GROUP));
    let count = 17_000;
    let mut inode = deep(&mut files, count);
    let mut top = [0; BLOCK];
    files.volume.read(inode.extent_tree, &mut top).unwrap();
    assert_eq!(top[0], 2);
    for at in (0..count).step_by(97) {
        assert_eq!(files.find(&inode, 2 * at + 1), Ok(Spot::Extent(single(at))));
        assert!(matches!(files.find(&inode, 2 * at), Ok(Spot::Hole(end)) if end > 2 * at));
    }
    let again = files.add_extent(OWNER, &mut inode, single(8000));
    assert_eq!(again, Err(CORRUPT));
    for at in 0..count {
        files.remove_extent(&mut inode, single(at)).unwrap();
        if at % 5000 == 0 {
            files.commit_blocks().unwrap();
        }
    }
    assert_eq!(inode, file());
}

#[test]
fn a_tree_of_another_file_or_hung_from_a_wrong_place_is_refused() {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, 2 * GROUP));
    let inode = deep(&mut files, PER_LEAF as u64 + 1);
    let mut other = inode;
    other.tree_owner.generation += 1;
    assert_eq!(files.find(&other, 1), Err(CORRUPT));

    let mut raw = [0; BLOCK];
    files.volume.read(inode.extent_tree, &mut raw).unwrap();
    let space = files.volume.superblock().unwrap().space;
    let Ok(Node::Inner(1, right)) = Node::decode(&raw, OWNER, space, Reserved::Zero) else {
        panic!("a tree of one level");
    };
    let refuses = |files: &mut Files<&mut Disk>, wrong: Node, logical| {
        files.write_node(OWNER, inode.extent_tree, &wrong).unwrap();
        assert_eq!(files.find(&inode, logical), Err(CORRUPT));
    };
    let mut swapped = right.clone();
    (swapped[0].block, swapped[1].block) = (right[1].block, right[0].block);
    refuses(&mut files, Node::Inner(1, swapped.clone()), 1);
    refuses(&mut files, Node::Inner(1, swapped), 200);
    let mut late = right.clone();
    late[1].logical += 2;
    refuses(&mut files, Node::Inner(1, late), 300);
    refuses(&mut files, Node::Inner(2, right.clone()), 1);
    let mut itself = right;
    itself[0].block = inode.extent_tree;
    refuses(&mut files, Node::Inner(1, itself), 1);
}

#[test]
fn a_block_of_extents_splits_only_when_it_has_no_room() {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, 2 * GROUP));
    let mut inode = deep(&mut files, PER_LEAF as u64);
    let level = |files: &mut Files<&mut Disk>, inode: &Inode| {
        let mut top = [0; BLOCK];
        files.volume.read(inode.extent_tree, &mut top).unwrap();
        top[0]
    };
    assert_eq!(level(&mut files, &inode), 0);
    let next = single(PER_LEAF as u64);
    files.add_extent(OWNER, &mut inode, next).unwrap();
    assert_eq!(level(&mut files, &inode), 1);
}

/// Another try could put a commit on top of one that the disk may still have.
#[test]
fn a_change_that_the_disk_refuses_is_not_tried_again() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, MIN_BLOCKS)).unwrap();
    files.create("a", Kind::File, 1).unwrap();
    let before = files.volume.device().operations;
    files.volume.device().left = Some(0);
    assert_eq!(files.create("b", Kind::File, 1), Err(Error::Device));
    assert_eq!(files.volume.device().operations, before + 1);
}

/// Every way in which a write may begin and end inside blocks that have data.
#[test]
fn a_write_changes_only_its_own_bytes() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, MIN_BLOCKS)).unwrap();
    let edges = [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK, 3 * BLOCK - 1];
    for start in edges {
        for end in edges.into_iter().filter(|end| *end > start) {
            let mut whole = vec![7; 3 * BLOCK - 1];
            let a = files.create_with("a", &whole, 1).unwrap();
            files
                .write(a, start as u64, &vec![8; end - start], 1)
                .unwrap();
            whole[start..end].fill(8);
            let mut found = vec![0; whole.len()];
            assert_eq!(files.read(a, 0, &mut found), Ok(whole.len()));
            assert!(found == whole, "{start} {end}");
            files.remove("a", 1).unwrap();
        }
    }
}

#[test]
fn an_extent_loses_its_end_or_its_start_without_being_split() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, MIN_BLOCKS)).unwrap();
    let whole = vec![7; 10 * BLOCK];
    let a = files.create_with("a", &whole, 1).unwrap();
    let mut inode = files.open(a).unwrap();
    let extent = inode.extents[0].unwrap();
    files.unmap(a, &mut inode, 6..10).unwrap();
    let end_lost = Extent { len: 6, ..extent };
    assert_eq!(inode.extents, [Some(end_lost), None]);
    files.unmap(a, &mut inode, 0..2).unwrap();
    let both_lost = Extent {
        logical: 2,
        physical: extent.physical + 2,
        len: 4,
        ..extent
    };
    assert_eq!(inode.extents, [Some(both_lost), None]);
}

/// The service that has the volume runs with a stack of 128 KiB, and its own
/// calls take half of it.
#[test]
fn a_volume_is_used_with_little_stack() {
    let used = std::thread::Builder::new().stack_size(64 * 1024).spawn(|| {
        let mut disk = Disk::default();
        let volume = create(&mut disk, MIN_BLOCKS);
        drop(Files::mount(volume).unwrap());
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        files.create("d", Kind::Directory, 1).unwrap();
        let path = |at: u32| std::format!("d/{at:0100}");
        for at in 0..100 {
            files.create(&path(at), Kind::File, 1).unwrap();
        }
        let number = files.create("a", Kind::File, 1).unwrap();
        files.write(number, 0, &vec![1; 200 * BLOCK], 1).unwrap();
        files.replace(number, &vec![2; 100 * BLOCK], 1).unwrap();
        files.rename("a", "d/a", 1).unwrap();
        files.remove(&path(0), 1).unwrap();
        files.grow().unwrap();
        while files.discard_some().unwrap() {}
        files.create("b", Kind::File, 1).unwrap();
        files.volume.device().left = Some(0);
        assert_eq!(files.commit_blocks(), Err(Error::Device));
        files.volume.device().left = None;
        for path in ["c", "e"] {
            files.create(path, Kind::File, 1).unwrap();
        }
        assert_ne!(files.volume.log_len(), 0);
        drop(files);
        Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    });
    used.unwrap().join().unwrap();
}

#[test]
fn a_boot_is_recorded_whole_and_always_writes() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, MIN_BLOCKS)).unwrap();
    let recorded = |files: &mut Files<&mut Disk>| {
        let superblock = files.superblock().unwrap();
        (superblock.epoch, superblock.header_generation)
    };
    for boot in [(7, 5), (8, 5), (8, 6)] {
        let before = files.device().operations;
        files.record_boot(boot.0, boot.1).unwrap();
        assert!(files.device().operations > before);
        assert_eq!(recorded(&mut files), boot);
        let before = files.device().operations;
        files.record_boot(boot.0, boot.1).unwrap();
        assert!(files.device().operations > before);
        assert_eq!(recorded(&mut files), boot);
    }
    files.device().left = Some(0);
    assert_eq!(files.record_boot(8, 6), Err(Error::Device));
    assert_eq!(files.record_boot(9, 7), Err(Error::Device));
    files.device().left = None;
    assert_eq!(recorded(&mut files), (8, 6));
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    assert_eq!(recorded(&mut files), (8, 6));
}

#[test]
fn it_says_whether_it_was_written_since_an_epoch_was_recorded() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, MIN_BLOCKS)).unwrap();
    assert!(
        files.is_written(),
        "it cannot tell what came before the mount"
    );
    for _ in 0..2 {
        files.record_boot(7, 5).unwrap();
        assert!(!files.is_written());
    }
    files.lookup("/").unwrap();
    assert!(!files.is_written(), "a read changes nothing");
    files.create("/a", Kind::Directory, 0).unwrap();
    assert!(files.is_written(), "in the log");
    files.record_boot(7, 5).unwrap();
    assert!(files.is_written(), "nothing recorded");
    files.device().left = Some(0);
    assert_eq!(files.record_boot(8, 5), Err(Error::Device));
    files.device().left = None;
    assert!(files.is_written());
    files.record_boot(8, 5).unwrap();
    assert!(!files.is_written());
    files.commit_blocks().unwrap();
    assert!(files.is_written(), "in a block commit");
    files.record_boot(9, 5).unwrap();
    files.record_boot(9, 6).unwrap();
    assert!(files.is_written(), "a new header");
    files.record_boot(10, 7).unwrap();
    assert!(!files.is_written(), "a new header in a new epoch");
}

#[test]
fn an_epoch_recorded_after_a_refusal_at_any_step_is_safe() {
    for refused in 0..64 {
        let mut disk = Disk::default();
        let mut files = Files::mount(create(&mut disk, MIN_BLOCKS)).unwrap();
        files.record_boot(7, 5).unwrap();
        files.create("/a", Kind::Directory, 0).unwrap();
        files.device().left = Some(refused);
        let recorded = files.record_boot(8, 5);
        files.device().left = None;
        if recorded.is_ok() {
            assert!(refused > 8, "{refused}");
            return;
        }
        files.record_boot(8, 5).unwrap();
        drop(files);
        disk.lose_power();
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        assert_eq!(files.superblock().unwrap().epoch, 8, "{refused}");
        files.lookup("/a").unwrap();
    }
    panic!("it never recorded the epoch");
}
