//! Files on a disk in memory against a model of what was put in them. Miri
//! would take hours over them.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::collections::{BTreeMap, BTreeSet};
use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::super::extents::{Node, Owner};
use super::super::groups::{GROUP, bitmap, bitmap_place};
use super::super::inode::{Extent, Inode, Kind, MAX_FILE_BLOCKS};
use super::super::volume::tests::{Disk, create, mounted};
use super::super::{BLOCK, Reserved};
use super::map::Spot;
use super::space::Run;
use super::*;

const BLOCKS: u64 = 2 * GROUP;
const OWNER: Owner = Owner {
    inode: 5,
    generation: 2,
};

fn new_files(disk: &mut Disk) -> Files<&mut Disk> {
    Files::new(create(disk, BLOCKS))
}

fn file() -> Inode {
    Inode {
        kind: Kind::File,
        generation: 2,
        ..Inode::default()
    }
}

/// The blocks in use in the volume.
fn used(files: &mut Files<&mut Disk>) -> BTreeSet<u64> {
    let mut used = BTreeSet::new();
    for group in 0..BLOCKS / GROUP {
        let mut bits = [0; BLOCK];
        files.volume.read(bitmap(group * GROUP), &mut bits).unwrap();
        used.extend((group * GROUP..(group + 1) * GROUP).filter(|block| {
            let (byte, bit) = bitmap_place(*block);
            bits[byte] & bit != 0
        }));
    }
    used
}

/// The extents of a file and the blocks of its tree, in the order they are.
fn walk(files: &mut Files<&mut Disk>, inode: &Inode) -> (Vec<Extent>, Vec<u64>) {
    if inode.extent_tree == 0 {
        return (inode.extents.iter().flatten().copied().collect(), vec![]);
    }
    let space = files.volume.superblock().unwrap().space;
    let (mut extents, mut nodes) = (Vec::new(), Vec::new());
    let mut waiting = vec![inode.extent_tree];
    while let Some(block) = waiting.pop() {
        nodes.push(block);
        let mut raw = [0; BLOCK];
        files.volume.read(block, &mut raw).unwrap();
        match Node::decode(&raw, OWNER, space, Reserved::Zero).unwrap() {
            Node::Extents(found) => extents.extend(found),
            Node::Inner(_, below) => waiting.extend(below.iter().rev().map(|below| below.block)),
        }
    }
    (extents, nodes)
}

/// Checks that the file keeps exactly the blocks in use past `before`, each
/// once and in order.
fn check_blocks(files: &mut Files<&mut Disk>, inode: &Inode, before: &BTreeSet<u64>) {
    let (extents, nodes) = walk(files, inode);
    assert!(extents.is_sorted_by(|one, next| one.logical_end() <= next.logical));
    let mut expected = before.clone();
    let blocks = extents
        .iter()
        .flat_map(|extent| extent.physical..extent.physical_end());
    for block in blocks.chain(nodes) {
        assert!(expected.insert(block), "{block} is used twice");
    }
    assert_eq!(used(files), expected);
}

#[derive(Debug, Clone)]
enum Change {
    Write { offset: u32, len: u16, byte: u8 },
    Cut(u32),
    Commit,
    Abort,
    Remount,
}

/// Longest file of the model.
const LONGEST: usize = 40 * BLOCK;

fn change() -> impl Strategy<Value = Change> {
    let offset = prop_oneof![
        0..LONGEST as u32,
        (0..40_u32).prop_map(|block| block * BLOCK as u32)
    ];
    let len = prop_oneof![1..20_000_u16, (1..5_u16).prop_map(|blocks| blocks * 4096)];
    prop_oneof![
        6 => (offset.clone(), len, 1..=255_u8)
            .prop_map(|(offset, len, byte)| Change::Write { offset, len, byte }),
        2 => offset.prop_map(Change::Cut),
        3 => Just(Change::Commit),
        1 => Just(Change::Abort),
        1 => Just(Change::Remount),
    ]
}

/// Cuts the file as [`Files::resize`] and the unfinished list do, in one commit.
fn cut(files: &mut Files<&mut Disk>, inode: &mut Inode, size: u64) {
    if size < inode.size {
        let gone = size.div_ceil(BLOCK as u64)..MAX_FILE_BLOCKS;
        files.unmap(OWNER, inode, gone).unwrap();
        files.clear_tail(inode, size).unwrap();
    }
    inode.size = size;
}

fn content(files: &mut Files<&mut Disk>, inode: &Inode) -> Vec<u8> {
    let mut content = vec![0xee; LONGEST + 30_000];
    let len = files.read_content(inode, 0, &mut content).unwrap();
    content.truncate(len);
    content
}

proptest! {
    #[test]
    fn a_file_is_what_was_written_in_it(changes in prop::collection::vec(change(), 1..25)) {
        let mut disk = Disk::default();
        drop(new_files(&mut disk));
        let mut files = Files::new(mounted(&mut disk, BLOCKS));
        let before = used(&mut files);
        let (mut inode, mut model) = (file(), Vec::new());
        let mut committed = (inode, model.clone());
        for change in changes {
            match change {
                Change::Write { offset, len, byte } => {
                    let (offset, len) = (offset as usize, usize::from(len));
                    let data = vec![byte; len];
                    files.write_content(OWNER, &mut inode, offset as u64, &data).unwrap();
                    model.resize(model.len().max(offset + len), 0);
                    model[offset..offset + len].copy_from_slice(&data);
                }
                Change::Cut(size) => {
                    cut(&mut files, &mut inode, size.into());
                    model.resize(size as usize, 0);
                }
                Change::Commit => {
                    files.commit_blocks().unwrap();
                    committed = (inode, model.clone());
                }
                Change::Abort => {
                    files.abort();
                    (inode, model) = committed.clone();
                }
                Change::Remount => {
                    let Files { volume, .. } = files;
                    files = Files::new(mounted(volume.into_device(), BLOCKS));
                    (inode, model) = committed.clone();
                }
            }
            prop_assert!(content(&mut files, &inode) == model);
            check_blocks(&mut files, &inode, &before);
        }
    }

    #[test]
    fn a_file_map_is_what_was_put_in_it(
        seed in any::<u64>(),
        count in 1..400_u64,
        stride in 2..5_u64,
    ) {
        let mut disk = Disk::default();
        let mut files = new_files(&mut disk);
        let before = used(&mut files);
        let mut inode = file();
        let mut model = BTreeMap::new();
        let shuffled = |at: u64| (at.wrapping_mul(2 * (seed % 5000) + 1).wrapping_add(seed)) % 1024;
        for at in 0..count {
            let logical = shuffled(at) * stride;
            if let Some(extent) = model.remove(&logical) {
                files.remove_extent(&mut inode, extent).unwrap();
                files.release(Run { first: extent.physical, len: 1 }).unwrap();
            }
            let Run { first, .. } = files.allocate(0, 1).unwrap();
            let extent = Extent { logical, physical: first, len: 1, unwritten: at % 3 == 0 };
            files.add_extent(OWNER, &mut inode, extent).unwrap();
            model.insert(logical, extent);
        }
        check_blocks(&mut files, &inode, &before);
        prop_assert_eq!(walk(&mut files, &inode).0, model.values().copied().collect::<Vec<_>>());
        files.commit_blocks().unwrap();
        for logical in (0..1024 * stride).step_by(7) {
            match (files.find(&inode, logical).unwrap(), model.get(&logical)) {
                (Spot::Extent(found), Some(extent)) => prop_assert_eq!(found, *extent),
                (Spot::Hole(end), None) => {
                    prop_assert!(end > logical && model.range(logical..end).next().is_none());
                }
                (found, expected) => prop_assert!(false, "{found:?} {expected:?}"),
            }
        }
        let mut left: Vec<Extent> = model.into_values().collect();
        left.sort_by_key(|extent| extent.logical.wrapping_mul(seed | 1));
        for extent in left {
            files.remove_extent(&mut inode, extent).unwrap();
            files.release(Run { first: extent.physical, len: 1 }).unwrap();
        }
        prop_assert_eq!(inode, file());
        prop_assert_eq!(used(&mut files), before);
    }
}
