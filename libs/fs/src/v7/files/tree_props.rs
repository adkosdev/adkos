//! Whole trees of files against a model, with the power cut in any operation,
//! and every block and inode accounted for after each one. Miri would take
//! hours over them.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::super::directory::{self, Content, Node as NameNode};
use super::super::extents::{Node, Owner, PER_LEAF};
use super::super::groups::{GROUP, MIN_BLOCKS, bitmap, bitmap_place, tree_node};
use super::super::inode::{Extent, INODE, Inode, Kind};
use super::super::volume::tests::{Disk, create, mounted};
use super::super::{BLOCK, MAX_FILE, Refused, Reserved};
use super::*;

pub(super) const BLOCKS: u64 = 2 * GROUP;

/// Each path with what a file holds, or `None` for a directory.
pub(super) type Model = BTreeMap<String, Option<Vec<u8>>>;

fn mount(disk: &mut Disk) -> Files<&mut Disk> {
    Files::mount(mounted(disk, BLOCKS)).unwrap()
}

/// The extents of a file, with the blocks of its tree added to `blocks`.
fn extents(files: &mut Files<&mut Disk>, inode: &Inode, blocks: &mut Vec<u64>) -> Vec<Extent> {
    if inode.extent_tree == 0 {
        return inode.extents.iter().flatten().copied().collect();
    }
    let space = files.volume.superblock().unwrap().space;
    let (mut found, mut waiting) = (Vec::new(), vec![inode.extent_tree]);
    while let Some(block) = waiting.pop() {
        blocks.push(block);
        let mut raw = [0; BLOCK];
        files.volume.read(block, &mut raw).unwrap();
        match Node::decode(&raw, inode.tree_owner, space, Reserved::Zero).unwrap() {
            Node::Extents(extents) => found.extend(extents),
            Node::Inner(_, below) => waiting.extend(below.iter().rev().map(|below| below.block)),
        }
    }
    found
}

/// Checks that each block in use is of one file or of the volume, and that each
/// inode has one name, is in the free list or is of a file aside.
pub(super) fn check_whole(files: &mut Files<&mut Disk>) {
    let superblock = *files.volume.superblock().unwrap();
    let mut blocks = Vec::new();
    let mut found = extents(files, &superblock.inode_file, &mut blocks);
    let mut inodes = BTreeSet::from([0, 1]);
    let mut waiting = vec![1];
    let (mut unfinished, mut aside) = (superblock.first_unfinished, 0);
    while unfinished != 0 {
        assert!(files.is_aside(unfinished) && inodes.insert(unfinished));
        waiting.push(unfinished);
        unfinished = files.load(unfinished).unwrap().next;
        aside += 1;
    }
    while let Some(number) = waiting.pop() {
        let inode = files.load(number).unwrap();
        let mapped = extents(files, &inode, &mut blocks);
        let end = mapped.last().map_or(0, |last| last.logical_end());
        assert!(end <= inode.size.div_ceil(BLOCK as u64), "{number}");
        found.extend(mapped);
        if inode.kind == Kind::Directory {
            files
                .each_name(&inode, None, |entry| {
                    assert!(inodes.insert(entry.inode), "{} has two names", entry.inode);
                    waiting.push(entry.inode);
                    true
                })
                .unwrap();
        }
    }
    inodes.extend(&files.freed_inodes);
    let mut free = superblock.first_free;
    while free != 0 {
        assert!(inodes.insert(free), "{free} is free and in use");
        let inode = files.load(free).unwrap();
        assert_eq!(inode.kind, Kind::Free);
        free = inode.next;
    }
    assert!(inodes.into_iter().eq(0..superblock.inodes));
    assert_eq!(aside, files.aside.len());

    blocks.extend(
        found
            .iter()
            .flat_map(|extent| extent.physical..extent.physical_end()),
    );
    let count = blocks.len();
    let blocks: BTreeSet<u64> = blocks.into_iter().collect();
    assert_eq!(blocks.len(), count, "a block is used twice");
    for group in 0..superblock.space.blocks().div_ceil(GROUP) {
        let mut bits = [0; BLOCK];
        files.volume.read(bitmap(group * GROUP), &mut bits).unwrap();
        for block in group * GROUP..(group + 1) * GROUP {
            let (byte, bit) = bitmap_place(block);
            let is_used = !superblock.space.holds_data(block, 1) || blocks.contains(&block);
            assert_eq!(bits[byte] & bit != 0, is_used, "{block}");
        }
    }
}

/// What the volume holds, as the model has it.
pub(super) fn read_all(files: &mut Files<&mut Disk>) -> Model {
    let mut found = Model::new();
    let mut waiting = vec![(String::new(), ROOT)];
    while let Some((path, owner)) = waiting.pop() {
        for listed in files.list(owner, 0, usize::MAX).unwrap() {
            let path = format!("{path}/{}", String::from_utf8(listed.name).unwrap());
            let (owner, inode) = files.lookup(&path).unwrap();
            assert_eq!((Some(inode.kind), inode.size), (listed.kind, listed.size));
            let content = (inode.kind == Kind::File).then(|| {
                let mut content = vec![0xee; inode.size as usize + 1];
                assert_eq!(files.read(owner, 0, &mut content), Ok(inode.size as usize));
                content.truncate(inode.size as usize);
                content
            });
            if content.is_none() {
                waiting.push((path.clone(), owner));
            }
            found.insert(path, content);
        }
    }
    found
}

#[derive(Debug, Clone)]
pub(super) enum Operation {
    Create(String, bool),
    CreateWith(String, u32, u8),
    Write(String, u32, u32, u8),
    Replace(String, u32, u8),
    Resize(String, u32),
    Date(String, u64),
    Remove(String),
    Rename(String, String),
}

pub(super) fn operation() -> impl Strategy<Value = Operation> {
    let name = prop::sample::select(vec!["a", "b", "año", "d"]);
    let path = prop::collection::vec(name, 1..4).prop_map(|names| format!("/{}", names.join("/")));
    let size = prop_oneof![0..9000_u32, 0..400_000_u32, 0..1_400_000_u32];
    prop_oneof![
        3 => (path.clone(), any::<bool>()).prop_map(|(path, is_file)| Operation::Create(path, is_file)),
        2 => (path.clone(), size.clone(), 1..=255_u8)
            .prop_map(|(path, len, byte)| Operation::CreateWith(path, len, byte)),
        3 => (path.clone(), size.clone(), size.clone(), 1..=255_u8)
            .prop_map(|(path, offset, len, byte)| Operation::Write(path, offset, len, byte)),
        2 => (path.clone(), size.clone(), 1..=255_u8)
            .prop_map(|(path, len, byte)| Operation::Replace(path, len, byte)),
        2 => (path.clone(), size).prop_map(|(path, size)| Operation::Resize(path, size)),
        1 => (path.clone(), any::<u64>()).prop_map(|(path, date)| Operation::Date(path, date)),
        2 => path.clone().prop_map(Operation::Remove),
        2 => (path.clone(), path).prop_map(|(from, to)| Operation::Rename(from, to)),
    ]
}

/// Whether `found` has the start of a write to `path`, which takes several
/// commits when it is long, and the rest of `old`.
pub(super) fn is_written_in_part(found: &Model, old: &Model, new: &Model, path: &str) -> bool {
    let [Some(Some(now)), Some(Some(before)), Some(Some(after))] =
        [found, old, new].map(|model| model.get(path))
    else {
        return false;
    };
    let written = now
        .iter()
        .zip(after)
        .take_while(|(one, other)| one == other);
    let written = written.count();
    let mut others = found.clone();
    others.insert(path.into(), Some(before.clone()));
    let rest = before.get(written..).unwrap_or_default();
    others == *old && now.len() >= before.len() && now[written..] == *rest
}

/// A volume that starts with the file `/a`, one block written of every two, for
/// a tree of a few leaves when `count` is large.
fn scattered(disk: &mut Disk, count: u32) -> Model {
    let mut files = Files::mount(create(disk, BLOCKS)).unwrap();
    let mut model = Model::new();
    if count > 0 {
        let a = files.create("/a", Kind::File, 1).unwrap();
        let mut content = vec![0; (2 * count as usize - 1) * BLOCK];
        for at in (0..count as usize).map(|at| 2 * at * BLOCK) {
            files.write(a, at as u64, &[7; BLOCK], 1).unwrap();
            content[at..at + BLOCK].fill(7);
        }
        model.insert("/a".into(), Some(content));
    }
    drop(files);
    disk.settle();
    model
}

fn blocks_apart() -> impl Strategy<Value = u32> {
    prop_oneof![Just(0), 128..300_u32]
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').unwrap().0
}

/// Why nothing can be put at `path`, or be found there.
fn missing(model: &Model, path: &str) -> Error {
    let mut above = path;
    let mut error = Error::NotFound;
    while !parent(above).is_empty() {
        above = parent(above);
        match model.get(above) {
            Some(Some(_)) => error = Error::NotDirectory,
            Some(None) => {}
            None => error = Error::NotFound,
        }
    }
    error
}

fn has_parent(model: &Model, path: &str) -> bool {
    parent(path).is_empty() || matches!(model.get(parent(path)), Some(None))
}

/// What `operation` answers and leaves by the rules of the documentation.
pub(super) fn expected(model: &Model, operation: &Operation) -> (Result<(), Error>, Model) {
    let mut after = model.clone();
    let refuse = |error| (Err(error), model.clone());
    let new = |path: &String| match model.get(path) {
        Some(_) => Some(Error::Exists),
        None if !has_parent(model, path) => Some(missing(model, path)),
        None => None,
    };
    let filled = |len: u32, byte: u8| Some(vec![byte; len as usize]);
    let (Operation::Create(path, _)
    | Operation::CreateWith(path, ..)
    | Operation::Write(path, ..)
    | Operation::Replace(path, ..)
    | Operation::Resize(path, _)
    | Operation::Date(path, _)
    | Operation::Remove(path)
    | Operation::Rename(path, _)) = operation;
    if let Operation::Create(..) | Operation::CreateWith(..) = operation {
        if let Some(error) = new(path) {
            return refuse(error);
        }
    } else if let Operation::Rename(from, to) = operation {
        return renamed(model, from, to);
    } else if !model.contains_key(path) {
        return refuse(missing(model, path));
    }
    let old = model.get(path).cloned().flatten();
    match operation {
        Operation::Create(_, is_file) => {
            after.insert(path.clone(), is_file.then(Vec::new));
        }
        Operation::CreateWith(_, len, byte) => {
            after.insert(path.clone(), filled(*len, *byte));
        }
        Operation::Remove(_) => {
            if model.keys().any(|other| parent(other) == path) {
                return refuse(Error::NotEmpty);
            }
            after.remove(path);
        }
        Operation::Write(_, offset, len, byte) => {
            let Some(mut content) = old else {
                return refuse(Error::IsDirectory);
            };
            let (offset, end) = (*offset as usize, (*offset + *len) as usize);
            if *len != 0 {
                content.resize(content.len().max(end), 0);
                content[offset..end].fill(*byte);
            }
            after.insert(path.clone(), Some(content));
        }
        Operation::Replace(_, len, byte) if old.is_some() => {
            after.insert(path.clone(), filled(*len, *byte));
        }
        Operation::Resize(_, size) if old.is_some() => {
            let mut content = old.unwrap_or_default();
            content.resize(*size as usize, 0);
            after.insert(path.clone(), Some(content));
        }
        Operation::Date(..) if old.is_some() => {}
        _ => return refuse(Error::IsDirectory),
    }
    (Ok(()), after)
}

fn renamed(model: &Model, from: &String, to: &String) -> (Result<(), Error>, Model) {
    let refuse = |error| (Err(error), model.clone());
    for path in [from, to] {
        if !has_parent(model, path) {
            return refuse(missing(model, path));
        }
    }
    let Some(moved) = model.get(from) else {
        return refuse(Error::NotFound);
    };
    if from == to {
        return (Ok(()), model.clone());
    }
    if moved.is_none() && to.starts_with(&format!("{from}/")) {
        return refuse(Error::BadName);
    }
    if model
        .get(to)
        .is_some_and(|old| old.is_none() || moved.is_none())
    {
        return refuse(Error::Exists);
    }
    let mut after = model.clone();
    let below = format!("{from}/");
    for (path, content) in model {
        if path == from || path.starts_with(&below) {
            after.remove(path);
            after.insert(path.replacen(from.as_str(), to, 1), content.clone());
        }
    }
    (Ok(()), after)
}

pub(super) fn run(files: &mut Files<&mut Disk>, operation: &Operation) -> Result<(), Error> {
    let filled = |len: u32, byte: u8| vec![byte; len as usize];
    match operation {
        Operation::Create(path, is_file) => {
            let kind = if *is_file {
                Kind::File
            } else {
                Kind::Directory
            };
            files.create(path, kind, 1).map(drop)
        }
        Operation::CreateWith(path, len, byte) => {
            files.create_with(path, &filled(*len, *byte), 2).map(drop)
        }
        Operation::Write(path, offset, len, byte) => {
            let (owner, _) = files.lookup(path)?;
            files.write(owner, (*offset).into(), &filled(*len, *byte), 3)
        }
        Operation::Replace(path, len, byte) => {
            let (owner, _) = files.lookup(path)?;
            files.replace(owner, &filled(*len, *byte), 4)
        }
        Operation::Resize(path, size) => {
            let (owner, _) = files.lookup(path)?;
            files.resize(owner, (*size).into(), 5)
        }
        Operation::Date(path, date) => {
            let (owner, _) = files.lookup(path)?;
            files.set_date(owner, *date, 5)
        }
        Operation::Remove(path) => files.remove(path, 6),
        Operation::Rename(from, to) => match below_one(files, from, to) {
            Some((base, from, to)) => files.rename_below(base, from, to, 7),
            None => files.rename(from, to, 7),
        },
    }
}

/// The first directory of two paths that both go through, and what is left of
/// each.
fn below_one<'p>(
    files: &mut Files<&mut Disk>,
    from: &'p str,
    to: &'p str,
) -> Option<(Owner, &'p str, &'p str)> {
    let [(base, from), (other, to)] =
        [from, to].map(|path| path[1..].split_once('/').unwrap_or((path, "")));
    if base != other || from.is_empty() || to.is_empty() {
        return None;
    }
    let (owner, inode) = files.lookup(base).ok()?;
    (inode.kind == Kind::Directory).then_some((owner, from, to))
}

/// The power goes after `left` writes and flushes, and after `again` more in the
/// mount that follows. `lands` and `torn` say which of the last writes reached
/// the disk.
struct Cut {
    left: usize,
    lands: u64,
    torn: usize,
    again: usize,
}

/// Says whether the power went in a discard.
fn keeps_whole_operations(operations: &[Operation], count: u32, cut: &Cut) -> bool {
    let mut disk = Disk::default();
    let mut model = scattered(&mut disk, count);
    let mut files = mount(&mut disk);
    files.volume.device().left = Some(cut.left);
    let mut under_way = model.clone();
    let mut last = None;
    let mut is_in_discard = false;
    for operation in operations {
        let (answer, after) = expected(&model, operation);
        under_way = after;
        last = Some(operation);
        let done = run(&mut files, operation);
        if done == Err(Error::Device) {
            break;
        }
        assert_eq!(done, answer, "{operation:?}");
        model = under_way.clone();
        let discarded = files.discard_some();
        if discarded == Err(Error::Device) {
            is_in_discard = true;
            break;
        }
        discarded.unwrap();
    }
    drop(files);
    disk.lands = cut.lands;
    disk.torn = cut.torn;
    disk.lose_power();
    disk.left = Some(cut.again);
    drop(Files::mount(mounted(&mut disk, BLOCKS)));
    disk.lose_power();
    disk.left = None;
    let mut files = mount(&mut disk);
    check_whole(&mut files);
    let found = read_all(&mut files);
    let is_part = matches!(last, Some(Operation::Write(path, ..))
        if is_written_in_part(&found, &model, &under_way, path));
    assert!(found == model || found == under_way || is_part);
    is_in_discard
}

proptest! {
    #[test]
    fn a_tree_is_what_was_done_to_it(
        operations in prop::collection::vec(operation(), 1..30),
        count in blocks_apart(),
    ) {
        let mut disk = Disk::default();
        let mut model = scattered(&mut disk, count);
        let mut files = mount(&mut disk);
        for operation in &operations {
            let (answer, after) = expected(&model, operation);
            prop_assert_eq!(run(&mut files, operation), answer, "{:?}", operation);
            model = after;
            files.discard_some().unwrap();
        }
        check_whole(&mut files);
        prop_assert!(read_all(&mut files) == model);
        drop(files);
        let mut files = mount(&mut disk);
        check_whole(&mut files);
        prop_assert!(read_all(&mut files) == model);
    }

    #[test]
    fn a_power_cut_keeps_whole_operations(
        operations in prop::collection::vec(operation(), 1..12),
        left in 0..400_usize,
        lands in prop_oneof![Just(0), Just(u64::MAX), any::<u64>()],
        torn in prop_oneof![Just(0), Just(512), 0..BLOCK],
        again in 0..60_usize,
        count in blocks_apart(),
    ) {
        let cut = Cut { left, lands, torn, again };
        keeps_whole_operations(&operations, count, &cut);
    }
}

#[test]
fn a_power_cut_in_a_discard_keeps_whole_operations() {
    let operations = [Operation::Replace("/a".into(), 1_114_113, 1)];
    let mut cuts_in_discard = 0;
    for left in 350..400 {
        let cut = Cut {
            left,
            lands: 0,
            torn: 0,
            again: 0,
        };
        cuts_in_discard += usize::from(keeps_whole_operations(&operations, 128, &cut));
    }
    assert!(cuts_in_discard > 0);
}

#[test]
fn a_directory_of_many_names_splits_and_gives_them_all_back() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, BLOCKS)).unwrap();
    let name = |at: usize| format!("/{at}-{}", "x".repeat(at % 200));
    let count = 3000;
    for at in 0..count {
        files.create(&name(at), Kind::File, 1).unwrap();
    }
    check_whole(&mut files);
    let (_, root) = files.lookup("/").unwrap();
    let mut raw = [0; BLOCK];
    files.read_block(&root, 0, &mut raw).unwrap();
    let key = files.name_key().unwrap();
    let hash = |name: &[u8]| crate::siphash::siphash(key, name);
    let first = NameNode::decode(&raw, directory::Naming::Clear, Reserved::Zero, hash).unwrap();
    assert!(matches!(first.content, Content::Inner(_)));
    let listed: BTreeSet<Vec<u8>> = files
        .list(ROOT, 0, usize::MAX)
        .unwrap()
        .into_iter()
        .map(|one| one.name)
        .collect();
    assert_eq!(listed.len(), count);
    for at in 0..count {
        assert!(listed.contains(&name(at).as_bytes()[1..]));
        assert_eq!(files.create(&name(at), Kind::File, 1), Err(Error::Exists));
        if at % 2 == 0 {
            files.remove(&name(at), 2).unwrap();
            assert_eq!(files.lookup(&name(at)).err(), Some(Error::NotFound));
        }
    }
    check_whole(&mut files);
    assert_eq!(files.list(ROOT, 0, usize::MAX).unwrap().len(), count / 2);
}

#[test]
fn a_handle_of_a_removed_file_never_opens_the_one_that_took_its_number() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, BLOCKS)).unwrap();
    let old = files.create("a", Kind::File, 1).unwrap();
    files.remove("a", 2).unwrap();
    assert_eq!(files.open(old), Err(Error::NotFound));
    files.commit_blocks().unwrap();
    let new = files.create_with("b", &[1], 3).unwrap();
    assert_eq!((new.inode, new.generation), (old.inode, old.generation + 1));
    assert_eq!(files.write(old, 0, &[2], 4), Err(Error::NotFound));
    assert_eq!(files.open(new).unwrap().size, 1);
}

#[test]
fn a_bad_name_is_refused() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, BLOCKS)).unwrap();
    for name in ["", "/", ".", "a/..", "a\n", &"x".repeat(256)] {
        let refused = files.create(name, Kind::File, 1);
        assert_eq!(refused, Err(Error::BadName), "{name}");
    }
    files.create(&"x".repeat(255), Kind::File, 1).unwrap();
}

pub(super) fn fresh(disk: &mut Disk, blocks: u64) -> Files<&mut Disk> {
    Files::mount(create(disk, blocks)).unwrap()
}

/// Fills the disk, and leaves the last extent of the file `a` alone in a leaf
/// after a full one.
fn full_with_a_lone_extent(files: &mut Files<&mut Disk>) -> (Owner, u64) {
    let a = files.create("a", Kind::File, 1).unwrap();
    let leaf = PER_LEAF as u64;
    let mut at = 0;
    let lone = loop {
        files.write(a, 2 * at * BLOCK as u64, &[1], 1).unwrap();
        at += 1;
        let inode = files.open(a).unwrap();
        if inode.extent_tree == 0 {
            continue;
        }
        let extents = extents(files, &inode, &mut Vec::new());
        if extents.len() as u64 == leaf + 1 {
            break 2 * at;
        }
    };
    for hole in 0..leaf / 2 {
        files
            .write(a, (2 * hole + 1) * BLOCK as u64, &[2], 1)
            .unwrap();
    }
    let tail = vec![3; 8 * BLOCK];
    files.write(a, (lone + 8) * BLOCK as u64, &tail, 1).unwrap();
    let rest = files.create("rest", Kind::File, 1).unwrap();
    let mut size = 0;
    while files.write(rest, size, &[4; BLOCK], 1).is_ok() {
        size += BLOCK as u64;
    }
    (a, lone + 8)
}

#[test]
fn a_full_disk_still_frees_what_is_cut_or_removed() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let (a, last) = full_with_a_lone_extent(&mut files);
    let end = (last + 8) * BLOCK as u64;
    assert_eq!(files.open(a).unwrap().size, end);
    assert_eq!(
        files.create_with("more", &vec![1; 9 * BLOCK], 2),
        Err(Error::Full)
    );
    for size in [end - 5, end - BLOCK as u64, end - 2 * BLOCK as u64 - 9, 0] {
        files.resize(a, size, 3).unwrap();
        assert!(!files.is_unfinished().unwrap());
    }
    files.remove("rest", 4).unwrap();
    files.create_with("more", &vec![1; 9 * BLOCK], 5).unwrap();
}

/// The operations that a cut leaves for the next ones when the disk fails in it.
#[test]
fn what_a_cut_leaves_never_comes_back_after_a_disk_error() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create_with("a", &vec![7; 40 * BLOCK], 1).unwrap();
    drop(files);
    disk.settle();
    let fails = |left: usize, then: &dyn Fn(&mut Files<&mut Disk>) -> Result<(), Error>| {
        let mut disk = disk.clone();
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        files.volume.device().left = Some(left);
        let cut = files.resize(a, 10, 2);
        files.volume.device().left = None;
        then(&mut files).unwrap();
        assert!(!files.is_unfinished().unwrap());
        assert_eq!(files.lost(), 0);
        let size = files.lookup("a").map(|(_, inode)| inode.size as usize);
        let content = size.map(|size| {
            let mut content = vec![0; size];
            files.read(a, 0, &mut content).unwrap();
            content
        });
        (cut, content)
    };
    for left in 0..40 {
        let (cut, content) = fails(left, &|files| files.resize(a, 40 * BLOCK as u64, 3));
        let content = content.unwrap();
        let kept = content.iter().take_while(|byte| **byte == 7).count();
        assert!(content[kept..].iter().all(|byte| *byte == 0));
        assert!(
            kept == 10 || (cut.is_err() && kept == content.len()),
            "{left} {kept}"
        );
        let (_, gone) = fails(left, &|files| files.remove("a", 3));
        assert_eq!(gone, Err(Error::NotFound));
    }
}

/// A volume with the file `a`, of many extents, whose tree has a damaged block.
fn damaged(disk: &mut Disk) -> Owner {
    let mut files = fresh(disk, MIN_BLOCKS);
    let a = files.create("a", Kind::File, 1).unwrap();
    for at in 0..200 {
        files.write(a, 2 * at * BLOCK as u64, &[1], 1).unwrap();
    }
    files.create_with("b", &[5; 10], 1).unwrap();
    let inode = files.open(a).unwrap();
    let mut nodes = Vec::new();
    extents(&mut files, &inode, &mut nodes);
    drop(files);
    disk.settle();
    disk.blocks.get_mut(&nodes[1]).unwrap()[9] ^= 1;
    a
}

#[test]
fn a_damaged_file_is_lost_alone() {
    let mut disk = Disk::default();
    damaged(&mut disk);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    files.remove("a", 2).unwrap();
    assert_eq!(files.lost(), 1);
    assert_eq!(files.remove("a", 2), Err(Error::NotFound));
    files.create("a", Kind::File, 3).unwrap();
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    assert_eq!(files.lost(), 0);
    let (b, _) = files.lookup("b").unwrap();
    assert_eq!(files.read(b, 0, &mut [0; 20]), Ok(10));

    let mut disk = Disk::default();
    let a = damaged(&mut disk);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    files.resize(a, BLOCK as u64, 2).unwrap();
    assert_eq!(files.lost(), 1);
    assert!(files.resize(a, 90 * BLOCK as u64, 2).is_err());
    assert!(files.resize(a, BLOCK as u64, 2).is_err());
    assert!(files.write(a, 90 * BLOCK as u64, &[1], 2).is_err());
    assert_eq!(files.open(a).unwrap().size, BLOCK as u64);
}

#[test]
fn a_guest_link_is_kept_and_never_written() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let link = files.create_with("link", b"/target", 1).unwrap();
    let mut inode = files.load(link.inode).unwrap();
    inode.kind = Kind::GuestLink;
    files.store(link.inode, &inode).unwrap();
    files.commit_blocks().unwrap();
    assert_eq!(files.write(link, 0, &[1; 5000], 2), Err(Error::ReadOnly));
    assert_eq!(files.replace(link, &[1; 5000], 2), Err(Error::ReadOnly));
    assert_eq!(files.resize(link, 5000, 2), Err(Error::ReadOnly));
    assert_eq!(files.read(link, 0, &mut [0; 9]), Ok(7));
    assert_eq!(
        files.list(ROOT, 0, usize::MAX).unwrap()[0].kind,
        Some(Kind::GuestLink)
    );
    files.remove("link", 3).unwrap();
}

#[test]
fn a_node_that_no_search_reaches_is_refused_when_listing() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for at in 0..300 {
        files.create(&format!("name-{at}"), Kind::File, 1).unwrap();
    }
    assert_eq!(files.list(ROOT, 0, usize::MAX).unwrap().len(), 300);
    let mut root = files.open(ROOT).unwrap();
    let mut raw = [0; BLOCK];
    files.read_block(&root, 0, &mut raw).unwrap();
    let last = 16 + 255 * 8;
    assert_ne!(raw[16..24], raw[last..last + 8]);
    raw.copy_within(last..last + 8, 16);
    let block = root.extents[0].unwrap().physical;
    files.volume.put(block, &raw).unwrap();
    assert_eq!(
        files.list(ROOT, 0, usize::MAX),
        Err(Error::Refused(Refused::Corrupt))
    );
    files.abort();
    let stray = NameNode {
        prefix: directory::Prefix::default(),
        content: Content::Leaf(vec![directory::Entry {
            inode: 5,
            name: b"stray"[..].into(),
        }]),
    };
    files.new_name_node(ROOT, &mut root, &stray).unwrap();
    files.store(1, &root).unwrap();
    assert_eq!(files.list(ROOT, 0, usize::MAX).unwrap().len(), 300);
}

#[test]
fn a_change_reads_no_more_when_the_disk_is_almost_full() {
    let mut disk = Disk::default();
    let blocks = 12 * GROUP;
    let mut files = fresh(&mut disk, blocks);
    let a = files.create_with("a", &[1; BLOCK], 1).unwrap();
    for group in 0..11 {
        while files.allocate(group * GROUP, u32::MAX).unwrap().first / GROUP == group {
            files.commit_blocks().unwrap();
        }
        files.abort();
    }
    files.write(a, 0, &[2; BLOCK], 2).unwrap();
    files.write(a, 0, &[2; BLOCK], 2).unwrap();
    files.volume.device().reads = 0;
    files.write(a, 0, &[2; BLOCK], 2).unwrap();
    assert!(files.volume.device().reads < 8);
}

#[test]
fn a_long_read_is_a_few_requests() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create_with("a", &vec![1; 200 * BLOCK], 1).unwrap();
    files.volume.device().reads = 0;
    let mut content = vec![0; 200 * BLOCK];
    assert_eq!(files.read(a, 0, &mut content), Ok(200 * BLOCK));
    assert!(content.iter().all(|byte| *byte == 1));
    assert!(files.volume.device().reads <= 6);
}

#[test]
fn the_content_of_a_file_of_many_extents_is_replaced_at_once() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, 2 * GROUP);
    let a = files.create("a", Kind::File, 1).unwrap();
    let mut inode = files.open(a).unwrap();
    let count = 120 * PER_LEAF as u64;
    for at in 0..count {
        let run = files.allocate(0, 1).unwrap();
        let extent = Extent {
            logical: 2 * (at * 7919 % count),
            physical: run.first,
            len: 1,
            unwritten: true,
        };
        files.add_extent(a, &mut inode, extent).unwrap();
        if at % 16 == 0 {
            files.store(a.inode, &inode).unwrap();
            files.commit_blocks().unwrap();
        }
    }
    inode.size = 2 * count * BLOCK as u64;
    files.store(a.inode, &inode).unwrap();
    files.commit_blocks().unwrap();
    for data in [vec![5; 300 * BLOCK], vec![6; 10], vec![7; 300 * BLOCK]] {
        files.replace(a, &data, 2).unwrap();
        assert!(!files.is_unfinished().unwrap());
        let mut content = vec![0; data.len() + 1];
        assert_eq!(files.read(a, 0, &mut content), Ok(data.len()));
        assert_eq!(content[..data.len()], data);
        for at in 0..200 {
            files
                .write(a, (1000 + 2 * at) * BLOCK as u64, &[1], 3)
                .unwrap();
        }
    }
    let free = files.volume.superblock().unwrap().first_free;
    assert_ne!(free, 0);
}

#[test]
fn damaged_files_that_follow_each_other_in_a_circle_leave_the_list() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let ring = ["a", "b", "c"].map(|name| files.create_with(name, &[1; 9], 1).unwrap());
    for (at, owner) in ring.into_iter().enumerate() {
        let inode = files.load(owner.inode).unwrap();
        let circular = Inode {
            kind: Kind::Orphan,
            next: ring[(at + 1) % 3].inode,
            tree_owner: owner,
            extent_tree: inode.extents[0].unwrap().physical,
            extents: [None; 2],
            ..inode
        };
        files.store(owner.inode, &circular).unwrap();
    }
    files.volume.superblock_mut().unwrap().first_unfinished = ring[0].inode;
    files.commit_blocks().unwrap();
    files.finish().unwrap();
    assert_eq!(files.lost(), 3);
    assert!(!files.is_unfinished().unwrap());
}

#[test]
fn a_free_inode_in_the_unfinished_list_keeps_its_place_among_the_free() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("a", Kind::File, 1).unwrap();
    let superblock = files.volume.superblock_mut().unwrap();
    superblock.first_unfinished = superblock.first_free;
    let free = superblock.first_free;
    let before = files.load(free).unwrap();
    assert_ne!(before.next, 0);
    files.commit_blocks().unwrap();
    files.finish().unwrap();
    assert_eq!(files.load(free), Ok(before));
}

#[test]
fn a_write_across_two_blocks_of_the_tree_keeps_the_file() {
    let mut disk = Disk::default();
    let mut model = scattered(&mut disk, 150);
    let mut files = mount(&mut disk);
    let (a, _) = files.lookup("a").unwrap();
    files
        .write(a, 100 * BLOCK as u64, &vec![2; 60 * BLOCK], 2)
        .unwrap();
    let content = model.get_mut("/a").unwrap().as_mut().unwrap();
    content[100 * BLOCK..160 * BLOCK].fill(2);
    let is_same = read_all(&mut files) == model;
    assert!(is_same);
    check_whole(&mut files);
}

#[test]
fn a_damaged_file_takes_new_content_of_any_size() {
    for len in [0, 10, 300 * BLOCK] {
        let mut disk = Disk::default();
        let a = damaged(&mut disk);
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        files.replace(a, &vec![7; len], 2).unwrap();
        assert_eq!((files.lost(), files.open(a).unwrap().size), (1, len as u64));
        let end = 400 * BLOCK as u64;
        files.write(a, end, &[6], 2).unwrap();
        let mut last = [0; 2];
        assert_eq!(files.read(a, end, &mut last), Ok(1));
        assert_eq!(last, [6, 0]);
        files.replace(a, &[8; 9], 3).unwrap();
        let mut content = [0; 10];
        assert_eq!(files.read(a, 0, &mut content), Ok(9));
        assert_eq!(content, [8, 8, 8, 8, 8, 8, 8, 8, 8, 0]);
        files.resize(a, 9000, 4).unwrap();
    }
}

#[test]
fn a_damaged_file_is_counted_once_when_the_disk_fails_meanwhile() {
    for left in 0..40 {
        let mut disk = Disk::default();
        damaged(&mut disk);
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        files.volume.device().left = Some(left);
        let _failed = files.remove("a", 2);
        files.volume.device().left = None;
        let _removed = files.remove("a", 2);
        files.create("z", Kind::File, 3).unwrap();
        assert_eq!(files.lost(), 1, "{left}");
    }
}

#[test]
fn space_set_aside_past_the_size_lets_a_file_grow() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create_with("a", &[1; 10], 1).unwrap();
    let mut inode = files.open(a).unwrap();
    for (logical, unwritten, grows) in [(1, true, true), (9, false, false)] {
        let run = files.allocate(0, 4).unwrap();
        let aside = Extent {
            logical,
            physical: run.first,
            len: 4,
            unwritten,
        };
        files.add_extent(a, &mut inode, aside).unwrap();
        assert_eq!(files.check_growth(&inode).is_ok(), grows);
    }
    files.store(a.inode, &inode).unwrap();
    files.commit_blocks().unwrap();
    files.write(a, 0, &[2; 10], 2).unwrap();
    let grown = files.write(a, 5 * BLOCK as u64, &[2], 2);
    assert_eq!(grown, Err(Error::Refused(Refused::Corrupt)));
}

#[test]
fn a_damaged_inode_hides_no_other_name() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for at in 0..40 {
        files.create(&format!("{at}"), Kind::File, 1).unwrap();
    }
    let (last, _) = files.lookup("39").unwrap();
    let inode_file = files.volume.superblock().unwrap().inode_file;
    let mut blocks = Vec::new();
    let found = extents(&mut files, &inode_file, &mut blocks);
    files.commit_blocks().unwrap();
    let holder = found.iter().find_map(|extent| {
        let inside = (last.inode / 16).checked_sub(extent.logical)?;
        (inside < extent.len.into()).then_some(extent.physical + inside)
    });
    drop(files);
    disk.settle();
    disk.blocks.get_mut(&holder.unwrap()).unwrap()[0] ^= 1;
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    let listed = files.list(ROOT, 0, usize::MAX).unwrap();
    assert_eq!(listed.len(), 40);
    let known = listed.iter().filter(|one| one.kind.is_some()).count();
    assert!((24..40).contains(&known));
    assert_eq!(files.open(last), Err(Error::Refused(Refused::Corrupt)));
    for name in listed {
        files
            .remove(core::str::from_utf8(&name.name).unwrap(), 1)
            .unwrap();
    }
    assert_eq!(files.remove("39", 1), Err(Error::NotFound));
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    assert_eq!(files.list(ROOT, 0, usize::MAX), Ok(Vec::new()));
}

#[test]
fn what_is_added_to_a_file_follows_it_on_the_disk() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create_with("before", &[1; 3 * BLOCK], 1).unwrap();
    let a = files.create_with("a", &[1; BLOCK], 1).unwrap();
    files.remove("before", 1).unwrap();
    for at in 1..4 {
        files.write(a, at * BLOCK as u64, &[2; BLOCK], 1).unwrap();
    }
    let inode = files.open(a).unwrap();
    assert_eq!(
        inode.extents.map(|one| one.map(|one| one.len)),
        [Some(4), None]
    );
}

#[test]
fn a_full_disk_takes_more_files_once_it_grows() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create("a", Kind::File, 1).unwrap();
    let mut size = 0;
    while files.write(a, size, &[4; BLOCK], 1).is_ok() {
        size += BLOCK as u64;
    }
    assert_eq!(files.grow(), Ok(false));
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
    assert_eq!(files.write(a, size, &[4; BLOCK], 1), Err(Error::Full));
    assert_eq!(files.grow(), Ok(true));
    let more = vec![5; 1500 * BLOCK];
    files.write(a, size, &more, 2).unwrap();
    let mut found = vec![0; more.len()];
    assert_eq!(files.read(a, size, &mut found), Ok(more.len()));
    let is_same = found == more;
    assert!(is_same);
    check_whole(&mut files);
}

#[test]
fn a_full_group_that_grows_has_free_blocks_again() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, GROUP + 2000);
    files.create("a", Kind::File, 1).unwrap();
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, 2 * GROUP)).unwrap();
    while files.allocate(GROUP, 2000).unwrap().first >= GROUP {}
    files.commit_blocks().unwrap();
    assert_eq!(files.grow(), Ok(true));
    assert_eq!(files.allocate(GROUP, 1).unwrap().first, GROUP + 2000);
}

#[test]
fn a_volume_whose_last_bitmap_is_damaged_still_grows() {
    for damaged in [bitmap(GROUP), tree_node(0, bitmap(GROUP))] {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, GROUP + 2000);
        let run = files.allocate(GROUP, 1).unwrap();
        files.volume.write(run.first, &[[1; BLOCK]]).unwrap();
        files.commit().unwrap();
        drop(files);
        flip(&mut disk, damaged);
        let mut files = Files::mount(mounted(&mut disk, 3 * GROUP)).unwrap();
        assert_eq!(files.grow(), Ok(true));
        assert!(files.allocate(GROUP, 1).unwrap().first >= 2 * GROUP);
        files.abort();
        files.create_with("a", &[1; 9], 1).unwrap();
    }
}

#[test]
fn what_a_removed_file_held_leaves_the_disk() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create_with("kept", &[1; 9 * 1000], 1).unwrap();
    let gone = files.create_with("gone", &vec![2; 50 * BLOCK], 1).unwrap();
    let extent = files.open(gone).unwrap().extents[0].unwrap();
    let blocks = extent.physical..extent.physical_end();
    files.remove("gone", 2).unwrap();
    assert!(
        blocks
            .clone()
            .all(|at| files.volume.device().blocks.contains_key(&at))
    );
    assert_eq!(files.discard_some(), Ok(false));
    assert!(
        !blocks
            .clone()
            .any(|at| files.volume.device().blocks.contains_key(&at))
    );
    let times = files.volume.device().discarded.len();
    assert_eq!(files.discard_some(), Ok(false));
    assert_eq!(files.volume.device().discarded.len(), times);
    let (kept, _) = files.lookup("kept").unwrap();
    assert_eq!(files.read(kept, 0, &mut [0; 9000]), Ok(9000));
}

#[test]
fn what_an_uncertain_commit_freed_is_discarded_and_a_grown_disk_is_not_full() {
    for left in 0..40 {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        files.create_with("gone", &vec![2; 50 * BLOCK], 1).unwrap();
        drop(files);
        disk.settle();
        let before = disk.blocks.len();
        let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
        files.volume.device().left = Some(left);
        let _removed = files.remove("gone", 2);
        files.volume.device().left = None;
        let is_gone = files.lookup("gone").is_err();
        while files.discard_some().unwrap() {}
        files.volume.device().settle();
        assert_eq!(files.volume.device().blocks.len() < before - 40, is_gone);
        files.create_with("a", &vec![3; 100 * BLOCK], 3).unwrap();
        while files.allocate(0, u32::MAX).is_ok() {
            files.commit_blocks().unwrap();
        }
        files.volume.device().left = Some(left);
        let _grown = files.grow();
        files.volume.device().left = None;
        let has_room = files.create_with("b", &vec![3; 100 * BLOCK], 3).is_ok();
        let blocks = files.volume.superblock().unwrap().space.blocks();
        assert_eq!(has_room, blocks == BLOCKS, "{left}");
    }
}

#[test]
fn a_group_waits_to_be_discarded_while_the_disk_refuses() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create_with("gone", &vec![2; 50 * BLOCK], 1).unwrap();
    files.remove("gone", 2).unwrap();
    files.volume.device().refuses_reads = true;
    assert_eq!(files.discard_some(), Err(Error::Device));
    files.volume.device().refuses_reads = false;
    assert_eq!(files.discard_some(), Ok(false));
    assert_ne!(files.volume.device().discarded, []);
}

#[test]
fn a_later_group_is_discarded_where_it_is() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let run = files.allocate(GROUP + 5000, 9).unwrap();
    files.commit_blocks().unwrap();
    files.release(run).unwrap();
    files.commit_blocks().unwrap();
    while files.discard_some().unwrap() {}
    let discarded = files.volume.device().discarded.clone();
    let is_whole = |&(at, len): &(u64, u64)| at <= run.first && run.first + 9 <= at + len;
    assert!(discarded.iter().any(is_whole));
    assert!(discarded.iter().all(|&(at, _)| at >= GROUP));
}

#[test]
fn an_inode_outside_the_inode_file_is_refused() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let inodes = files.volume.superblock().unwrap().inodes;
    for number in [0, inodes, u64::MAX] {
        assert_eq!(files.load(number), Err(Error::Refused(Refused::Corrupt)));
    }
    assert!(files.load(inodes - 1).is_ok());
    let inode_file = &mut files.volume.superblock_mut().unwrap().inode_file;
    for extent in inode_file.extents.iter_mut().flatten() {
        extent.unwritten = true;
    }
    assert_eq!(files.load(1), Err(Error::Refused(Refused::Corrupt)));
}

#[test]
fn extreme_the_inode_file_ends_at_max_file() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let superblock = files.volume.superblock_mut().unwrap();
    superblock.first_free = 0;
    superblock.inode_file.size = MAX_FILE - BLOCK as u64;
    superblock.inodes = superblock.inode_file.size / INODE as u64;
    files.create("a", Kind::File, 1).unwrap();
    let superblock = files.volume.superblock_mut().unwrap();
    assert_eq!(superblock.inode_file.size, MAX_FILE);
    superblock.first_free = 0;
    files.commit_blocks().unwrap();
    assert_eq!(files.create("b", Kind::File, 1), Err(Error::Full));
}

/// A file of many parts is freed in few commits: each one takes all it has room
/// for, not one part.
#[test]
fn a_commit_frees_as_many_parts_as_fit() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let a = files.create("a", Kind::File, 1).unwrap();
    for part in 0..40 {
        let at = part * 256 * BLOCK as u64;
        files.write(a, at, &vec![1; 256 * BLOCK], 1).unwrap();
    }
    files.commit_blocks().unwrap();
    let before = files.volume.superblock().unwrap().generation;
    files.remove("a", 2).unwrap();
    let commits = files.volume.superblock().unwrap().generation - before;
    assert!(commits <= 1, "{commits}");
}

#[test]
fn names_are_spread_under_the_key_of_the_volume() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let key = files.volume.superblock().unwrap().name_key;
    let [low, high] = files.name_key().unwrap().map(u64::to_le_bytes);
    assert_eq!([low, high].as_flattened(), key);
}

#[test]
fn a_node_past_the_size_of_a_directory_or_never_written_is_refused() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("a", Kind::File, 1).unwrap();
    let mut root = files.open(ROOT).unwrap();
    assert!(files.find_name(&root, b"a").unwrap().is_some());
    let whole = root.size;
    root.size = 1;
    assert!(files.find_name(&root, b"a").is_err());
    root.size = whole;
    root.extents[0].as_mut().unwrap().unwritten = true;
    assert!(files.find_name(&root, b"a").is_err());
}

#[test]
fn extreme_a_directory_or_a_file_ends_at_max_file() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let node = NameNode {
        prefix: directory::Prefix::default(),
        content: Content::Leaf(Vec::new()),
    };
    let mut inode = Inode {
        kind: Kind::Directory,
        size: MAX_FILE - BLOCK as u64,
        ..Inode::default()
    };
    assert!(files.new_name_node(ROOT, &mut inode, &node).is_ok());
    assert_eq!(inode.size, MAX_FILE);
    let refused = files.new_name_node(ROOT, &mut inode, &node);
    assert_eq!(refused, Err(Error::Full));
    files.abort();
    let a = files.create("a", Kind::File, 1).unwrap();
    assert_eq!(files.resize(a, MAX_FILE, 1), Ok(()));
    assert_eq!(files.resize(a, MAX_FILE + 1, 1), Err(Error::TooLarge));
}

/// Up to a mebibyte goes in one commit, and more through a file without a name.
#[test]
fn a_mebibyte_is_the_most_of_one_commit() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let a = files.create("a", Kind::File, 1).unwrap();
    let most = 256 * BLOCK;
    for len in [most, most + 1, most + BLOCK] {
        let content = vec![1; len];
        files.commit_blocks().unwrap();
        let before = files.volume.superblock().unwrap().generation;
        files.create_with(&format!("{len}"), &content, 1).unwrap();
        let created = files.volume.superblock().unwrap().generation;
        files.replace(a, &content, 1).unwrap();
        let replaced = files.volume.superblock().unwrap().generation;
        let commits = [created - before, replaced - created];
        assert_eq!(commits.map(|commits| commits == 1), [len == most; 2]);
    }
}

/// With one free block in each group, a part of a write needs more slots than a
/// commit has, and goes in smaller ones.
#[test]
fn a_write_to_scattered_space_takes_smaller_parts() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, 300 * GROUP);
    let a = files.create("a", Kind::File, 1).unwrap();
    for group in 0..300 {
        let mut used = [0xff; BLOCK];
        if group > 0 {
            let (byte, bit) = bitmap_place(5000);
            used[byte] &= !bit;
        }
        files.volume.put(bitmap(group * GROUP), &used).unwrap();
        if group % 50 == 49 {
            files.commit_blocks().unwrap();
        }
    }
    let content: Vec<u8> = (0..256 * BLOCK).map(|at| (at / 5000) as u8).collect();
    files.write(a, 0, &content, 2).unwrap();
    let mut read = vec![0; content.len()];
    assert_eq!(files.read(a, 0, &mut read), Ok(content.len()));
    assert!(read == content);
}

#[test]
fn a_full_disk_is_full_from_any_place() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    for group in 0..BLOCKS / GROUP {
        let used = [0xff; BLOCK];
        files.volume.put(bitmap(group * GROUP), &used).unwrap();
    }
    for near in [0, BLOCKS - 1, BLOCKS, u64::MAX] {
        assert_eq!(files.allocate(near, 1), Err(Error::Full));
    }
}

#[test]
fn a_new_file_has_the_date_it_was_made() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for kind in [Kind::File, Kind::Directory] {
        let owner = files.create(&format!("{kind:?}"), kind, 9).unwrap();
        let inode = files.open(owner).unwrap();
        let dates = [inode.created, inode.content_changed, inode.inode_changed];
        assert_eq!(dates, [9; 3]);
    }
}

#[test]
fn the_first_of_the_longest_places_is_taken() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let mut used = [0xff; BLOCK];
    for place in [300, 500, 501, 502, 700, 701, 702] {
        let (byte, bit) = bitmap_place(place);
        used[byte] &= !bit;
    }
    files.volume.put(bitmap(GROUP), &used).unwrap();
    let run = files.allocate(GROUP, 9).unwrap();
    assert_eq!((run.first, run.len), (GROUP + 500, 3));
}

const FAR: u64 = u64::MAX >> 1;

/// Damages the `block` of a volume that is not mounted.
pub(super) fn flip(disk: &mut Disk, block: u64) {
    disk.settle();
    disk.blocks.get_mut(&block).unwrap()[9] ^= 1;
}

#[test]
fn an_unfinished_file_with_a_wild_next_leaves_the_volume_usable() {
    for is_damaged in [false, true] {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, MIN_BLOCKS);
        let a = files.create_with("a", &[1; 9], 1).unwrap();
        let mut inode = files.load(a.inode).unwrap();
        let next = files.volume.superblock().unwrap().inodes;
        (inode.kind, inode.next) = (Kind::Orphan, next);
        if is_damaged {
            inode.extent_tree = inode.extents[0].take().unwrap().physical;
        }
        files.store(a.inode, &inode).unwrap();
        files.volume.superblock_mut().unwrap().first_unfinished = a.inode;
        files.commit().unwrap();
        drop(files);
        disk.settle();
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        assert_eq!(files.lost(), usize::from(is_damaged));
        files.create("b", Kind::File, 2).unwrap();
    }
}

#[test]
fn a_damaged_free_inode_does_not_stop_new_files() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for at in 0..40 {
        files.create(&format!("{at}"), Kind::File, 1).unwrap();
    }
    let superblock = *files.volume.superblock().unwrap();
    let (head, inodes) = (superblock.first_free, superblock.inodes);
    let logical = head * INODE as u64 / BLOCK as u64;
    let of_inodes = extents(&mut files, &superblock.inode_file, &mut Vec::new());
    let holder = of_inodes
        .iter()
        .rfind(|one| one.logical <= logical)
        .unwrap();
    let block = holder.physical + logical - holder.logical;
    drop(files);
    flip(&mut disk, block);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    assert_eq!(files.create("new", Kind::File, 2).unwrap().inode, inodes);
    let large = vec![3; 300 * BLOCK];
    files.create_with("large", &large, 2).unwrap();
}

#[test]
fn the_free_list_ends_at_an_inode_in_use_or_a_wild_next() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create("a", Kind::File, 1).unwrap();
    let inodes = files.volume.superblock().unwrap().inodes;
    files.volume.superblock_mut().unwrap().first_free = a.inode;
    let b = files.create("b", Kind::File, 1).unwrap();
    assert_eq!((b.inode, b.generation), (inodes, 1));
    let head = files.volume.superblock().unwrap().first_free;
    let mut free = files.load(head).unwrap();
    free.next = FAR;
    files.store(head, &free).unwrap();
    files.commit().unwrap();
    for name in ["c", "d"] {
        files.create(name, Kind::File, 1).unwrap();
    }
}

#[test]
fn a_disk_that_fails_does_not_end_the_free_list() {
    let mut disk = Disk::default();
    drop(fresh(&mut disk, MIN_BLOCKS));
    disk.settle();
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    files.volume.device().refuses_reads = true;
    assert_eq!(files.new_inode(Inode::default()), Err(Error::Device));
}

#[test]
fn a_group_with_a_damaged_bitmap_leaves_the_others_in_use() {
    let mut disk = Disk::default();
    drop(fresh(&mut disk, 2 * GROUP));
    flip(&mut disk, bitmap(0));
    let mut files = Files::mount(mounted(&mut disk, 2 * GROUP)).unwrap();
    let b = files.create_with("b", &[4; 9000], 1).unwrap();
    let place = files.open(b).unwrap().extents[0].unwrap().physical;
    assert!(place >= GROUP, "{place}");
    files.volume.device().refuses_reads = true;
    files.abort();
    assert_eq!(files.allocate(GROUP, 1), Err(Error::Device));
}

#[test]
fn a_damaged_leaf_of_tags_leaves_the_other_blocks_in_use() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("first", Kind::File, 1).unwrap();
    files.create_with("a", &vec![1; 200 * BLOCK], 1).unwrap();
    let next = files.allocate(0, 1).unwrap().first;
    files.volume.write(next, &[[1; BLOCK]]).unwrap();
    files.commit().unwrap();
    drop(files);
    let leaf = tree_node(0, next);
    flip(&mut disk, leaf);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    let after = files.allocate(next, 9).unwrap();
    assert_eq!((tree_node(0, after.first - 1), after.len), (leaf, 9));
    files.abort();
    for name in ["b", "c"] {
        let owner = files.create_with(name, &[4; 9000], 1).unwrap();
        assert_eq!(files.read(owner, 0, &mut [0; 9001]), Ok(9000));
        let place = files.open(owner).unwrap().extents[0].unwrap().physical;
        assert_ne!(tree_node(0, place), leaf);
    }
    let refused = Err(Error::Refused(Refused::Corrupt));
    assert_eq!(files.volume.is_free(next), refused);
    files.volume.device().refuses_reads = true;
    files.volume.abort();
    assert_eq!(files.volume.is_free(next), Err(Error::Device));
}

#[test]
fn a_block_in_use_that_a_bitmap_gives_as_free_is_never_written() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create_with("a", &[9; BLOCK], 1).unwrap();
    files.create("dir", Kind::Directory, 1).unwrap();
    let block = files.open(a).unwrap().extents[0].unwrap().physical;
    let mut used = [0; BLOCK];
    files.volume.read(bitmap(block), &mut used).unwrap();
    let (byte, bit) = bitmap_place(block % GROUP);
    used[byte] ^= bit;
    files.volume.put(bitmap(block), &used).unwrap();
    files.commit().unwrap();
    for name in ["dir/b", "dir/c"] {
        files.create_with(name, &[5; 9], 1).unwrap();
    }
    for used in [block, bitmap(0), tree_node(0, 0)] {
        assert_eq!(files.volume.is_free(used), Ok(false));
    }
    let mut content = [0; BLOCK];
    assert_eq!(files.read(a, 0, &mut content), Ok(BLOCK));
    assert_eq!(content, [9; BLOCK]);
}

#[test]
fn a_file_is_emptied_in_a_full_volume() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let (a, _) = full_with_a_lone_extent(&mut files);
    files.replace(a, &[], 2).unwrap();
    assert_eq!(files.open(a).unwrap().size, 0);
    files.create_with("b", &[1; 9000], 2).unwrap();
}

#[test]
fn a_damaged_file_is_emptied_in_a_volume_without_room_for_another() {
    let mut disk = Disk::default();
    let a = damaged(&mut disk);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    for group in 0..MIN_BLOCKS.div_ceil(GROUP) {
        files
            .volume
            .put(bitmap(group * GROUP), &[0xff; BLOCK])
            .unwrap();
    }
    files.volume.superblock_mut().unwrap().first_free = 0;
    files.commit().unwrap();
    assert_eq!(
        files.replace(a, &[1; 9000], 2),
        Err(Error::Refused(Refused::Corrupt))
    );
    files.replace(a, &[], 2).unwrap();
    assert_eq!(files.open(a).unwrap().size, 0);
}

#[test]
fn listing_none_gives_none_and_a_name_for_no_file_has_no_kind() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create_with("a", &[1; 9], 1).unwrap();
    assert_eq!(files.list(ROOT, 0, 0), Ok(Vec::new()));
    for kind in [Kind::Free, Kind::Orphan] {
        let inode = Inode {
            kind,
            ..Inode::default()
        };
        files.store(a.inode, &inode).unwrap();
        let listed = files.list(ROOT, 0, 9).unwrap();
        assert_eq!((listed[0].kind, listed[0].size), (None, 0));
    }
}

#[test]
fn a_directory_in_use_stays_and_never_goes_below_itself() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    files.create("d", Kind::Directory, 1).unwrap();
    files.create("d/e", Kind::Directory, 1).unwrap();
    assert_eq!(files.remove("d", 2), Err(Error::NotEmpty));
    for below in ["d/x", "d/e/x"] {
        assert_eq!(files.rename("d", below, 2), Err(Error::BadName));
    }
    assert!(files.lookup("d/e").is_ok());
    files.rename("d/e", "e", 2).unwrap();
    files.remove("d", 2).unwrap();
}

#[test]
fn only_a_file_takes_the_place_of_a_file() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for name in ["d", "e"] {
        files.create(name, Kind::Directory, 1).unwrap();
        files
            .create_with(&format!("{name}-file"), &[1; 9], 1)
            .unwrap();
    }
    for (from, to) in [("d", "e"), ("d", "e-file"), ("d-file", "e")] {
        assert_eq!(files.rename(from, to, 2), Err(Error::Exists), "{from}");
    }
    let (moved, _) = files.lookup("d-file").unwrap();
    files.rename("d-file", "e-file", 2).unwrap();
    assert_eq!(files.lookup("e-file").unwrap().0, moved);
    assert_eq!(files.lookup("d-file"), Err(Error::NotFound));
    check_whole(&mut files);
}

#[test]
fn extreme_a_write_ends_at_max_file() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create("a", Kind::File, 1).unwrap();
    assert_eq!(files.write(a, MAX_FILE - 1, &[3], 1), Ok(()));
    assert_eq!(files.open(a).unwrap().size, MAX_FILE);
    let refused = files.write(a, MAX_FILE - 1, &[3; 2], 1);
    assert_eq!(refused, Err(Error::TooLarge));
}

#[test]
fn the_attributes_of_a_guest_go_with_its_file() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create_with("a", &[1; 10], 1).unwrap();
    let run = files.allocate(0, 2).unwrap();
    files.volume.write(run.first, &[[1; BLOCK]; 2]).unwrap();
    let mut inode = files.open(a).unwrap();
    inode.guest_attributes = (run.first, 5000);
    files.store(a.inode, &inode).unwrap();
    files.commit().unwrap();
    files.remove("a", 2).unwrap();
    check_whole(&mut files);
}

/// The blocks are set aside and not written, which is quick.
#[test]
fn a_file_too_large_for_one_commit_is_freed_in_several() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, 8 * GROUP);
    let a = files.create("a", Kind::File, 1).unwrap();
    let mut inode = files.open(a).unwrap();
    let mut logical = 0;
    while logical < 100_000 {
        let run = files.allocate(0, 16_000).unwrap();
        let aside = Extent {
            logical,
            physical: run.first,
            len: run.len,
            unwritten: true,
        };
        logical += u64::from(run.len);
        files.add_extent(a, &mut inode, aside).unwrap();
    }
    files.store(a.inode, &inode).unwrap();
    files.commit().unwrap();
    files.remove("a", 2).unwrap();
    assert!(!files.is_unfinished().unwrap());
    assert_eq!(files.lost(), 0);
    check_whole(&mut files);
}

#[test]
fn extents_never_share_a_block_of_the_file() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let a = files.create("a", Kind::File, 1).unwrap();
    let physical = files.allocate(0, 4).unwrap().first;
    let aside = |logical| Extent {
        logical,
        physical,
        len: 4,
        unwritten: true,
    };
    let mut inode = files.open(a).unwrap();
    files.add_extent(a, &mut inode, aside(10)).unwrap();
    for logical in [8, 10, 12] {
        let shared = files.add_extent(a, &mut inode, aside(logical));
        assert_eq!(shared, Err(Error::Refused(Refused::Corrupt)), "{logical}");
    }
}
