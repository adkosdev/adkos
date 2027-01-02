//! Files made aside and placed among other changes, against a model, with the
//! power cut or the disk failing at any write. Miri would take hours over them.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::string::String;
use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::super::extents::Owner;
use super::super::groups::MIN_BLOCKS;
use super::super::inode::Kind;
use super::super::volume::tests::{Disk, create, mounted};
use super::super::{BLOCK, MAX_FILE};
use super::tree_props::{
    BLOCKS, Model, Operation, check_whole, expected, fresh, is_written_in_part, operation,
    read_all, run,
};
use super::*;

/// What is done, with a file aside named by its place among them.
#[derive(Debug, Clone)]
enum Step {
    Plain(Operation),
    Make,
    Write(usize, u32, u32, u8),
    Resize(usize, u32),
    Place(usize, String),
    Drop(usize),
}

fn step() -> impl Strategy<Value = Step> {
    let path = prop::sample::select(vec!["/a", "/b", "/d/a", "/d/b"]).prop_map(String::from);
    let size = prop_oneof![0..9000_u32, 0..400_000_u32, 0..1_400_000_u32];
    let at = 0..4_usize;
    prop_oneof![
        4 => operation().prop_map(Step::Plain),
        3 => Just(Step::Make),
        3 => (at.clone(), size.clone(), size.clone(), 1..=255_u8)
            .prop_map(|(at, offset, len, byte)| Step::Write(at, offset, len, byte)),
        1 => (at.clone(), size).prop_map(|(at, size)| Step::Resize(at, size)),
        3 => (at.clone(), path).prop_map(|(at, path)| Step::Place(at, path)),
        1 => at.prop_map(Step::Drop),
    ]
}

/// The files with a name and those aside.
#[derive(Clone, Default)]
struct State {
    tree: Model,
    aside: Vec<(Owner, Vec<u8>)>,
}

type Volumes<'d> = Files<&'d mut Disk>;

/// Does `step` on the volume and on `state`, which has the result when the
/// answer is good and is as it was otherwise. A disk that fails gives what the
/// step would have left.
fn take(files: &mut Volumes<'_>, state: &mut State, step: &Step) -> Result<(), Model> {
    let count = state.aside.len();
    let at = |at: usize| at.checked_rem(count);
    match step {
        Step::Plain(operation) => {
            let (answer, after) = expected(&state.tree, operation);
            let done = run(files, operation);
            if done == Err(Error::Device) {
                return Err(after);
            }
            assert_eq!(done, answer, "{operation:?}");
            state.tree = after;
        }
        Step::Make => match files.make_aside(9) {
            Ok(owner) => state.aside.push((owner, Vec::new())),
            failed => return is_device(failed.map(drop), state),
        },
        Step::Write(of, offset, len, byte) => {
            let Some(at) = at(*of) else { return Ok(()) };
            let (owner, content) = &mut state.aside[at];
            let (offset, len) = (*offset as usize, *len as usize);
            let done = files.write(*owner, offset as u64, &vec![*byte; len], 9);
            if done.is_err() {
                return is_device(done, state);
            }
            if len != 0 {
                content.resize(content.len().max(offset + len), 0);
                content[offset..offset + len].fill(*byte);
            }
        }
        Step::Resize(of, size) => {
            let Some(at) = at(*of) else { return Ok(()) };
            let (owner, content) = &mut state.aside[at];
            let done = files.resize(*owner, u64::from(*size), 9);
            if done.is_err() {
                return is_device(done, state);
            }
            content.resize(*size as usize, 0);
        }
        Step::Place(of, path) => {
            let Some(at) = at(*of) else { return Ok(()) };
            return place(files, state, at, path);
        }
        Step::Drop(of) => {
            if let Some(at) = at(*of) {
                files.drop_aside(state.aside.remove(at).0);
            }
        }
    }
    Ok(())
}

fn is_device(done: Result<(), Error>, state: &State) -> Result<(), Model> {
    assert_eq!(done, Err(Error::Device));
    Err(state.tree.clone())
}

fn place(files: &mut Volumes<'_>, state: &mut State, at: usize, path: &str) -> Result<(), Model> {
    let (aside, content) = state.aside[at].clone();
    let Ok((owner, inode)) = files.lookup(path) else {
        return place_in(files, state, at, path);
    };
    let placed = files.place(aside, owner, 9);
    if inode.kind == Kind::Directory {
        assert!(matches!(placed, Err(Error::IsDirectory | Error::Device)));
        if placed == Err(Error::IsDirectory) {
            return Ok(());
        }
    }
    state.aside.remove(at);
    let mut after = state.tree.clone();
    if inode.kind == Kind::File {
        after.insert(path.into(), Some(content));
    }
    if placed == Err(Error::Device) {
        assert!(matches!(
            files.open(aside),
            Err(Error::NotFound | Error::Device)
        ));
        return Err(after);
    }
    assert_eq!(placed, Ok(()));
    state.tree = after;
    assert_eq!(files.open(aside), Err(Error::NotFound));
    assert!(matches!(
        files.place(aside, owner, 9),
        Err(Error::NotFound | Error::Device)
    ));
    Ok(())
}

/// Gives the name `path`, which nothing has, to a file aside.
fn place_in(
    files: &mut Volumes<'_>,
    state: &mut State,
    at: usize,
    path: &str,
) -> Result<(), Model> {
    let (directory, name) = path.rsplit_once('/').unwrap();
    let Ok((directory, _)) = files.lookup(directory) else {
        return Ok(());
    };
    let (aside, content) = state.aside[at].clone();
    match files.place_in(aside, directory, name.as_bytes(), 9) {
        Err(Error::NotDirectory) => return Ok(()),
        Err(error) => {
            assert_eq!(error, Error::Device);
            state.aside.remove(at);
            let mut after = state.tree.clone();
            after.insert(path.into(), Some(content));
            return Err(after);
        }
        Ok(owner) => {
            assert_ne!(owner, aside);
            assert_eq!(files.open(aside), Err(Error::NotFound));
        }
    }
    state.aside.remove(at);
    state.tree.insert(path.into(), Some(content));
    Ok(())
}

/// What the files aside hold, as the volume has it now.
fn read_aside(files: &mut Volumes<'_>, aside: &[(Owner, Vec<u8>)]) -> Vec<(Owner, Vec<u8>)> {
    let read = |&(owner, _): &(Owner, Vec<u8>)| {
        let size = files.open(owner).unwrap().size as usize;
        let mut content = vec![0xee; size + 1];
        assert_eq!(files.read(owner, 0, &mut content), Ok(size));
        content.truncate(size);
        (owner, content)
    };
    aside.iter().map(read).collect()
}

fn check(files: &mut Volumes<'_>, state: &State) {
    check_whole(files);
    let is_same = read_all(files) == state.tree;
    assert!(is_same, "a file with a name is not as it was left");
    let is_same = read_aside(files, &state.aside) == state.aside;
    assert!(is_same, "a file aside is not as it was left");
    assert_eq!(files.lost(), 0);
}

proptest! {
    #[test]
    fn what_is_aside_is_as_written_and_leaves_nothing(
        steps in prop::collection::vec(step(), 1..40),
    ) {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, BLOCKS);
        let mut state = State::default();
        for step in &steps {
            prop_assert!(take(&mut files, &mut state, step).is_ok());
            files.discard_some().unwrap();
        }
        check(&mut files, &state);
        drop(files);
        let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
        state.aside.clear();
        check(&mut files, &state);
    }

    #[test]
    fn what_is_aside_is_never_seen_half_placed(
        steps in prop::collection::vec(step(), 1..20),
        left in 0..500_usize,
        lands in prop_oneof![Just(0), Just(u64::MAX), any::<u64>()],
        torn in prop_oneof![Just(0), Just(512), 0..BLOCK],
        stays_on in any::<bool>(),
    ) {
        let mut disk = Disk::default();
        drop(fresh(&mut disk, BLOCKS));
        disk.settle();
        let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
        let mut state = State::default();
        files.volume.device().left = Some(left);
        let mut steps = steps.iter();
        let mut under_way = None;
        for step in steps.by_ref() {
            if let Err(after) = take(&mut files, &mut state, step) {
                under_way = Some((step, after));
                break;
            }
        }
        if stays_on {
            files.volume.device().left = None;
        } else {
            drop(files);
            (disk.lands, disk.torn) = (lands, torn);
            disk.lose_power();
            disk.left = None;
            files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
            state.aside.clear();
        }
        files.finish().unwrap();
        check_whole(&mut files);
        let found = read_all(&mut files);
        let is_expected = found == state.tree || under_way.is_some_and(|(step, after)| {
            found == after || matches!(step, Step::Plain(Operation::Write(path, ..))
                if is_written_in_part(&found, &state.tree, &after, path))
        });
        prop_assert!(is_expected);
        state.tree = found;
        state.aside = read_aside(&mut files, &state.aside);
        for step in steps {
            prop_assert!(take(&mut files, &mut state, step).is_ok());
        }
        check(&mut files, &state);
        while let Some((owner, _)) = state.aside.pop() {
            files.drop_aside(owner);
        }
        check(&mut files, &state);
    }
}

#[test]
fn extreme_no_more_than_max_aside_are_aside() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let mut aside: Vec<_> = (0..MAX_ASIDE)
        .map(|_| files.make_aside(1).unwrap())
        .collect();
    for _ in 0..1_000_000 {
        assert_eq!(files.make_aside(1), Err(Error::TooManyAside));
    }
    let kept = files.create_with("a", &[1; 9], 1).unwrap();
    files.write(aside[7], 0, &[2; 3], 1).unwrap();
    files.place(aside.remove(7), kept, 2).unwrap();
    aside.push(files.make_aside(1).unwrap());
    assert_eq!(files.make_aside(1), Err(Error::TooManyAside));
    for at in [64, 0, 125] {
        files.drop_aside(aside.remove(at));
    }
    check_whole(&mut files);
    assert_eq!(
        files.write(aside[0], MAX_FILE, &[1], 1),
        Err(Error::TooLarge)
    );
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    check_whole(&mut files);
    assert_eq!(files.open(aside[0]), Err(Error::NotFound));
    let mut content = [0; 9];
    assert_eq!(files.read(kept, 0, &mut content), Ok(3));
    assert_eq!(content[..3], [2; 3]);
}

#[test]
fn a_handle_that_is_not_aside_is_never_placed_nor_dropped() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let one = files.create_with("one", &[1], 1).unwrap();
    let other = files.create_with("other", &[2], 1).unwrap();
    assert_eq!(files.place(one, other, 2), Err(Error::NotFound));
    files.drop_aside(one);
    assert_eq!(files.open(one).unwrap().size, 1);
    let aside = files.make_aside(2).unwrap();
    assert_eq!(files.place(aside, aside, 2), Err(Error::BadName));
    files.drop_aside(Owner {
        generation: aside.generation + 1,
        ..aside
    });
    files.remove("other", 3).unwrap();
    assert_eq!(files.place(aside, other, 3), Err(Error::NotFound));
    assert_eq!(files.place(aside, one, 3), Ok(()));
    assert_eq!(files.open(one).unwrap().size, 0);
    check_whole(&mut files);
}

#[test]
fn other_files_still_go_in_the_log_while_one_is_aside() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, BLOCKS)).unwrap();
    let kept = files.create("kept", Kind::File, 1).unwrap();
    let aside = files.make_aside(1).unwrap();
    files.write(aside, 0, &[3; BLOCK], 1).unwrap();
    files.moved_to_disk(aside).unwrap();
    for at in 0..9 {
        files.write(kept, at, &[1], 1).unwrap();
        assert!(files.volume.is_logged());
    }
    files.create_with("gone", &[1; BLOCK], 1).unwrap();
    files.remove("gone", 1).unwrap();
    assert!(files.volume.is_logged());
    drop(files);
    disk.lose_power();
    let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
    check_whole(&mut files);
    assert_eq!(files.open(kept).unwrap().size, 9);
}

#[test]
fn a_cut_goes_in_the_log_while_a_file_is_aside() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let kept = files.create_with("kept", &[1; 3 * BLOCK], 1).unwrap();
    let aside = files.make_aside(1).unwrap();
    files.moved_to_disk(aside).unwrap();
    files.set_date(kept, 1, 1).unwrap();
    files.volume.commit().unwrap();
    files.set_date(kept, 2, 1).unwrap();
    assert!(files.volume.is_logged());
    files.resize(kept, BLOCK as u64, 2).unwrap();
    assert!(files.volume.is_logged());
    drop(files);
    disk.lose_power();
    let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
    check_whole(&mut files);
    assert_eq!(files.open(kept).unwrap().size, BLOCK as u64);
}

/// The log of a small volume never has so little room left.
#[test]
fn a_file_aside_is_freed_whatever_room_the_log_has() {
    const LARGE: u64 = 1 << 17;
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, LARGE)).unwrap();
    let owners: Vec<_> = (0..8000)
        .map(|at| files.create(&std::format!("f{at}"), Kind::File, 1).unwrap())
        .collect();
    let aside = files.make_aside(1).unwrap();
    files.write(aside, 0, &vec![7; 1 << 20], 1).unwrap();
    let mut rooms = 0;
    for owner in owners.iter().step_by(16) {
        files.set_date(*owner, 5, 5).unwrap();
        let room = files.volume.room().unwrap();
        if room > 24 {
            continue;
        }
        rooms += 1;
        assert!(files.volume.is_logged());
        let mut lost = files.volume.device().clone();
        lost.lose_power();
        let mut again = Files::mount(mounted(&mut lost, LARGE)).unwrap();
        assert_eq!(again.open(aside), Err(Error::NotFound));
        assert_eq!(again.open(*owner).unwrap().content_changed, 5);
        if room <= 2 {
            break;
        }
    }
    assert!(rooms > 9, "{rooms}");
    files.drop_aside(aside);
    files.create("new", Kind::File, 1).unwrap();
    files.record_boot(9, 9).unwrap();
    assert_eq!(files.open(aside), Err(Error::NotFound));
    check_whole(&mut files);
}

#[test]
fn a_disk_that_fails_in_place_ends_the_handle() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let kept = files.create_with("kept", &[1; 9], 1).unwrap();
    let (one, two) = (files.make_aside(1).unwrap(), files.make_aside(1).unwrap());
    files.moved_to_disk(one).unwrap();
    files.volume.device().left = Some(0);
    files.drop_aside(one);
    assert_eq!(files.place(two, kept, 2), Err(Error::Device));
    files.volume.device().left = None;
    assert_eq!(files.open(two), Err(Error::NotFound));
    files.finish().unwrap();
    check_whole(&mut files);
}

#[test]
fn damage_to_a_file_aside_loses_no_other_one_in_use() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let good = files.make_aside(1).unwrap();
    files.moved_to_disk(good).unwrap();
    for at in 0..16 {
        files.create(&std::format!("x{at}"), Kind::File, 1).unwrap();
    }
    let bad = files.make_aside(1).unwrap();
    let there = files.moved_to_disk(bad).unwrap();
    files.volume.commit().unwrap();
    let map = files.volume.superblock().unwrap().inode_file;
    let at = files.run(&map, there.inode / 16, 1).unwrap().first.unwrap();
    files.volume.device().settle();
    files.volume.device().blocks.get_mut(&at).unwrap()[0] ^= 1;
    files.write(good, 0, &vec![1; 1 << 20], 1).unwrap();
    files.drop_aside(good);
    assert_eq!((files.lost(), files.aside.len()), (0, 1));
    files.drop_aside(bad);
    assert_eq!((files.lost(), files.aside.len()), (1, 0));
    files.create("new", Kind::File, 1).unwrap();
}

#[test]
fn a_name_that_is_taken_keeps_the_file_aside() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let directory = files.create("d", Kind::Directory, 1).unwrap();
    let taken = files.create_with("d/a", &[1; 5], 1).unwrap();
    let aside = files.make_aside(1).unwrap();
    files.write(aside, 0, &[2; 3], 1).unwrap();
    for (name, error) in [(&b"a"[..], Error::Exists), (b"a/b", Error::BadName)] {
        assert_eq!(files.place_in(aside, directory, name, 2), Err(error));
    }
    assert_eq!(
        files.place_in(aside, taken, b"b", 2),
        Err(Error::NotDirectory)
    );
    assert_eq!(
        files.place_in(taken, directory, b"b", 2),
        Err(Error::NotFound)
    );
    let owner = files.place_in(aside, directory, b"b", 2).unwrap();
    assert_eq!(files.lookup("d/b").unwrap().0, owner);
    let mut content = [0; 4];
    assert_eq!(files.read(owner, 0, &mut content), Ok(3));
    assert_eq!(content, [2, 2, 2, 0]);
    assert_eq!(
        files.place_in(aside, directory, b"c", 2),
        Err(Error::NotFound)
    );
    check_whole(&mut files);
}
