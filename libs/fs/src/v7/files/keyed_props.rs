//! Directories with a key of their own against a model, with the power cut in
//! any operation. Miri would take hours over them.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::super::BLOCK;
use super::super::extents::Owner;
use super::super::inode::{FILE_KEY, Inode, Kind};
use super::super::volume::tests::{Disk, mounted};
use super::tree_props::{BLOCKS, check_whole, fresh};
use super::*;

/// The names of each of the two directories, with the number that the key of
/// each file has.
type Model = [BTreeMap<u8, (u8, bool)>; 2];

/// A name as a directory with a key keeps it: any bytes, of any size it takes.
fn stored(name: u8) -> Vec<u8> {
    vec![name.wrapping_mul(37); 64 + 32 * usize::from(name % 8)]
}

fn key(number: u8) -> [u8; FILE_KEY] {
    let mut key = [number; FILE_KEY];
    key[0] = 1;
    key[2..8].fill(0);
    key
}

fn make(
    files: &mut Files<&mut Disk>,
    at: (Owner, &[u8]),
    kind: Kind,
    of: u8,
) -> Result<Owner, Error> {
    let owner = files.next_owner()?;
    match files.create_with_key(at, kind, (owner, key(of)), 1) {
        Err(Error::OtherHandle) => {
            let owner = files.next_owner()?;
            files.create_with_key(at, kind, (owner, key(of)), 1)?;
            Ok(owner)
        }
        made => made.map(|()| owner),
    }
}

/// Two directories with a key, one in the other's parent, which has none.
fn directories(files: &mut Files<&mut Disk>) -> [Owner; 2] {
    [b"one", b"two"].map(|name| make(files, (ROOT, name), Kind::Directory, 9).unwrap())
}

#[derive(Debug, Clone)]
enum Operation {
    Make(usize, u8, u8, bool),
    Remove(usize, u8),
    Rename((usize, u8), (usize, u8)),
}

fn operation() -> impl Strategy<Value = Operation> {
    let name = 0..24_u8;
    let place = (0..2_usize, name.clone());
    prop_oneof![
        4 => (0..2_usize, name.clone(), any::<u8>(), prop::bool::weighted(0.2))
            .prop_map(|(at, name, key, directory)| Operation::Make(at, name, key, directory)),
        1 => (0..2_usize, name).prop_map(|(at, name)| Operation::Remove(at, name)),
        2 => (place.clone(), place).prop_map(|(from, to)| Operation::Rename(from, to)),
    ]
}

fn expected(model: &Model, operation: &Operation) -> (Result<(), Error>, Model) {
    let mut after = model.clone();
    let done = match *operation {
        Operation::Make(at, name, ..) if model[at].contains_key(&name) => Err(Error::Exists),
        Operation::Make(at, name, key, is_directory) => {
            after[at].insert(name, (key, is_directory));
            Ok(())
        }
        Operation::Remove(at, name) => after[at].remove(&name).map(drop).ok_or(Error::NotFound),
        Operation::Rename(from, to) => match (model[from.0].get(&from.1), model[to.0].get(&to.1)) {
            (None, _) => Err(Error::NotFound),
            _ if from == to => Ok(()),
            (Some((_, true)), _) if from.0 != to.0 => Err(Error::BadName),
            (Some((_, true)), Some(_)) | (_, Some((_, true))) => Err(Error::Exists),
            (Some(moved), _) => {
                after[from.0].remove(&from.1);
                after[to.0].insert(to.1, *moved);
                Ok(())
            }
        },
    };
    (done, after)
}

fn run(
    files: &mut Files<&mut Disk>,
    directories: [Owner; 2],
    operation: &Operation,
) -> Result<(), Error> {
    match *operation {
        Operation::Make(at, name, key, is_directory) => {
            let kind = if is_directory {
                Kind::Directory
            } else {
                Kind::File
            };
            make(files, (directories[at], &stored(name)), kind, key).map(drop)
        }
        Operation::Remove(at, name) => files.remove_in(directories[at], &stored(name), 2),
        Operation::Rename(from, to) => files.rename_in(
            (directories[from.0], &stored(from.1)),
            (directories[to.0], &stored(to.1)),
            3,
        ),
    }
}

/// What the two directories hold, as the model has it.
fn read_all(files: &mut Files<&mut Disk>, directories: [Owner; 2]) -> Model {
    directories.map(|directory| {
        let listed = files.list(directory, 0, usize::MAX).unwrap();
        let named = listed.into_iter().map(|listed| {
            let name = (0..24).find(|name| stored(*name) == listed.name).unwrap();
            let (_, inode) = files.lookup_in(directory, &listed.name).unwrap();
            let number = inode.key[FILE_KEY - 1];
            assert_eq!(inode.key, key(number));
            (name, (number, inode.kind == Kind::Directory))
        });
        named.collect()
    })
}

proptest! {
    #[test]
    fn a_directory_with_a_key_keeps_whole_operations(
        operations in prop::collection::vec(operation(), 1..40),
        left in prop::option::of(0..400_usize),
        lands in prop_oneof![Just(0), Just(u64::MAX), any::<u64>()],
        torn in prop_oneof![Just(0), Just(512), 0..BLOCK],
    ) {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, BLOCKS);
        let directories = directories(&mut files);
        files.volume.device().left = left;
        let mut model = Model::default();
        let mut under_way = model.clone();
        for operation in &operations {
            let (answer, after) = expected(&model, operation);
            under_way = after;
            let done = run(&mut files, directories, operation);
            if done == Err(Error::Device) {
                break;
            }
            prop_assert_eq!(done, answer, "{:?}", operation);
            model = under_way.clone();
        }
        drop(files);
        (disk.lands, disk.torn) = (lands, torn);
        disk.lose_power();
        disk.left = None;
        let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
        check_whole(&mut files);
        let found = read_all(&mut files, directories);
        prop_assert!(found == model || found == under_way);
    }
}

#[test]
fn a_directory_with_a_key_of_many_names_gives_them_all_back() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let [directory, _] = directories(&mut files);
    let name = |at: u16| {
        let mut name = vec![0xff; 288];
        name[..2].copy_from_slice(&at.to_le_bytes());
        name
    };
    for at in 0..600 {
        make(&mut files, (directory, &name(at)), Kind::File, 3).unwrap();
    }
    check_whole(&mut files);
    let mut listed = files.list(directory, 0, usize::MAX).unwrap();
    listed.sort_by_key(|listed| [listed.name[1], listed.name[0]]);
    assert!(
        listed
            .into_iter()
            .map(|listed| listed.name)
            .eq((0..600).map(name))
    );
}

#[test]
fn each_directory_takes_only_names_of_its_kind() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let [directory, _] = directories(&mut files);
    for len in [0, 1, 32, 63, 65, 96 + 16, 289, 320, 1_000_000] {
        let made = make(&mut files, (directory, &vec![b'a'; len]), Kind::File, 1);
        assert_eq!(made, Err(Error::BadName), "{len}");
    }
    assert_eq!(files.create("one/a", Kind::File, 1), Err(Error::BadName));
    assert_eq!(files.create_with("one/a", &[1], 1), Err(Error::BadName));
    assert_eq!(files.lookup("one/a").err(), Some(Error::NotFound));
    assert_eq!(files.remove("one/a", 1), Err(Error::BadName));
    let sealed = [0xff; 64];
    assert_eq!(
        make(&mut files, (ROOT, &sealed), Kind::File, 1),
        Err(Error::BadName)
    );
    assert_eq!(files.lookup_in(ROOT, &sealed).err(), Some(Error::BadName));
    make(&mut files, (directory, &sealed), Kind::File, 1).unwrap();
    let moved = files.rename_in((directory, &sealed), (ROOT, &sealed), 1);
    assert_eq!(moved, Err(Error::BadName));
    files
        .rename_in((directory, &sealed), (ROOT, b"a"), 1)
        .unwrap();
    assert!(files.lookup("a").unwrap().1.has_key());
}

#[test]
fn a_file_without_a_key_enters_no_directory_with_one() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let [directory, _] = directories(&mut files);
    let at = (directory, &[7; 64][..]);
    let owner = files.next_owner().unwrap();
    let made = files.create_with_key(at, Kind::File, (owner, [0; FILE_KEY]), 1);
    assert_eq!(made, Err(Error::WrongContent));
    files.create("clear", Kind::File, 1).unwrap();
    assert_eq!(
        files.rename_in((ROOT, b"clear"), at, 1),
        Err(Error::BadName)
    );
    let aside = files.make_aside(1).unwrap();
    assert_eq!(
        files.place_in(aside, directory, &[7; 64], 1),
        Err(Error::BadName)
    );
    for kind in [Kind::File, Kind::Directory] {
        let made = files.create_in(at, kind, 1);
        assert_eq!(made, Err(Error::BadName));
    }
    assert_eq!(files.list(directory, 0, 1), Ok(vec![]));
}

#[test]
fn a_key_goes_only_to_the_file_it_was_wrapped_for() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let [directory, _] = directories(&mut files);
    let promised = files.next_owner().unwrap();
    assert_eq!(files.create("clear", Kind::File, 1), Ok(promised));
    let at = (directory, &[7; 64][..]);
    let made = files.create_with_key(at, Kind::File, (promised, key(1)), 1);
    assert_eq!(made, Err(Error::OtherHandle));
    assert_eq!(files.lookup_in(at.0, at.1).err(), Some(Error::NotFound));
    let next = files.next_owner().unwrap();
    assert_eq!(
        files.create_with_key(at, Kind::File, (next, key(1)), 1),
        Ok(())
    );
    let (owner, inode) = files.lookup_in(at.0, at.1).unwrap();
    assert_eq!((owner, inode.key), (next, key(1)));
}

#[test]
fn the_next_handle_is_told_when_the_inode_file_has_to_grow() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let [directory, _] = directories(&mut files);
    for number in 0..40 {
        let owner = files.next_owner().unwrap();
        let name = vec![number; 64];
        let made = files.create_with_key((directory, &name), Kind::File, (owner, key(1)), 1);
        assert_eq!(made, Ok(()), "{number}");
    }
}

#[test]
fn a_directory_that_is_gone_is_not_taken_for_another_handle() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let [directory, _] = directories(&mut files);
    files.remove("one", 1).unwrap();
    let made = make(&mut files, (directory, &[7; 64]), Kind::File, 1);
    assert_eq!(made, Err(Error::NotFound));
}

/// A name in clear can have the length of an encrypted one.
#[test]
fn a_path_changes_no_name_of_a_directory_with_a_key() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let [directory, _] = directories(&mut files);
    let name = "a".repeat(64);
    let path = std::format!("one/{name}");
    let bad = Err(Error::BadName);
    assert_eq!(files.create(&path, Kind::File, 1), bad);
    for len in [1, 300 * BLOCK] {
        assert_eq!(files.create_with(&path, &vec![1; len], 1), bad);
    }
    files.create("clear", Kind::File, 1).unwrap();
    assert_eq!(files.rename("clear", &path, 1), Err(Error::BadName));
    assert_eq!(files.list(directory, 0, 1), Ok(vec![]));
    make(&mut files, (directory, name.as_bytes()), Kind::File, 1).unwrap();
    assert_eq!(files.rename(&path, "out", 1), Err(Error::BadName));
    assert_eq!(files.remove(&path, 1), Err(Error::BadName));
    assert_eq!(files.list(directory, 0, 2).unwrap().len(), 1);
}

/// The log would hold an inode that no mount takes.
#[test]
fn a_key_with_a_reserved_byte_in_use_is_refused() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let [directory, _] = directories(&mut files);
    let at = (directory, &[7; 64][..]);
    for reserved in 2..8 {
        let owner = files.next_owner().unwrap();
        let mut key = key(1);
        key[reserved] = 1;
        let made = files.create_with_key(at, Kind::File, (owner, key), 1);
        assert_eq!(made, Err(Error::WrongContent), "{reserved}");
    }
    let owner = files.next_owner().unwrap();
    let mut unknown = [0xff; FILE_KEY];
    unknown[2..8].fill(0);
    let made = files.create_with_key(at, Kind::File, (owner, unknown), 1);
    assert_eq!(made, Ok(()));
    drop(files);
    let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
    assert_eq!(files.lookup_in(at.0, at.1).unwrap().0, owner);
}

/// The log names no directory by its kind, so the replay checks it.
#[test]
fn a_log_that_puts_a_clear_name_or_file_in_a_directory_with_a_key_is_left_out() {
    for (name, key) in [(&b"clear"[..], key(1)), (&[7; 64], [0; FILE_KEY])] {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, BLOCKS);
        let [directory, _] = directories(&mut files);
        files.commit_blocks().unwrap();
        let inode = Inode {
            kind: Kind::File,
            key,
            ..Inode::default()
        };
        let owner = files.new_inode(inode).unwrap();
        files.record.add(&super::super::log::Entry::AddName {
            directory: directory.inode,
            name: super::super::directory::Entry {
                inode: owner.inode,
                name: name.into(),
            },
        });
        files.commit().unwrap();
        drop(files);
        let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
        assert_ne!(files.lost(), 0);
        assert_eq!(files.list(directory, 0, 1), Ok(vec![]));
    }
}
