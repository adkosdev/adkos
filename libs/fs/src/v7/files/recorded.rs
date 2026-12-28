//! Volumes that an earlier version of this code wrote, which every later one
//! has to mount and read. A change of the format needs a new recording beside
//! the old one, and a way to read both.
//!
//! `cargo test -p adkos-fs record_the_volumes -- --ignored` writes them, and
//! never over one that is there.
//! Miri would take hours over them.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::string::String;
use std::vec::Vec;
use std::{format, vec};

use crate::{field, long};

use super::super::BLOCK;
use super::super::extents::Owner;
use super::super::groups::{JOURNAL, MIN_BLOCKS};
use super::super::inode::{FILE_KEY, Kind};
use super::super::volume::tests::{Disk, create, identity, keys, mounted};
use super::tree_props::check_whole;
use super::*;

/// A block in a recording: its number and then what it holds.
const RECORD: usize = 8 + BLOCK;
const SMALL: &[u8] = b"hello, volume";
/// The names of the directory that takes a tree of several nodes.
const NAMES: usize = 40;
/// The blocks of the file with holes, whose extents take a tree.
const SPARSE: usize = 10;
const LATE: &[u8] = b"only in the log";
/// The bytes that the change in the journal takes off [`LATE`].
const CUT: usize = 4;
const CUT_SIZE: u64 = (LATE.len() - CUT) as u64;
const SEALED_NAME: &[u8] = &[0xe1; 64];
const KEYED_SIZE: u64 = 2 * BLOCK as u64 - 5;

fn key(number: u8) -> [u8; FILE_KEY] {
    let mut key = [number; FILE_KEY];
    (key[0], key[1]) = (1, 0);
    key[2..8].fill(0);
    key
}

fn long_name(number: usize) -> String {
    format!("many/{number}{}", "-".repeat(200))
}

fn make(files: &mut Files<&mut Disk>, at: (Owner, &[u8]), kind: Kind, of: u8) -> Owner {
    let owner = files.next_owner().unwrap();
    files
        .create_with_key(at, kind, (owner, key(of)), 5)
        .unwrap();
    owner
}

/// What every recording holds.
fn fill(files: &mut Files<&mut Disk>) {
    files.create_with("small", SMALL, 1).unwrap();
    files.create_with("gone", SMALL, 1).unwrap();
    files
        .create_with("large", &vec![7; 5 * BLOCK + 3], 2)
        .unwrap();
    let sparse = files.create("sparse", Kind::File, 3).unwrap();
    for (at, part) in (0..).step_by(2 * BLOCK).zip(1..).take(SPARSE) {
        files.write(sparse, at, &[part], 3).unwrap();
    }
    files.create("many", Kind::Directory, 4).unwrap();
    for number in 0..NAMES {
        files.create(&long_name(number), Kind::File, 4).unwrap();
    }
    let keyed = make(files, (ROOT, b"keyed"), Kind::Directory, 1);
    let file = make(files, (keyed, SEALED_NAME), Kind::File, 2);
    files
        .write_encrypted(file, 1, &[[9; BLOCK]], KEYED_SIZE, 6)
        .unwrap();
    files.commit_blocks().unwrap();
}

/// What the last commits did, each in a block of the log.
fn change(files: &mut Files<&mut Disk>) {
    files.create_with("late", LATE, 7).unwrap();
    let (large, _) = files.lookup("large").unwrap();
    let middle = 2 * BLOCK as u64;
    files.write(large, middle, &[8; BLOCK], 9).unwrap();
    files.rename("small", "many/moved", 8).unwrap();
    files.remove("gone", 9).unwrap();
}

/// Reads back what [`fill`] and [`change`] did, and `cut` bytes less of `late`.
fn check(files: &mut Files<&mut Disk>, cut: usize) {
    let whole = |files: &mut Files<&mut Disk>, path: &str| {
        let (owner, inode) = files.lookup(path)?;
        let mut content = vec![0; usize::try_from(inode.size).unwrap()];
        files.read(owner, 0, &mut content)?;
        Ok::<_, Error>((inode.created, content))
    };
    assert_eq!(whole(files, "many/moved"), Ok((1, SMALL.to_vec())));
    assert_eq!(
        whole(files, "late"),
        Ok((7, LATE[..LATE.len() - cut].to_vec()))
    );
    for gone in ["small", "gone"] {
        assert_eq!(whole(files, gone), Err(Error::NotFound), "{gone}");
    }
    let mut large = vec![7; 5 * BLOCK + 3];
    large[2 * BLOCK..3 * BLOCK].fill(8);
    assert_eq!(whole(files, "large"), Ok((2, large)));
    let mut sparse = vec![0; (2 * SPARSE - 2) * BLOCK + 1];
    for (part, blocks) in (1..).zip(sparse.chunks_mut(2 * BLOCK)) {
        blocks[0] = part;
    }
    assert_eq!(whole(files, "sparse"), Ok((3, sparse)));
    for number in 0..NAMES {
        assert_eq!(whole(files, &long_name(number)), Ok((4, vec![])));
    }
    let (keyed, inode) = files.lookup("keyed").unwrap();
    assert_eq!((inode.kind, inode.key), (Kind::Directory, key(1)));
    let (file, inode) = files.lookup_in(keyed, SEALED_NAME).unwrap();
    assert_eq!((inode.size, inode.key), (KEYED_SIZE, key(2)));
    let blocks = files.read_encrypted(file, 0, 9);
    assert_eq!(blocks, Ok(vec![None, Some([9; BLOCK])]));
    let names =
        |files: &mut Files<&mut Disk>, owner| files.list(owner, 0, usize::MAX).unwrap().len();
    assert_eq!(names(files, ROOT), 5);
    assert_eq!(names(files, keyed), 1);
    assert_eq!(files.lost(), 0);
}

fn volume() -> Disk {
    let mut disk = Disk::default();
    let mut files = Files::new(create(&mut disk, MIN_BLOCKS));
    fill(&mut files);
    drop(files);
    disk.settle();
    disk
}

/// A volume whose last changes are only in its log.
fn with_a_log() -> Disk {
    let mut disk = volume();
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    files.create("first", Kind::File, 6).unwrap();
    files.remove("first", 6).unwrap();
    files.commit_blocks().unwrap();
    change(&mut files);
    assert_eq!(files.volume.log_len(), 4);
    drop(files);
    disk.settle();
    disk
}

/// A volume that lost power while its last block commit, of a change that no
/// log holds, went from its journal to its places.
fn with_a_journal() -> Disk {
    let logged = with_a_log();
    let cut = |left| {
        let mut disk = logged.clone();
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        let (late, _) = files.lookup("late").unwrap();
        files.volume.device().left = Some(left);
        files.resize(late, CUT_SIZE, 10).unwrap_or_default();
        drop(files);
        disk.lands = u64::MAX;
        disk.lose_power();
        disk.left = None;
        disk
    };
    let is_cut = |disk: &Disk| {
        let mut disk = disk.clone();
        let volume = Volume::mount(&mut disk, keys(), identity(MIN_BLOCKS));
        let found = volume.and_then(Files::mount);
        found
            .and_then(|mut files| files.lookup("late"))
            .is_ok_and(|(_, inode)| inode.size == CUT_SIZE)
    };
    let first = (0..200).find(|left| is_cut(&cut(*left))).unwrap();
    let disk = cut(first + 2);
    let mut without = disk.clone();
    without.blocks.insert(JOURNAL, [0; BLOCK]);
    assert!(is_cut(&disk) && !is_cut(&without));
    disk
}

fn encode(disk: &Disk) -> Vec<u8> {
    let records = disk.blocks.iter();
    records
        .flat_map(|(number, block)| number.to_le_bytes().into_iter().chain(*block))
        .collect()
}

fn decode(recording: &[u8]) -> Disk {
    let (records, []) = recording.as_chunks::<RECORD>() else {
        panic!("not a recording");
    };
    let blocks = records.iter().map(|record| {
        let number = long::<0, _>(record);
        (number, field::<8, BLOCK, _>(record))
    });
    let mut disk = Disk::default();
    disk.blocks.extend(blocks);
    disk
}

#[test]
#[ignore = "writes the recordings that the other test reads"]
fn record_the_volumes() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/v7/files/recorded");
    for (name, disk) in [("log", with_a_log()), ("journal", with_a_journal())] {
        let file = File::create_new(directory.join(format!("{name}.bin")));
        file.unwrap().write_all(&encode(&disk)).unwrap();
    }
}

#[test]
fn recorded_volumes_are_read_and_changed() {
    for (recording, cut) in [
        (&include_bytes!("recorded/log.bin")[..], 0),
        (include_bytes!("recorded/journal.bin"), CUT),
    ] {
        let mut disk = decode(recording);
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        check(&mut files, cut);
        check_whole(&mut files);
        files.create("new", Kind::File, 10).unwrap();
        files.commit_blocks().unwrap();
        files.remove("new", 11).unwrap();
        drop(files);
        disk.settle();
        let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
        check(&mut files, cut);
    }
}
