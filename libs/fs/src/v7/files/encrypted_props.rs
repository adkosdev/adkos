//! Files with a key of their own against a model, with the power cut in any
//! operation. Miri would take hours over them.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::super::extents::Owner;
use super::super::inode::{FILE_KEY, Kind};
use super::super::volume::tests::{Disk, mounted};
use super::super::{BLOCK, MAX_FILE, Refused};
use super::tree_props::{BLOCKS, check_whole, fresh};
use super::*;

const BYTES: u64 = BLOCK as u64;

/// The size of a file and its blocks.
#[derive(Debug, Clone, Default, PartialEq)]
struct Model {
    size: u64,
    blocks: Vec<Option<u8>>,
}

fn make(files: &mut Files<&mut Disk>, kind: Kind) -> Owner {
    let mut key = [3; FILE_KEY];
    key[2..8].fill(0);
    let owner = files.next_owner().unwrap();
    files
        .create_with_key((ROOT, b"keyed"), kind, (owner, key), 1)
        .unwrap();
    owner
}

fn read(files: &mut Files<&mut Disk>, owner: Owner) -> Model {
    let size = files.open(owner).unwrap().size;
    let mut blocks = Vec::new();
    while blocks.len() < number(size.div_ceil(BYTES)) {
        let first = blocks.len() as u64;
        let more = files.read_encrypted(owner, first, usize::MAX).unwrap();
        assert!(!more.is_empty());
        blocks.extend(more.into_iter().map(|block| {
            block.map(|block| {
                assert_eq!(block, [block[0]; BLOCK]);
                block[0]
            })
        }));
    }
    let past = files.read_encrypted(owner, blocks.len() as u64, 1);
    assert_eq!(past, Ok(vec![]));
    Model { size, blocks }
}

/// A write of `len` blocks with `value` from `first` on, and the size after it.
type Write = (u64, usize, u8, u64);

fn write() -> impl Strategy<Value = Write> {
    let size = prop_oneof![
        (0..80_u64).prop_map(|blocks| blocks * BYTES),
        0..80 * BYTES,
        (0..80_u64).prop_map(|blocks| blocks * BYTES + 1),
    ];
    let any_write = (0..70_u64, 0..12_usize, any::<u8>(), size);
    let cut = (any::<u8>(), 0..40 * BYTES).prop_map(|(value, size)| (size / BYTES, 1, value, size));
    prop_oneof![3 => any_write, 1 => cut]
}

fn number(count: u64) -> usize {
    usize::try_from(count).unwrap()
}

fn expected(model: &Model, (first, len, value, size): Write) -> Result<Model, Error> {
    let (first, end) = (number(first), number(first) + len);
    let cut = number(size / BYTES);
    let brings_the_cut = (first..end).contains(&cut);
    let has_the_cut = model.blocks.get(cut).copied().flatten().is_some();
    let cuts_a_block = size < model.size && size % BYTES != 0;
    if len > 0 && end as u64 > size.div_ceil(BYTES)
        || cuts_a_block && has_the_cut && !brings_the_cut
    {
        return Err(Error::WrongContent);
    }
    let mut blocks = model.blocks.clone();
    blocks.resize(number(size.div_ceil(BYTES)), None);
    for block in blocks.iter_mut().skip(first).take(len) {
        *block = Some(value);
    }
    Ok(Model { size, blocks })
}

proptest! {
    #[test]
    fn an_encrypted_file_keeps_whole_writes(
        writes in prop::collection::vec(write(), 1..24),
        left in prop::option::of(0..400_usize),
        lands in prop_oneof![Just(0), Just(u64::MAX), any::<u64>()],
        torn in prop_oneof![Just(0), Just(512), 0..BLOCK],
    ) {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, BLOCKS);
        let owner = make(&mut files, Kind::File);
        files.volume.device().left = left;
        let mut model = Model::default();
        let mut under_way = model.clone();
        for write in writes {
            let answer = expected(&model, write);
            under_way = answer.clone().unwrap_or_else(|_| model.clone());
            let (first, len, value, size) = write;
            let done = files.write_encrypted(owner, first, &vec![[value; BLOCK]; len], size, 2);
            if done == Err(Error::Device) {
                break;
            }
            prop_assert_eq!(done, answer.map(drop), "{:?}", write);
            model = under_way.clone();
            if left.is_none() {
                prop_assert_eq!(&read(&mut files, owner), &model);
            }
        }
        drop(files);
        (disk.lands, disk.torn) = (lands, torn);
        disk.lose_power();
        disk.left = None;
        let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
        check_whole(&mut files);
        let found = read(&mut files, owner);
        prop_assert!(found == model || found == under_way);
    }
}

#[test]
fn a_file_takes_only_the_content_of_its_kind() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let wrong = Err(Error::WrongContent);
    let keyed = make(&mut files, Kind::File);
    files
        .write_encrypted(keyed, 0, &[[1; BLOCK]; 2], 2 * BYTES, 1)
        .unwrap();
    assert_eq!(files.read(keyed, 0, &mut [0; 8]), Err(Error::WrongContent));
    assert_eq!(files.write(keyed, 0, &[1], 1), wrong);
    assert_eq!(files.replace(keyed, &[1], 1), wrong);
    assert_eq!(files.replace(keyed, &vec![1; 300 * BLOCK], 1), wrong);
    assert_eq!(files.replace(keyed, &[], 1), wrong);
    for size in [0, 5, 3 * BYTES] {
        assert_eq!(files.resize(keyed, size, 1), wrong, "{size}");
    }
    let clear = files.create("clear", Kind::File, 1).unwrap();
    assert_eq!(files.write_encrypted(clear, 0, &[], 1, 1), wrong);
    assert_eq!(files.read_encrypted(clear, 0, 1), Err(Error::WrongContent));
    let both = Model {
        size: 2 * BYTES,
        blocks: vec![Some(1); 2],
    };
    assert_eq!(read(&mut files, keyed), both);
}

#[test]
fn a_directory_has_no_encrypted_content() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let directory = make(&mut files, Kind::Directory);
    let refused = Error::IsDirectory;
    assert_eq!(files.read_encrypted(directory, 0, 1), Err(refused));
    assert_eq!(files.write_encrypted(directory, 0, &[], 0, 1), Err(refused));
}

#[test]
fn extreme_encrypted_content_past_its_limits_is_refused() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let owner = make(&mut files, Kind::File);
    let whole = vec![[1; BLOCK]; MAX_WRITTEN];
    let size = MAX_WRITTEN as u64 * BYTES;
    files.write_encrypted(owner, 0, &whole, size, 1).unwrap();
    let read = files.read_encrypted(owner, 0, usize::MAX).unwrap();
    assert_eq!(read, vec![Some([1; BLOCK]); MAX_READ]);
    assert_eq!(files.read_encrypted(owner, u64::MAX, 1), Ok(vec![]));
    let large = Err(Error::TooLarge);
    for len in [MAX_WRITTEN + 1, 10 * MAX_WRITTEN] {
        let more = vec![[1; BLOCK]; len];
        let written = files.write_encrypted(owner, 0, &more, 10 * size, 1);
        assert_eq!(written, large, "{len}");
    }
    for size in [MAX_FILE + 1, u64::MAX] {
        assert_eq!(files.write_encrypted(owner, 0, &[], size, 1), large);
    }
    let last = MAX_FILE / BYTES;
    for (first, refused) in [(last, Error::WrongContent), (u64::MAX, Error::TooLarge)] {
        let past = files.write_encrypted(owner, first, &[[1; BLOCK]], MAX_FILE, 1);
        assert_eq!(past, Err(refused), "{first}");
    }
    files
        .write_encrypted(owner, last - 1, &[[2; BLOCK]], MAX_FILE, 1)
        .unwrap();
    assert_eq!(
        files.read_encrypted(owner, last - 2, 9),
        Ok(vec![None, Some([2; BLOCK])])
    );
}

#[test]
fn a_cut_inside_a_block_works_in_a_full_volume() {
    for blocks in [1, 8] {
        let mut disk = Disk::default();
        let mut files = fresh(&mut disk, BLOCKS);
        let owner = make(&mut files, Kind::File);
        let whole = vec![[1; BLOCK]; blocks];
        let size = blocks as u64 * BYTES;
        files.write_encrypted(owner, 0, &whole, size, 1).unwrap();
        let rest = files.create("rest", Kind::File, 1).unwrap();
        let mut at = 0;
        while files.write(rest, at, &[1; BLOCK], 1).is_ok() {
            at += BYTES;
        }
        let same = files.write_encrypted(owner, 0, &[[2; BLOCK]], size, 1);
        assert_eq!(same, Err(Error::Full));
        let cut = files.write_encrypted(owner, 0, &[[2; BLOCK]], 5, 1);
        assert_eq!(cut, Ok(()), "{blocks}");
        let mut files = Files::mount(mounted(&mut disk, BLOCKS)).unwrap();
        let left = Model {
            size: 5,
            blocks: vec![Some(2)],
        };
        assert_eq!(read(&mut files, owner), left);
        check_whole(&mut files);
    }
}

#[test]
fn an_encrypted_file_with_blocks_past_its_size_does_not_grow() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let owner = make(&mut files, Kind::File);
    let whole = [[1; BLOCK]; 4];
    files
        .write_encrypted(owner, 0, &whole, 4 * BYTES, 1)
        .unwrap();
    let mut inode = files.open(owner).unwrap();
    inode.size = BYTES;
    files.store(owner.inode, &inode).unwrap();
    files.commit_blocks().unwrap();
    assert_eq!(
        files.write_encrypted(owner, 0, &[], 4 * BYTES, 1),
        Err(Error::Refused(Refused::Corrupt))
    );
    let same = files.write_encrypted(owner, 0, &[[2; BLOCK]], BYTES, 1);
    assert_eq!(same, Ok(()));
    let grown = files.write_encrypted(owner, 0, &[], 4 * BYTES, 1);
    assert_eq!(grown, Err(Error::Refused(Refused::Corrupt)));
}

#[test]
fn the_encrypted_target_of_a_guest_link_is_read_and_not_written() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let owner = make(&mut files, Kind::File);
    files
        .write_encrypted(owner, 0, &[[1; BLOCK]], 9, 1)
        .unwrap();
    let mut inode = files.open(owner).unwrap();
    inode.kind = Kind::GuestLink;
    files.store(owner.inode, &inode).unwrap();
    files.commit_blocks().unwrap();
    let written = files.write_encrypted(owner, 0, &[[2; BLOCK]], 9, 1);
    assert_eq!(written, Err(Error::ReadOnly));
    let target = Model {
        size: 9,
        blocks: vec![Some(1)],
    };
    assert_eq!(read(&mut files, owner), target);
}
