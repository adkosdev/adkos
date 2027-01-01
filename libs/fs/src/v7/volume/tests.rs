//! Volumes on a disk in memory. A volume takes minutes to make under Miri, which
//! runs the tests of its parts instead.
#![cfg(not(miri))]
#![expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "small numbers of a test volume"
)]

extern crate std;

use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

use adkos_crypto::{Secret, Xts, blake2b_keyed};

use super::super::groups::{ARITY, GROUP, JOURNAL, MIN_BLOCKS};
use super::super::journal::Descriptor;
use super::super::log::LOG_BYTES;
use super::super::{Reserved, TAG};
use super::*;

/// The first block of a new volume that nothing uses.
pub(super) const FREE: u64 = 136 + 145 + 1;

/// A disk that keeps the writes since the last flush apart, and loses power
/// or refuses after `left` writes and flushes. When power goes, each of those
/// writes lands or not as the bits of `lands` say, and the one under way
/// lands its first `torn` bytes. A disk that `forgets`
/// ends those writes the same way when it refuses a flush, and then works again
/// without the lost ones.
#[derive(Clone, Default)]
pub(in crate::v7) struct Disk {
    pub blocks: BTreeMap<u64, Block>,
    unsafe_writes: Vec<(u64, Block)>,
    pub left: Option<usize>,
    pub lands: u64,
    pub torn: usize,
    pub forgets: bool,
    pub refuses_reads: bool,
    /// Which of the reads, from 1 on, is refused.
    pub refused_read: Option<usize>,
    pub operations: usize,
    pub reads: usize,
    pub flushes: usize,
    pub discarded: Vec<(u64, u64)>,
}

impl Disk {
    pub fn lose_power(&mut self) {
        for (index, (number, block)) in self.unsafe_writes.drain(..).enumerate() {
            if self.lands.rotate_right(index as u32) & 1 == 1 {
                self.blocks.insert(number, block);
            }
        }
    }

    /// How many writes no flush has made safe.
    pub fn pending(&self) -> usize {
        self.unsafe_writes.len()
    }

    /// Makes every write safe, the last of a commit included.
    pub fn settle(&mut self) {
        self.blocks.extend(self.unsafe_writes.drain(..));
    }

    /// Whether the disk still works for one more write or flush.
    fn works(&mut self) -> bool {
        self.operations += 1;
        match &mut self.left {
            Some(0) => false,
            Some(left) => {
                *left -= 1;
                true
            }
            None => true,
        }
    }

    fn seen(&self, number: u64) -> Block {
        let new = self.unsafe_writes.iter().rev();
        let mut new = new.filter(|(at, _)| *at == number);
        let old = || self.blocks.get(&number).copied();
        new.next()
            .map(|(_, block)| *block)
            .or_else(old)
            .unwrap_or([0x5a; BLOCK])
    }
}

impl Device for &mut Disk {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        for (number, block) in (first..).zip(blocks) {
            *block = self.seen(number);
        }
        self.reads += 1;
        !self.refuses_reads && self.refused_read != Some(self.reads)
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        for (number, block) in (first..).zip(blocks) {
            let had_failed = self.left == Some(0);
            if !self.works() {
                if !had_failed || self.torn != 0 {
                    let mut torn = self.seen(number);
                    torn[..self.torn].copy_from_slice(&block[..self.torn]);
                    self.unsafe_writes.push((number, torn));
                    self.torn = 0;
                }
                return false;
            }
            self.unsafe_writes.push((number, *block));
        }
        true
    }

    fn flush(&mut self) -> bool {
        if !self.works() {
            if self.forgets {
                self.lose_power();
                self.left = None;
            }
            return false;
        }
        self.flushes += 1;
        self.blocks.extend(self.unsafe_writes.drain(..));
        true
    }

    fn discard(&mut self, first: u64, len: u64) {
        self.discarded.push((first, len));
        let end = first + len;
        self.unsafe_writes
            .retain(|(at, _)| !(first..end).contains(at));
        for block in first..end {
            self.blocks.remove(&block);
        }
    }
}

/// Bytes that are all different, from `first` on, so that none takes the place
/// of another unnoticed.
fn counting<const N: usize>(first: u8) -> [u8; N] {
    core::array::from_fn(|at| first + at as u8)
}

pub(in crate::v7) fn keys() -> Keys {
    Keys {
        data: Xts::new(&core::array::from_fn(|at| at as u8)),
        tag: Secret::new(counting(1)),
        superblock: Secret::new(counting(2)),
        digest: Secret::new(counting(3)),
        log: Secret::new(counting(4)),
    }
}

pub(in crate::v7) fn identity(available: u64) -> Identity {
    Identity {
        suite: 1,
        volume: counting(9),
        available,
    }
}

pub(super) const NEW: New = New {
    name_key: *b"0123456789abcdef",
    epoch: 5,
    header_generation: 6,
    created: 7,
};

pub(in crate::v7) fn create(disk: &mut Disk, available: u64) -> Volume<&mut Disk> {
    Volume::create(disk, keys(), identity(available), &NEW)
        .ok()
        .unwrap()
}

pub(in crate::v7) fn mounted(disk: &mut Disk, blocks: u64) -> Volume<&mut Disk> {
    Volume::mount(disk, keys(), identity(blocks)).ok().unwrap()
}

pub(super) fn mount(disk: &mut Disk) -> Result<Volume<&mut Disk>, Error> {
    Volume::mount(disk, keys(), identity(MIN_BLOCKS))
}

pub(super) fn content<D: Device>(volume: &mut Volume<D>, block: u64) -> Result<Block, Error> {
    let mut content = [0xee; BLOCK];
    volume.read(block, &mut content).map(|()| content)
}

/// What fills the whole of `block`.
pub(super) fn filled<D: Device>(volume: &mut Volume<D>, block: u64) -> Result<u8, Error> {
    let content = content(volume, block)?;
    assert!(content.iter().all(|byte| *byte == content[0]));
    Ok(content[0])
}

/// Block `number` as it is on `disk`, decrypted.
fn opened(disk: &Disk, number: u64) -> Block {
    let mut block = disk.blocks[&number];
    keys().data.decrypt(number, &mut block);
    block
}

fn tag(key: u8, parts: &[&[u8]]) -> [u8; TAG] {
    let mut tag = [0; TAG];
    blake2b_keyed(&mut tag, &counting::<32>(key), parts);
    tag
}

#[test]
fn a_new_volume_is_on_the_disk_as_the_document_says() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS + 5);
    assert_eq!(volume.superblock().unwrap().generation, 1);
    drop(volume);
    disk.lose_power();
    let written = [
        0,
        2,
        3,
        129,
        135,
        136,
        137,
        138,
        139,
        140,
        141,
        142,
        FREE - 1,
    ];
    assert_eq!(disk.blocks.keys().copied().collect::<Vec<_>>(), written);

    let superblock = Superblock::decode(&opened(&disk, 0), &counting(2)).unwrap();
    assert_eq!(superblock.space.blocks(), MIN_BLOCKS + 5);
    let expected = (
        superblock.epoch,
        superblock.header_generation,
        superblock.first_free,
    );
    assert_eq!((expected, superblock.name_key), ((5, 6, 2), NEW.name_key));

    let tag_of = |number: u64| tag(1, &[&number.to_le_bytes(), &disk.blocks[&number]]);
    let (leaf, top) = (opened(&disk, 2), opened(&disk, 129));
    assert_eq!(superblock.root, tag_of(129));
    assert_eq!(top[..TAG], [0; TAG]);
    assert_eq!(top[TAG..3 * TAG], [tag_of(2), tag_of(3)].concat());
    assert_eq!(leaf[7 * TAG..8 * TAG], tag_of(135));
    assert_eq!(leaf[8 * TAG..], [0; BLOCK - 8 * TAG]);
    let bitmap = opened(&disk, 135);
    assert_eq!(bitmap[..35], [0xff; 35]);
    assert_eq!((bitmap[35], bitmap[36], bitmap[128]), (0b11, 0, 0xe0));
    assert_eq!(bitmap[129..2048], [0xff; 1919]);
    assert_eq!(bitmap[2048..], [0; 2048]);
}

#[test]
fn the_digest_is_over_every_other_block_of_the_commit() {
    let mut disk = Disk::default();
    drop(create(&mut disk, MIN_BLOCKS));
    disk.lose_power();
    let superblock = Superblock::decode(&opened(&disk, 0), &counting(2)).unwrap();
    let homes = [1_u64, 2, 3, 129, 135, FREE - 1];
    let homes: Vec<u64> = homes
        .into_iter()
        .filter(|at| disk.blocks.contains_key(at))
        .collect();
    let numbers: Vec<[u8; 8]> = homes.iter().map(|at| at.to_le_bytes()).collect();
    let mut parts: Vec<&[u8]> = Vec::new();
    for (home, number) in homes.iter().zip(&numbers) {
        parts.extend([&number[..], &disk.blocks[home][..]]);
    }
    assert_eq!(superblock.digest, tag(3, &parts));
}

#[test]
fn a_new_volume_has_an_empty_root_and_a_list_of_free_inodes() {
    let mut disk = Disk::default();
    drop(create(&mut disk, MIN_BLOCKS));
    let mut volume = mount(&mut disk).ok().unwrap();
    let space = volume.superblock().unwrap().space;
    let raw = content(&mut volume, FREE - 1).unwrap();
    let inodes: Vec<Inode> = raw
        .as_chunks::<INODE>()
        .0
        .iter()
        .map(|raw| Inode::decode(raw, space, Flags::default()).unwrap())
        .collect();
    let root = Inode {
        kind: Kind::Directory,
        generation: 1,
        created: 7,
        content_changed: 7,
        inode_changed: 7,
        ..Inode::default()
    };
    assert_eq!(inodes[1], root);
    let inode_file = volume.superblock().unwrap().inode_file;
    let first = Extent {
        physical: FREE - 1,
        len: 1,
        ..Extent::default()
    };
    let expected = Inode {
        kind: Kind::File,
        generation: 0,
        size: 4096,
        extents: [Some(first), None],
        ..root
    };
    assert_eq!(inode_file, expected);
    let next: Vec<u64> = inodes.iter().map(|inode| inode.next).collect();
    assert_eq!(next, [0, 0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0]);
}

#[test]
fn a_volume_that_is_not_the_one_of_its_header_is_refused() {
    let mut disk = Disk::default();
    drop(create(&mut disk, MIN_BLOCKS));
    let right = identity(MIN_BLOCKS);
    for (identity, mounts) in [
        (right, true),
        (identity(MIN_BLOCKS + 5000), true),
        (identity(MIN_BLOCKS - 1), false),
        (Identity { suite: 2, ..right }, false),
        (
            Identity {
                volume: [8; 32],
                ..right
            },
            false,
        ),
    ] {
        let mounted = Volume::mount(&mut disk, keys(), identity);
        assert_eq!(mounted.err(), (!mounts).then_some(CORRUPT));
    }
    let mut empty = Disk::default();
    assert_eq!(mount(&mut empty).err(), Some(CORRUPT));
    empty.refuses_reads = true;
    assert_eq!(mount(&mut empty).err(), Some(Error::Device));
    let small = Volume::create(&mut empty, keys(), identity(MIN_BLOCKS - 1), &NEW);
    assert_eq!(small.err(), Some(Error::TooLarge));
}

#[test]
fn changes_are_kept_only_once_committed() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    volume.put(FREE, &[1; BLOCK]).unwrap();
    volume.write(FREE + 1, &[[2; BLOCK], [3; BLOCK]]).unwrap();
    volume.superblock_mut().unwrap().epoch = 50;
    let read =
        |volume: &mut Volume<&mut Disk>| [0, 1, 2].map(|at| filled(volume, FREE + at).unwrap());
    let read_at_once = |volume: &mut Volume<&mut Disk>| {
        let mut contents = [[0xee; BLOCK]; 3];
        volume.read_run(FREE, &mut contents).unwrap();
        contents.map(|content| content[BLOCK - 1])
    };
    assert_eq!(read(&mut volume), [1, 2, 3]);
    assert_eq!(read_at_once(&mut volume), [1, 2, 3]);
    volume.abort();
    assert_eq!(
        (read(&mut volume), volume.superblock().unwrap().epoch),
        ([0, 0, 0], 5)
    );

    volume.put(FREE, &[1; BLOCK]).unwrap();
    volume.write(FREE + 1, &[[2; BLOCK], [3; BLOCK]]).unwrap();
    volume.superblock_mut().unwrap().epoch = 50;
    volume.commit().unwrap();
    assert_eq!(volume.superblock().unwrap().generation, 2);
    volume.free(FREE + 1).unwrap();
    assert_eq!(read(&mut volume), [1, 0, 3]);
    assert_eq!(read_at_once(&mut volume), [1, 0, 3]);
    drop(volume);
    let mut volume = mount(&mut disk).ok().unwrap();
    assert_eq!(
        (read(&mut volume), volume.superblock().unwrap().epoch),
        ([1, 2, 3], 50)
    );
    volume.free(FREE + 1).unwrap();
    volume.commit().unwrap();
    drop(volume);
    assert_eq!(read(&mut mount(&mut disk).ok().unwrap()), [1, 0, 3]);
}

#[test]
fn a_block_in_use_is_never_written_in_place() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    volume.write(FREE, &[[2; BLOCK]]).unwrap();
    volume.write(FREE, &[[3; BLOCK]]).unwrap();
    volume.commit().unwrap();
    let refused = Err(CORRUPT);
    assert_eq!(volume.write(FREE, &[[4; BLOCK]]), refused);
    assert_eq!(volume.write(FREE - 1, &[[4; BLOCK]; 2]), refused);
    volume.free(FREE).unwrap();
    assert_eq!(volume.write(FREE, &[[4; BLOCK]]), refused);
    volume.commit().unwrap();
    volume.write(FREE, &[[4; BLOCK]]).unwrap();
    volume.commit().unwrap();
    assert_eq!(filled(&mut volume, FREE), Ok(4));
}

#[test]
fn only_data_and_bitmaps_are_reached_by_number() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    for block in [0, 1, 129, 134, 136, 280, MIN_BLOCKS, GROUP + 135, u64::MAX] {
        assert_eq!(content(&mut volume, block), Err(CORRUPT), "{block}");
        assert_eq!(volume.put(block, &[1; BLOCK]), Err(CORRUPT), "{block}");
        assert_eq!(volume.write(block, &[[1; BLOCK]]), Err(CORRUPT), "{block}");
        assert_eq!(volume.free(block), Err(CORRUPT), "{block}");
    }
    assert_eq!(volume.free(135), Err(CORRUPT));
    assert_eq!(volume.write(135, &[[1; BLOCK]]), Err(CORRUPT));
}

#[test]
fn a_group_never_used_has_its_first_bitmap() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, 2 * GROUP);
    let other = content(&mut volume, GROUP + 135).unwrap();
    assert_eq!(other[..18], [[0xff; 17], [0; 17]].concat()[..18]);
    assert!(other[17..].iter().all(|byte| *byte == 0));
    volume.put(GROUP + 135, &[7; BLOCK]).unwrap();
    volume.commit().unwrap();
    assert_eq!(filled(&mut volume, GROUP + 135), Ok(7));
}

#[test]
fn a_block_changed_moved_or_put_back_is_refused() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    volume.write(FREE, &[[1; BLOCK], [2; BLOCK]]).unwrap();
    volume.commit().unwrap();
    drop(volume);
    disk.settle();
    let before = disk.clone();
    let mut volume = mount(&mut disk).ok().unwrap();
    volume.put(FREE, &[3; BLOCK]).unwrap();
    volume.commit().unwrap();
    drop(volume);
    disk.settle();

    let read = |disk: &Disk, block: u64| {
        let mut disk = disk.clone();
        let mut volume = mount(&mut disk).ok().unwrap();
        filled(&mut volume, block)
    };
    assert_eq!(read(&disk, FREE), Ok(3));
    let mut old = disk.clone();
    old.blocks.insert(FREE, before.blocks[&FREE]);
    assert_eq!(read(&old, FREE), Err(CORRUPT));
    for node in [3, 129] {
        let mut old = disk.clone();
        old.blocks.insert(node, before.blocks[&node]);
        assert_eq!(read(&old, FREE), Err(CORRUPT), "{node}");
        assert_eq!(read(&old, FREE + 1), Err(CORRUPT), "{node}");
    }
    let mut moved = disk.clone();
    moved.blocks.insert(FREE, disk.blocks[&(FREE + 1)]);
    assert_eq!(read(&moved, FREE), Err(CORRUPT));
    let mut changed = disk.clone();
    changed.blocks.get_mut(&FREE).unwrap()[4095] ^= 1;
    assert_eq!(read(&changed, FREE), Err(CORRUPT));
    assert_eq!(read(&changed, FREE + 1), Ok(2));
}

#[test]
fn a_tree_node_is_read_from_the_disk_once() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, 3 * GROUP);
    let blocks = [GROUP, 2 * GROUP].map(|group| [group + 1280, group + 1280 + 64 * 128]);
    let blocks = blocks.as_flattened();
    for block in blocks {
        volume.put(*block, &[1; BLOCK]).unwrap();
    }
    volume.commit().unwrap();
    drop(volume);
    let mut volume = Volume::mount(&mut disk, keys(), identity(3 * GROUP))
        .ok()
        .unwrap();
    let mut read_all = || {
        volume.device.reads = 0;
        for block in blocks {
            assert_eq!(filled(&mut volume, *block), Ok(1));
        }
        volume.device.reads
    };
    assert_eq!((read_all(), read_all()), (4 + 4 + 2 + 1, 4));
}

#[test]
fn a_block_freed_reads_as_zeros_whatever_the_disk_has() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    assert_eq!(filled(&mut volume, FREE), Ok(0));
    volume.write(FREE, &[[1; BLOCK]]).unwrap();
    volume.commit().unwrap();
    volume.free(FREE).unwrap();
    volume.commit().unwrap();
    assert_eq!(filled(&mut volume, FREE), Ok(0));
}

#[test]
fn extreme_a_commit_past_max_slots_is_refused_and_the_rest_goes_on() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, 5 * GROUP);
    let first = volume.superblock().unwrap().space.journal().blocks().end + 1;
    let slots = u64::from(groups::MAX_SLOTS);
    let mut taken = 0;
    for at in 0..slots * 10 {
        match volume.put(first + at, &[1; BLOCK]) {
            Ok(()) => taken += 1,
            Err(error) => assert_eq!(error, Error::TooLarge, "{at}"),
        }
    }
    let nodes = (first..first + taken)
        .flat_map(|block| (0..3).map(move |level| tree_node(level, block)))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(1 + taken + nodes.len() as u64, slots);
    assert_eq!(volume.free(first + 4000), Err(Error::TooLarge));
    volume.put(first, &[2; BLOCK]).unwrap();
    volume.commit().unwrap();
    assert_eq!(filled(&mut volume, first), Ok(2));
    assert_eq!(filled(&mut volume, first + taken - 1), Ok(1));
    assert_eq!(filled(&mut volume, first + taken), Ok(0));
    assert_eq!(volume.put(u64::MAX, &[1; BLOCK]), Err(CORRUPT));
    volume.put(first + taken, &[3; BLOCK]).unwrap();
    volume.commit().unwrap();
}

/// Writes `superblock` on `disk` as whoever has the keys can.
fn forge(disk: &mut Disk, superblock: &Superblock) {
    let mut raw = opened(disk, 0);
    superblock.encode(&mut raw, &counting(2));
    keys().data.encrypt(0, &mut raw);
    disk.blocks.insert(0, raw);
}

/// A disk whose last commit is in the journal and not yet home, and the disk
/// without it.
fn cut_before_the_homes() -> (Disk, Disk) {
    let mut disk = Disk::default();
    drop(create(&mut disk, MIN_BLOCKS));
    disk.settle();
    let before = disk.clone();
    let mut volume = mount(&mut disk).ok().unwrap();
    volume.put(FREE, &[1; BLOCK]).unwrap();
    volume.device.left = Some(6 + 1);
    volume.device.operations = 0;
    assert_eq!(volume.commit(), Err(Error::Device));
    drop(volume);
    disk.left = None;
    disk.lose_power();
    (disk, before)
}

/// What a genuine transaction in the journal says.
struct Forged {
    generation: u64,
    numbers: Vec<u64>,
    superblock: Superblock,
}

/// The transaction in the journal of `disk`.
fn journaled(disk: &Disk) -> Forged {
    let descriptor = Descriptor::decode(&opened(disk, JOURNAL), Reserved::Zero).unwrap();
    let mut first = disk.blocks[&137];
    keys().data.decrypt(0, &mut first);
    Forged {
        generation: descriptor.generation,
        numbers: descriptor.numbers,
        superblock: Superblock::decode(&first, &counting(2)).unwrap(),
    }
}

/// Puts `forged` in the journal of a copy of `disk`, over the blocks its slots
/// have, as whoever has the keys can.
fn forge_journal(disk: &Disk, mut forged: Forged) -> Disk {
    let mut disk = disk.clone();
    let numbers: Vec<[u8; 8]> = forged.numbers.iter().map(|at| at.to_le_bytes()).collect();
    let slots: Vec<Block> = (137..)
        .take(numbers.len())
        .map(|at| disk.seen(at))
        .collect();
    let others = numbers.iter().zip(&slots).skip(1);
    let parts: Vec<&[u8]> = others
        .flat_map(|(at, block)| [&at[..], &block[..]])
        .collect();
    forged.superblock.digest = tag(3, &parts);
    let mut first = [0; BLOCK];
    forged.superblock.encode(&mut first, &counting(2));
    keys().data.encrypt(0, &mut first);
    let descriptor = Descriptor {
        generation: forged.generation,
        numbers: forged.numbers,
    };
    let mut raw = *descriptor.encode().unwrap();
    keys().data.encrypt(JOURNAL, &mut raw);
    disk.blocks.extend([(137, first), (JOURNAL, raw)]);
    disk
}

#[test]
fn mounting_writes_nothing_and_the_first_change_finishes_a_commit() {
    let (mut disk, _) = cut_before_the_homes();
    disk.operations = 0;
    let before = disk.blocks.clone();
    let mut volume = mount(&mut disk).ok().unwrap();
    assert_eq!(filled(&mut volume, FREE), Ok(1));
    assert_eq!(volume.superblock().unwrap().generation, 2);
    assert_eq!(volume.device.operations, 0);
    volume.put(FREE + 1, &[2; BLOCK]).unwrap();
    assert_ne!(volume.device.operations, 0);
    assert!(!before.contains_key(&FREE) && volume.device.blocks.contains_key(&FREE));
    volume.commit().unwrap();
    assert_eq!(filled(&mut volume, FREE), Ok(1));
}

#[test]
fn a_volume_that_may_only_be_read_is_not_written() {
    let (disk, _) = cut_before_the_homes();
    let mut forged = journaled(&disk);
    forged.superblock.flags.ro_compat = 1;
    let mut disk = forge_journal(&disk, forged);
    disk.operations = 0;
    let mut volume = mount(&mut disk).ok().unwrap();
    assert_eq!(filled(&mut volume, FREE), Ok(1));
    assert_eq!(volume.put(FREE, &[2; BLOCK]), Err(Error::ReadOnly));
    assert_eq!(volume.free(FREE), Err(Error::ReadOnly));
    assert_eq!(volume.superblock_mut().err(), Some(Error::ReadOnly));
    assert_eq!(volume.commit(), Err(Error::ReadOnly));
    assert_eq!(volume.device.operations, 0);
}

#[test]
fn a_feature_unknown_at_home_or_in_a_whole_commit_refuses_the_mount() {
    let unsupported = Some(Error::Refused(Refused::Unsupported));
    let (disk, before) = cut_before_the_homes();
    let mut superblock = Superblock::decode(&opened(&before, 0), &counting(2)).unwrap();
    superblock.flags.incompat = 1 << 40;
    let mut home = before;
    forge(&mut home, &superblock);
    assert_eq!(mount(&mut home).err(), unsupported);

    let mut forged = journaled(&disk);
    forged.superblock.flags.incompat = 1;
    let mut journal = forge_journal(&disk, forged);
    assert_eq!(mount(&mut journal.clone()).err(), unsupported);
    journal.blocks.get_mut(&139).unwrap()[0] ^= 1;
    assert_eq!(found(&journal), Ok(0));
}

#[test]
fn what_a_newer_release_put_in_reserved_bytes_stays() {
    let mut disk = Disk::default();
    drop(create(&mut disk, MIN_BLOCKS));
    disk.settle();
    let mut superblock = Superblock::decode(&opened(&disk, 0), &counting(2)).unwrap();
    superblock.flags.compat = 1;
    let mut raw = opened(&disk, 0);
    raw[600] = 77;
    superblock.encode(&mut raw, &counting(2));
    keys().data.encrypt(0, &mut raw);
    disk.blocks.insert(0, raw);
    let mut volume = mount(&mut disk).ok().unwrap();
    volume.put(FREE, &[1; BLOCK]).unwrap();
    volume.commit().unwrap();
    drop(volume);
    assert_eq!(opened(&disk, 0)[600], 77);
}

type Change = fn(&mut Superblock);

#[test]
fn a_superblock_that_would_not_mount_again_is_not_committed() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    volume.identity.available = 2 * GROUP;
    let bigger = Space::new(2 * GROUP, Journal::for_volume(MIN_BLOCKS)).unwrap();
    let changes: [(Change, Error); 6] = [
        (|superblock| superblock.first_free = 16, CORRUPT),
        (|superblock| superblock.suite = 2, CORRUPT),
        (|superblock| superblock.volume = [1; 32], CORRUPT),
        (|superblock| superblock.name_key = [1; 16], CORRUPT),
        (|superblock| superblock.first_unfinished = 16, CORRUPT),
        (
            |superblock| superblock.flags.incompat = 1,
            Error::Refused(Refused::Unsupported),
        ),
    ];
    let before = volume.device.operations;
    for (change, error) in changes {
        change(volume.superblock_mut().unwrap());
        assert_eq!(volume.commit(), Err(error));
    }
    volume.superblock_mut().unwrap().space = bigger;
    assert_eq!(volume.commit(), Err(CORRUPT));
    assert_eq!(volume.device.operations, before);
    volume.superblock_mut().unwrap().first_free = 3;
    volume.commit().unwrap();
    assert_eq!(volume.superblock().unwrap().first_free, 3);
}

#[test]
fn a_change_of_the_superblock_after_a_failed_commit_is_kept() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    volume.superblock_mut().unwrap().first_free = 3;
    volume.device.left = Some(5);
    assert_eq!(volume.commit(), Err(Error::Device));
    volume.device.left = None;
    assert_eq!(volume.superblock().unwrap().first_free, 3);
    volume.superblock_mut().unwrap().epoch = 99;
    volume.commit().unwrap();
    assert_eq!(volume.superblock().unwrap().epoch, 99);
}

#[test]
fn a_write_refused_for_lack_of_room_takes_none() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, 2 * GROUP);
    let first = volume.superblock().unwrap().space.journal().blocks().end + 1;
    let mut last = first;
    while volume.logged.slots(&volume.pending) < groups::MAX_SLOTS as usize - 4 {
        volume.put(last, &[1; BLOCK]).unwrap();
        last += 1;
    }
    let leaf = |at: u64| GROUP + 128 * at;
    let many = vec![[2; BLOCK]; 4 * 128];
    assert_eq!(volume.write(leaf(2), &many), Err(Error::TooLarge));
    volume.put(leaf(2), &[3; BLOCK]).unwrap();
    volume.commit().unwrap();
    assert_eq!(filled(&mut volume, leaf(2)), Ok(3));
}

/// What mounting `disk` finds in the block that [`cut_before_the_homes`]
/// changes.
fn found(disk: &Disk) -> Result<u8, Error> {
    let mut disk = disk.clone();
    filled(&mut mount(&mut disk)?, FREE)
}

#[test]
fn a_transaction_that_breaks_a_rule_is_left_out() {
    let (disk, before) = cut_before_the_homes();
    assert_eq!(found(&before), Ok(0));
    assert_eq!(found(&disk), Ok(1));
    for number in 136..141 {
        let mut changed = disk.clone();
        changed.blocks.get_mut(&number).unwrap()[100] ^= 1;
        assert_eq!(found(&changed), Ok(0), "{number}");
    }
    let right = journaled(&disk);
    assert_eq!(
        (right.generation, &right.numbers[..]),
        (2, &[0, 3, 129, FREE][..])
    );
    assert_eq!(found(&forge_journal(&disk, right)), Ok(1));
    let slots = u64::from(groups::MIN_SLOTS);
    let too_many: Vec<u64> = [0, 3, 129]
        .into_iter()
        .chain(FREE..FREE + slots - 2)
        .collect();
    assert_eq!(too_many.len() as u64, slots + 1);
    let most = too_many[..too_many.len() - 1].to_vec();
    for (generation, numbers, expected) in [
        (1, vec![0, 3, 129, FREE], Ok(0)),
        (3, vec![0, 3, 129, FREE], Ok(0)),
        (2, vec![0, 3, 129, JOURNAL, FREE], Ok(0)),
        (2, vec![0, 3, 129, 200, FREE], Ok(0)),
        (2, vec![0, 3, 129, FREE, MIN_BLOCKS], Ok(0)),
        (2, vec![0, 3, 129, FREE, MIN_BLOCKS - 1], Ok(1)),
        (2, vec![0, 3, 129, FREE, u64::MAX], Ok(0)),
        (2, vec![3, 129, FREE], Ok(0)),
        (2, vec![], Ok(0)),
        (2, most, Ok(1)),
        (2, too_many, Ok(0)),
    ] {
        let mut forged = journaled(&disk);
        (forged.generation, forged.numbers) = (generation, numbers);
        let name = std::format!("{generation} {:?}", forged.numbers);
        assert_eq!(found(&forge_journal(&disk, forged)), expected, "{name}");
    }
    let mut raw = opened(&disk, 136);
    raw[24] = 1;
    keys().data.encrypt(JOURNAL, &mut raw);
    let mut changed = disk;
    changed.blocks.insert(JOURNAL, raw);
    assert_eq!(found(&changed), Ok(0));
}

#[test]
fn a_transaction_is_replayed_once_its_time_has_come_or_block_0_is_lost() {
    let (disk, before) = cut_before_the_homes();
    let mut superblock = Superblock::decode(&opened(&before, 0), &counting(2)).unwrap();
    for (generation, replayed) in [(0, false), (1, true), (2, true), (3, false)] {
        superblock.generation = generation;
        let mut other = disk.clone();
        forge(&mut other, &superblock);
        let expected = u8::from(replayed);
        assert_eq!(found(&other), Ok(expected), "{generation}");
    }
    let mut lost = disk.clone();
    lost.blocks.insert(0, [0; BLOCK]);
    assert_eq!(found(&lost), Ok(1));
    let mut both = before;
    both.blocks.insert(0, [0; BLOCK]);
    assert_eq!(found(&both), Err(CORRUPT));
}

#[test]
fn a_disk_that_refuses_a_commit_leaves_a_volume_that_goes_on() {
    let mut disk = Disk::default();
    drop(create(&mut disk, MIN_BLOCKS));
    disk.lose_power();
    for left in 0.. {
        let mut disk = disk.clone();
        let mut volume = mount(&mut disk).ok().unwrap();
        volume.write(FREE + 1, &[[2; BLOCK]]).unwrap();
        volume.put(FREE, &[1; BLOCK]).unwrap();
        volume.device.left = Some(left);
        if volume.commit() == Ok(()) {
            assert_eq!(left, 13);
            break;
        }
        let read = [FREE, FREE + 1].map(|at| filled(&mut volume, at).unwrap());
        assert!(read == [0, 0] || read == [1, 2], "{left} {read:?}");
        let refused = volume.put(FREE + 2, &[3; BLOCK]);
        assert!(refused.is_ok() || refused == Err(Error::Device));
        volume.device.left = None;
        volume.put(FREE + 2, &[3; BLOCK]).unwrap();
        volume.commit().unwrap();
        let after = [FREE, FREE + 1].map(|at| filled(&mut volume, at).unwrap());
        assert_eq!(after, read, "{left}");
        drop(volume);
        disk.lose_power();
        let mut volume = mount(&mut disk).ok().unwrap();
        let after = [0, 1, 2].map(|at| filled(&mut volume, FREE + at).unwrap());
        assert_eq!(after, [read[0], read[1], 3], "{left}");
    }
}

#[test]
fn a_block_half_written_over_another_is_never_committed() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    volume.write(FREE, &[[1; BLOCK]]).unwrap();
    volume.device.left = Some(0);
    volume.device.torn = 512;
    assert_eq!(volume.write(FREE, &[[2; BLOCK]]), Err(Error::Device));
    volume.device.left = None;
    assert_eq!(volume.commit(), Err(Error::Device));
    assert_eq!(filled(&mut volume, FREE), Ok(0));
    volume.write(FREE, &[[3; BLOCK]]).unwrap();
    volume.commit().unwrap();
    assert_eq!(filled(&mut volume, FREE), Ok(3));
}

/// The first block of a new volume of this size that nothing uses.
fn free_of(blocks: u64) -> u64 {
    Journal::for_volume(blocks).blocks().end + 1
}

fn volume_of(disk: &mut Disk, available: u64) -> Volume<&mut Disk> {
    let mut volume = create(disk, available);
    volume.write(free_of(available), &[[7; BLOCK]]).unwrap();
    volume.commit().unwrap();
    volume
}

const SIZES: [u64; 6] = [
    MIN_BLOCKS,
    MIN_BLOCKS + 9,
    GROUP,
    GROUP + MIN_BLOCKS,
    5 * GROUP,
    200 * GROUP,
];

#[test]
fn a_volume_grows_to_any_size_and_keeps_what_it_has() {
    for (at, from) in SIZES.into_iter().enumerate() {
        for to in SIZES.into_iter().skip(at + 1) {
            let mut disk = Disk::default();
            drop(volume_of(&mut disk, from));
            let mut volume = mounted(&mut disk, to);
            assert_eq!(volume.grow(), Ok(true));
            assert_eq!(volume.grow(), Ok(false));
            let space = volume.superblock().unwrap().space;
            assert_eq!(
                (space.blocks(), space.journal()),
                (to, Journal::for_volume(from))
            );
            let last = to - 1;
            volume.write(last, &[[8; BLOCK]]).unwrap();
            volume.commit().unwrap();
            drop(volume);
            let mut volume = mounted(&mut disk, to);
            assert_eq!(filled(&mut volume, free_of(from)), Ok(7));
            assert_eq!(filled(&mut volume, last), Ok(8));
            let mut expected = *space.new_bitmap(0);
            mark_used(&mut expected, free_of(from) - 1);
            let used = content(&mut volume, bitmap(0)).unwrap();
            let is_same = used == expected;
            assert!(is_same, "{from} {to}");
        }
    }
}

#[test]
fn a_volume_smaller_than_its_header_says_goes_on_growing() {
    for left in 0..40 {
        for lands in [0, u64::MAX, 0x5555_5555_5555_5555] {
            let mut disk = Disk::default();
            drop(volume_of(&mut disk, GROUP - 3000));
            disk.settle();
            disk.left = Some(left);
            let to = 130 * GROUP;
            let grown = mounted(&mut disk, to).grow();
            assert!(matches!(grown, Ok(true) | Err(Error::Device)));
            disk.lands = lands;
            disk.lose_power();
            disk.left = None;
            let mut volume = mounted(&mut disk, to);
            let blocks = volume.superblock().unwrap().space.blocks();
            assert_eq!(volume.grow(), Ok(blocks != to));
            assert_eq!(volume.superblock().unwrap().space.blocks(), to);
            assert_eq!(filled(&mut volume, free_of(GROUP - 3000)), Ok(7));
            assert_eq!(filled(&mut volume, to - 1), Ok(0));
        }
    }
}

#[test]
fn a_commit_of_the_superblock_alone_changes_no_tag() {
    let mut disk = Disk::default();
    let mut volume = volume_of(&mut disk, MIN_BLOCKS);
    let root = volume.superblock().unwrap().root;
    volume.superblock_mut().unwrap().epoch += 1;
    volume.commit().unwrap();
    assert_eq!(volume.superblock().unwrap().root, root);
}

#[test]
fn a_volume_grows_after_the_other_changes_and_never_shrinks() {
    let mut disk = Disk::default();
    drop(volume_of(&mut disk, GROUP));
    assert!(Volume::mount(&mut disk, keys(), identity(GROUP - 1)).is_err());
    let mut volume = mounted(&mut disk, 2 * GROUP);
    volume.put(free_of(GROUP) + 1, &[1; BLOCK]).unwrap();
    assert_eq!(volume.grow(), Ok(true));
    let generation = volume.superblock().unwrap().generation;
    assert_eq!(volume.commit(), Ok(()));
    assert_eq!(volume.superblock().unwrap().generation, generation);
    assert_eq!(filled(&mut volume, free_of(GROUP) + 1), Ok(1));
}

#[test]
fn only_blocks_that_hold_nothing_are_discarded() {
    let mut disk = Disk::default();
    let mut volume = volume_of(&mut disk, MIN_BLOCKS);
    volume.write(FREE + 1, &[[1; BLOCK]]).unwrap();
    volume.put(FREE + 2, &[2; BLOCK]).unwrap();
    for (first, len) in [
        (FREE, 1),
        (FREE - 1, 5),
        (FREE + 1, 1),
        (FREE + 2, 1),
        (135, 1),
    ] {
        assert_eq!(volume.discard(first, len), Err(CORRUPT), "{first}");
    }
    assert_eq!(volume.discard(MIN_BLOCKS - 1, 2), Err(CORRUPT));
    assert_eq!(volume.discard(FREE, u64::MAX), Err(CORRUPT));
    assert_eq!(volume.discard(FREE + 9, 0), Err(CORRUPT));
    volume.commit().unwrap();
    volume.free(FREE).unwrap();
    assert_eq!(volume.discard(FREE, 1), Err(CORRUPT));
    volume.commit().unwrap();
    assert_eq!(volume.discard(FREE, 1), Ok(()));
    assert_eq!(volume.discard(FREE + 3, MIN_BLOCKS - FREE - 3), Ok(()));
    assert_eq!(
        volume.device().discarded,
        [(FREE, 1), (FREE + 3, MIN_BLOCKS - FREE - 3)]
    );
    assert_eq!(filled(&mut volume, FREE), Ok(0));
    assert_eq!(filled(&mut volume, FREE + 1), Ok(1));
}

/// A block that whoever carries out the log chooses counts with the two nodes
/// above it, its bitmap and the leaf of that.
#[test]
fn a_logical_commit_leaves_room_for_the_blocks_chosen_later() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    volume.put(FREE, &[1; BLOCK]).unwrap();
    let most = (volume.room().unwrap()) / 5;
    for chosen in [most + 1, 10 * most, usize::MAX] {
        assert_eq!(volume.log(&[], chosen), Ok(false));
        assert!(volume.is_changed() && !volume.is_logged());
    }
    assert_eq!(volume.log(&[], most), Ok(true));
    assert!(!volume.is_changed() && volume.is_logged());
    assert_eq!(filled(&mut volume, FREE), Ok(1));
    assert_eq!(volume.log(&[0; LOG_BYTES + 1], 0), Ok(false));
    volume.commit().unwrap();
    assert!(!volume.is_logged());
    assert_eq!(filled(&mut mounted(&mut disk, MIN_BLOCKS), FREE), Ok(1));
}

/// Until a block commit, nothing takes the place of what a logical one wrote or
/// freed, since a mount would read it again.
#[test]
fn what_the_log_names_is_not_written_again() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    volume.write(FREE, &[[1; BLOCK]; 2]).unwrap();
    assert_eq!(volume.written_tags(FREE, 2).len(), 2);
    assert_eq!(volume.log(&[], 0), Ok(true));
    volume.free(FREE).unwrap();
    assert_eq!(volume.log(&[], 0), Ok(true));
    for block in [FREE, FREE + 1] {
        assert_eq!(volume.write(block, &[[2; BLOCK]]), Err(CORRUPT));
        assert_eq!(volume.discard(block, 1), Err(CORRUPT));
    }
    volume.commit().unwrap();
    assert_eq!(volume.write(FREE, &[[2; BLOCK]]), Ok(()));
    assert_eq!(volume.write(FREE + 1, &[[2; BLOCK]]), Err(CORRUPT));
}

/// The first commit after a mount is of blocks, so a place of the log is never
/// written twice under one generation.
#[test]
fn a_mount_writes_nothing_to_the_log_before_a_block_commit() {
    let mut disk = Disk::default();
    drop(create(&mut disk, MIN_BLOCKS));
    let mut volume = mounted(&mut disk, MIN_BLOCKS);
    volume.put(FREE, &[1; BLOCK]).unwrap();
    assert_eq!(volume.log(&[], 0), Ok(false));
    volume.commit().unwrap();
    volume.put(FREE, &[2; BLOCK]).unwrap();
    assert_eq!(volume.log(&[], 0), Ok(true));
}

#[test]
fn a_failed_commit_cannot_put_an_older_volume_in_force() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    volume.put(FREE, &[1; BLOCK]).unwrap();
    volume.commit().unwrap();
    let older = volume.device.blocks.clone();
    volume.put(FREE, &[2; BLOCK]).unwrap();
    volume.commit().unwrap();
    drop(volume);
    for left in 0..8 {
        let mut disk = disk.clone();
        let mut volume = mount(&mut disk).unwrap();
        volume.put(FREE, &[3; BLOCK]).unwrap();
        volume.device.left = Some(left);
        if volume.commit().is_ok() {
            continue;
        }
        volume.device.settle();
        volume.device.left = None;
        let newer = core::mem::replace(&mut volume.device.blocks, older.clone());
        let mut content = [0; BLOCK];
        assert_eq!(volume.read(FREE, &mut content), Err(CORRUPT));
        assert_eq!(volume.superblock(), Err(CORRUPT));
        assert_eq!(volume.put(FREE, &[4; BLOCK]), Err(CORRUPT));
        volume.device.blocks = newer;
        volume.read(FREE, &mut content).unwrap();
        assert!([[2; BLOCK], [3; BLOCK]].contains(&content));
        volume.put(FREE, &[4; BLOCK]).unwrap();
        volume.commit().unwrap();
    }
}

#[test]
fn a_failed_commit_cannot_drop_what_the_log_made_safe() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    let mut safe = Vec::new();
    for _ in 0..3 {
        safe.push(volume.device.blocks.clone());
        assert_eq!(volume.log(&[], 0), Ok(true));
    }
    let last = volume.device.blocks.clone();
    let refuses = |volume: &mut Volume<&mut Disk>| {
        volume.device.left = None;
        for older in &safe {
            volume.device.blocks.clone_from(older);
            assert_eq!(volume.superblock(), Err(CORRUPT));
        }
        volume.device.blocks.clone_from(&last);
        assert!(volume.superblock().is_ok());
    };
    volume.device.left = Some(0);
    assert_eq!(volume.log(&[], 0), Err(Error::Device));
    refuses(&mut volume);
    drop(volume);
    let mut volume = mount(&mut disk).unwrap();
    volume.put(FREE, &[1; BLOCK]).unwrap();
    volume.device.left = Some(0);
    assert_eq!(volume.commit(), Err(Error::Device));
    refuses(&mut volume);
}

#[test]
fn a_block_the_log_changed_takes_no_more_room() {
    let mut disk = Disk::default();
    let mut volume = create(&mut disk, MIN_BLOCKS);
    let first = 3 * ARITY;
    let mut end = first;
    while volume.put(end, &[1; BLOCK]).is_ok() {
        end += 1;
    }
    assert_eq!(tree_node(0, end), tree_node(0, first));
    assert_eq!(volume.log(&[], 0), Ok(true));
    assert_eq!(volume.put(end, &[2; BLOCK]), Err(Error::TooLarge));
    volume.put(first, &[2; BLOCK]).unwrap();
    volume.commit().unwrap();
}
