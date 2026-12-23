//! Attack: `fuzz fs_image`,
//! `libs/fs/src/props.rs::a_power_cut_keeps_whole_operations`,
//! `libs/fs/src/proofs.rs::a_hostile_descriptor_never_targets_the_journal`

#![allow(clippy::disallowed_methods, reason = "moving to adkos-bytes")]
#![no_std]
#![forbid(unsafe_code)]

#[macro_use]
extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use seal::Seal;

use cache::place;
use names::{entries, segments, set_used, used};
mod cache;
mod journal;
mod names;
mod seal;
mod superblock;

pub const BLOCK: usize = 512;
const BLOCK_BYTES: u64 = BLOCK as u64;
pub const MAX_NAME: usize = 255;
pub const MAX_BLOCKS: u64 = 1 << 48;
pub const MAX_FILE: u64 = 1 << 56;
/// The length of the key that tags the blocks of a sealed volume.
pub const SEAL_KEY: usize = seal::KEY_SIZE;

const MAGIC: [u8; 8] = *b"adkfs\0\0\x05";
const PREVIOUS_MAGIC: [u8; 8] = *b"adkfs\0\0\x04";
const JOURNAL_START: u64 = 1;
const DESCRIPTORS: u64 = 4;
const DESCRIPTOR: usize = 4 * BLOCK;
const _: () = assert!(DESCRIPTOR as u64 == DESCRIPTORS * BLOCK as u64);
const DESCRIPTOR_HEADER: usize = 24;
const MAX_TRANSACTION: usize = (DESCRIPTOR - DESCRIPTOR_HEADER) / 8;
const MIN_TRANSACTION: u64 = 8;
const MAX_JOURNAL: u64 = DESCRIPTORS + MAX_TRANSACTION as u64;
const INODE: usize = 128;
const INODES_PER_BLOCK: u32 = 4;
const INODE_EXTENTS: usize = 24;
const INLINE: usize = 5;
const EXTENT: usize = 20;
const CHAIN_HEADER: usize = 16;
const PER_CHAIN: usize = (BLOCK - CHAIN_HEADER) / EXTENT;
const _: () = assert!(INODES_PER_BLOCK as usize * INODE == BLOCK);
const _: () = assert!(INODE_EXTENTS + INLINE * EXTENT <= INODE);
const BITS: u64 = (BLOCK * 8) as u64;
const ROOT: u32 = 0;
const FREE: u8 = 0;
const ORPHAN: u8 = 3;
const PAGES: u64 = 64;
const PAGE_BLOCKS: usize = 8;
const RESERVE: usize = 8;
const LEAF: u8 = 1;
const INNER: u8 = 2;
const NODE_HEADER: usize = 4;
const ENTRY_HEADER: usize = 5;
const FANOUT: usize = 16;
const _: () = assert!(NODE_HEADER + ENTRY_HEADER + MAX_NAME <= BLOCK);
const _: () = assert!(NODE_HEADER + 4 * FANOUT <= BLOCK);

pub trait Device {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool;
    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool;
    /// Puts every write that returned true on stable storage, past any write
    /// cache of the disk. Until then a power loss may drop or reorder them.
    fn flush(&mut self) -> bool;

    /// Reads consecutive blocks from `block`; devices that can override it with one request.
    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        data.iter_mut()
            .zip(block..)
            .all(|(data, block)| self.read(block, data))
    }
}

/// One line of the block cache, all of it allocated when the volume opens
/// so that reads never allocate and the cache holds the same memory from
/// the first read on.
#[derive(Debug)]
struct Page {
    first: u64,
    blocks: [[u8; BLOCK]; PAGE_BLOCKS],
    /// Blocks already checked against the tree of a sealed volume since
    /// they were read; a write through the cache clears the mark.
    checked: [bool; PAGE_BLOCKS],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Device,
    Corrupt,
    NotFound,
    Exists,
    NotEmpty,
    Full,
    BadName,
    NotDirectory,
    IsDirectory,
    TooLarge,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    File = 1,
    Directory = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a str,
    pub kind: Kind,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Extent {
    logical: u64,
    start: u64,
    len: u32,
}

impl Extent {
    fn read(raw: &[u8; EXTENT]) -> Self {
        Self {
            logical: long::<0, _>(raw),
            start: long::<8, _>(raw),
            len: word::<16, _>(raw),
        }
    }

    fn bytes(self) -> [u8; EXTENT] {
        let mut raw = [0; EXTENT];
        raw[..8].copy_from_slice(&self.logical.to_le_bytes());
        raw[8..16].copy_from_slice(&self.start.to_le_bytes());
        raw[16..].copy_from_slice(&self.len.to_le_bytes());
        raw
    }

    fn end(self) -> u64 {
        self.start.saturating_add(u64::from(self.len))
    }
}

/// The steps along a chain of extent blocks, refusing one that loops by Brent's
/// cycle detection: a mark moves to the current block after 1, 2, 4, ... steps, and
/// meeting it again is a loop. A walk so ends within a few times the distinct
/// blocks of the chain.
struct Hops {
    mark: u64,
    since: u64,
    span: u64,
}

impl Hops {
    const fn from(chain: u64) -> Self {
        Self {
            mark: chain,
            since: 0,
            span: 1,
        }
    }

    fn to(&mut self, next: u64) -> Result<()> {
        if next != 0 && next == self.mark {
            return Err(Error::Corrupt);
        }
        self.since = self.since.saturating_add(1);
        if self.since == self.span {
            (self.mark, self.since, self.span) = (next, 0, self.span.saturating_mul(2));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
enum Slot {
    Inline(usize),
    Chain(u64, usize),
}

#[derive(Debug, Clone, Copy, Default)]
struct Inode {
    kind: u8,
    size: u64,
    chain: u64,
    next: u32,
    extents: [Extent; INLINE],
}

impl Inode {
    fn kind(&self) -> Option<Kind> {
        match self.kind {
            1 => Some(Kind::File),
            2 => Some(Kind::Directory),
            _ => None,
        }
    }

    fn small(&self) -> bool {
        self.chain == 0 && self.extents.iter().map(|e| u64::from(e.len)).sum::<u64>() <= BITS
    }
}

/// What a volume owes since a write or flush of its device last failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Health {
    /// Nothing.
    Sound,
    /// A recovery, before anything reads or changes it.
    Failed,
    /// It recovered and can be read; the orphans the failed commit may have
    /// left are removed before the next change.
    Unreaped,
}

#[derive(Debug)]
pub struct Fs<D> {
    device: D,
    blocks: u64,
    inodes: u32,
    journal: u64,
    key: Option<[u64; 2]>,
    pending: BTreeMap<u64, [u8; BLOCK]>,
    /// The blocks of a replayed transaction that the disk refused to take
    /// home: reads find them here, and nothing changes until they land.
    held: BTreeMap<u64, [u8; BLOCK]>,
    /// The blocks of the journal descriptor `held` was read under.
    held_by: Vec<[u8; BLOCK]>,
    cache: Vec<Page>,
    cursor: u64,
    inode_cursor: u32,
    journaling: bool,
    health: Health,
    /// The superblock of a sealed commit that failed, which a recovery may
    /// find in force once the journal replays.
    landing: Option<[u8; BLOCK]>,
    sequence: u64,
    recovered: bool,
    seal: Option<Seal>,
}

type Result<T> = core::result::Result<T, Error>;

impl<D: Device> Fs<D> {
    /// Formats with an all-zero directory hash key; see [`Fs::format_with_key`].
    pub fn format(device: D, blocks: u64) -> Result<Self> {
        Self::format_with_key(device, blocks, [0; 16])
    }

    /// Formats a volume whose directory tries hash names with SipHash-2-4 under `key`.
    /// The key is kept in the superblock; a random one stops whoever can create names
    /// from choosing them to collide and filling a directory's trie.
    pub fn format_with_key(device: D, blocks: u64, key: [u8; 16]) -> Result<Self> {
        Self::format_volume(device, blocks, key, None)
    }

    /// Formats an authenticated volume (format 6) whose blocks are tagged
    /// under `seal`, a secret key; see the `seal` module.
    pub fn format_sealed(
        device: D,
        blocks: u64,
        key: [u8; 16],
        seal: [u8; SEAL_KEY],
    ) -> Result<Self> {
        Self::format_volume(device, blocks, key, Some(seal))
    }

    fn format_volume(
        device: D,
        blocks: u64,
        key: [u8; 16],
        seal: Option<[u8; SEAL_KEY]>,
    ) -> Result<Self> {
        if blocks > MAX_BLOCKS {
            return Err(Error::TooLarge);
        }
        let inodes = u32::try_from((blocks / 16).min(u64::from(u32::MAX / 2)))
            .map_err(|_| Error::TooLarge)?
            .next_multiple_of(INODES_PER_BLOCK)
            .max(INODES_PER_BLOCK);
        let journal = (blocks / 8).min(MAX_JOURNAL);
        let key = [long::<0, _>(&key), long::<8, _>(&key)];
        let mut fs = Self::new(device, blocks, inodes, journal, Some(key));
        fs.seal = seal.map(|seal| Seal::new(seal, fs.tree_start(), blocks));
        fs.journaling = false;
        if journal < DESCRIPTORS + MIN_TRANSACTION
            || fs.data_start().saturating_add(1) >= blocks
            || !fs.journal_fits_tree()
        {
            return Err(Error::Full);
        }
        let zero = [0; BLOCK];
        if fs.sealed() {
            fs.raw_put(JOURNAL_START, &zero)?;
        } else {
            for block in 1..fs.data_start() {
                fs.put(block, &zero)?;
            }
        }
        fs.mark(0, fs.data_start(), true)?;
        let mut root = Inode {
            kind: Kind::Directory as u8,
            ..Inode::default()
        };
        fs.store(ROOT, &mut root)?;
        let mut first = [0; BLOCK];
        first[superblock::MAGIC].copy_from_slice(&MAGIC);
        superblock::set_geometry(&mut first, blocks, inodes, journal);
        superblock::set_name_key(&mut first, key);
        if fs.sealed() {
            fs.put(0, &first)?;
            fs.seal_pending()?;
            let pending = core::mem::take(&mut fs.pending);
            for (&at, data) in pending.iter().filter(|&(&at, _)| at != 0) {
                fs.raw_put(at, data)?;
            }
            fs.barrier()?;
            fs.raw_put(0, pending.get(&0).ok_or(Error::Corrupt)?)?;
            fs.barrier()?;
            fs.sealed_written(&pending);
        } else {
            fs.barrier()?;
            fs.put(0, &first)?;
            fs.barrier()?;
        }
        fs.journaling = true;
        Ok(fs)
    }

    /// Mounts a volume of format 4 or 5; a sealed one needs [`Fs::mount_sealed`].
    /// A volume that claims more blocks than its device can read is corrupt, so
    /// every bound taken from its size is one the disk really has.
    pub fn mount(device: D) -> Result<Self> {
        Self::mount_volume(device, None)
    }

    /// Mounts a sealed volume (format 6) with `seal`, its tag key; a volume
    /// of an earlier format is refused with [`Error::Denied`] before anything
    /// is written, so it cannot stand in for a sealed one. The directory hash
    /// key comes from the authenticated superblock, after any replay.
    pub fn mount_sealed(device: D, seal: [u8; SEAL_KEY]) -> Result<Self> {
        Self::mount_volume(device, Some(seal))
    }

    /// On a sealed volume the name key is taken again from the superblock in
    /// force after replay, as the one read first may come from a superblock
    /// that replay replaced.
    fn mount_volume(mut device: D, seal: Option<[u8; SEAL_KEY]>) -> Result<Self> {
        let mut first = [0; BLOCK];
        if !device.read(0, &mut first) {
            return Err(Error::Device);
        }
        let (keyed, seal) = match (first[superblock::MAGIC].try_into(), seal) {
            (Ok(seal::SEALED_MAGIC), Some(seal)) => (true, Some(seal)),
            (Ok(MAGIC), None) => (true, None),
            (Ok(PREVIOUS_MAGIC), None) => (false, None),
            (Ok(seal::SEALED_MAGIC | MAGIC | PREVIOUS_MAGIC), _) => return Err(Error::Denied),
            _ => return Err(Error::Corrupt),
        };
        let blocks = superblock::blocks(&first);
        let inodes = superblock::inodes(&first);
        let journal = superblock::journal(&first);
        let journal_fits = (DESCRIPTORS + MIN_TRANSACTION..=MAX_JOURNAL).contains(&journal);
        if inodes < INODES_PER_BLOCK || !journal_fits || blocks > MAX_BLOCKS {
            return Err(Error::Corrupt);
        }
        let key = keyed.then(|| superblock::name_key(&first));
        let mut fs = Self::new(device, blocks, inodes, journal, key);
        fs.seal = seal.map(|seal| Seal::new(seal, fs.tree_start(), blocks));
        if fs.data_start() >= blocks
            || !fs.journal_fits_tree()
            || !fs.device.read(blocks.saturating_sub(1), &mut [0; BLOCK])
        {
            return Err(Error::Corrupt);
        }
        fs.settle(&first)?;
        fs.land()?;
        fs.reap()?;
        Ok(fs)
    }

    /// Replays the journal behind the superblock `first` read from the
    /// device, and on a sealed volume takes the superblock in force after
    /// it, which must be genuine and of the geometry mounted.
    fn settle(&mut self, first: &[u8; BLOCK]) -> Result<()> {
        let current = match self.seal.as_mut() {
            Some(seal) => {
                seal.first = *first;
                seal.genuine(first)
            }
            None => true,
        };
        self.replay(current)?;
        if let Some(seal) = &self.seal {
            let first = seal.first;
            if !seal.genuine(&first) || !self.same_geometry(&first) {
                return Err(Error::Corrupt);
            }
            self.key = Some(superblock::name_key(&first));
        }
        Ok(())
    }

    fn same_geometry(&self, first: &[u8; BLOCK]) -> bool {
        superblock::blocks(first) == self.blocks
            && superblock::inodes(first) == self.inodes
            && superblock::journal(first) == self.journal
    }

    /// Recovers the volume, when a write or flush of the device failed,
    /// before anything else reads or changes it.
    pub(crate) fn recover_if_failed(&mut self) -> Result<()> {
        if self.health == Health::Failed {
            self.recover()
        } else {
            Ok(())
        }
    }

    /// Brings a volume whose last commit failed back in step with the
    /// device, as a mount after a power cut would: drops what is held in
    /// memory and replays the journal, so the failed commit lands whole or
    /// not at all. An error the disk does not repeat so costs that commit
    /// alone. While the disk refuses writes, the volume is read only: a
    /// commit that landed in the journal alone is held in memory, and the
    /// next change writes it home, and removes the orphans it may leave,
    /// before anything else. While the disk refuses reads, this fails too.
    ///
    /// A sealed volume comes back only to the superblock in force before
    /// the commit or the one that commit wrote: a device that serves an
    /// older genuine volume, or a journal of one, after a failed write is
    /// refused as corrupt, so a write error cannot roll the volume back.
    fn recover(&mut self) -> Result<()> {
        self.health = Health::Sound;
        self.pending.clear();
        self.held.clear();
        for page in &mut self.cache {
            page.first = u64::MAX;
            page.checked.fill(false);
        }
        let before = self.seal.as_mut().map(|seal| {
            seal.forget();
            seal.dirty.clear();
            seal.first
        });
        let recovered = self.settle_again(before.as_ref());
        if let (Err(_), Some(seal), Some(before)) = (&recovered, self.seal.as_mut(), before) {
            seal.first = before;
        }
        self.health = if recovered.is_ok() {
            Health::Unreaped
        } else {
            Health::Failed
        };
        recovered?;
        self.landing = None;
        self.land().or(Ok(()))
    }

    /// Reads the superblock again and replays the journal behind it; on a
    /// sealed volume the superblock read, when genuine, and the one in
    /// force after must each be `before` or the one the failed commit wrote.
    fn settle_again(&mut self, before: Option<&[u8; BLOCK]>) -> Result<()> {
        let mut first = [0; BLOCK];
        if !self.device.read(0, &mut first) {
            return Err(Error::Device);
        }
        let (Some(before), Some(seal)) = (before, &self.seal) else {
            return if self.same_geometry(&first) {
                self.settle(&first)
            } else {
                Err(Error::Corrupt)
            };
        };
        let landing = self.landing;
        let expected = |first: &[u8; BLOCK]| first == before || Some(*first) == landing;
        if seal.genuine(&first) && !expected(&first) {
            return Err(Error::Corrupt);
        }
        self.settle(&first)?;
        match &self.seal {
            Some(seal) if expected(&seal.first) => Ok(()),
            _ => Err(Error::Corrupt),
        }
    }

    fn new(device: D, blocks: u64, inodes: u32, journal: u64, key: Option<[u64; 2]>) -> Self {
        Self {
            device,
            blocks,
            inodes,
            journal,
            key,
            pending: BTreeMap::new(),
            held: BTreeMap::new(),
            held_by: Vec::new(),
            cache: (0..PAGES)
                .map(|_| Page {
                    first: u64::MAX,
                    blocks: [[0; BLOCK]; PAGE_BLOCKS],
                    checked: [false; PAGE_BLOCKS],
                })
                .collect(),
            cursor: 0,
            inode_cursor: 1,
            journaling: true,
            health: Health::Sound,
            landing: None,
            sequence: 0,
            recovered: false,
            seal: None,
        }
    }

    #[must_use]
    pub const fn recovered(&self) -> bool {
        self.recovered
    }

    #[must_use]
    pub const fn blocks(&self) -> u64 {
        self.blocks
    }

    /// The device the volume lives on, for what its owner keeps outside the
    /// volume's blocks, such as an encrypted disk's header.
    pub const fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }

    fn capacity(&self) -> usize {
        self.journal
            .checked_sub(DESCRIPTORS)
            .and_then(|len| usize::try_from(len).ok())
            .map_or(0, |len| len.min(MAX_TRANSACTION))
    }

    /// Bytes one transaction can write with room left for its metadata.
    fn budget(&self) -> usize {
        self.data_room().max(1).saturating_mul(BLOCK)
    }

    pub fn lookup(&mut self, path: &str) -> Result<(u32, Kind, u64)> {
        let mut inode = ROOT;
        for name in segments(path) {
            inode = self.find(inode, name)?.ok_or(Error::NotFound)?.2;
        }
        let node = self.load(inode)?;
        Ok((inode, node.kind().ok_or(Error::Corrupt)?, node.size))
    }

    pub fn create(&mut self, path: &str, kind: Kind) -> Result<u32> {
        self.transaction(|fs| fs.create_now(path, kind))
    }

    /// Creates a file holding `data`, all or nothing: an error or a crash
    /// leaves the file whole or absent, never empty or partial. The data goes
    /// to an orphan first, and the transaction that names the file takes it.
    pub fn create_file(&mut self, path: &str, data: &[u8]) -> Result<u32> {
        if data.len() <= self.budget() {
            let result = self.transaction(|fs| {
                let inode = fs.create_now(path, Kind::File)?;
                fs.write_range(inode, 0, data)?;
                Ok(inode)
            });
            if result != Err(Error::TooLarge) {
                return result;
            }
        }
        self.through_spare(data, |fs, spare| {
            let inode = fs.create_now(path, Kind::File)?;
            fs.swap(inode, spare)?;
            Ok(inode)
        })
    }

    fn create_now(&mut self, path: &str, kind: Kind) -> Result<u32> {
        let (parent, name) = self.parent(path)?;
        if self.find(parent, name)?.is_some() {
            return Err(Error::Exists);
        }
        let inode = self.free_inode()?;
        let mut node = Inode {
            kind: kind as u8,
            ..Inode::default()
        };
        self.store(inode, &mut node)?;
        self.insert(parent, name, inode)?;
        Ok(inode)
    }

    fn free_inode(&mut self) -> Result<u32> {
        let start = self.inode_cursor.clamp(1, self.inodes.saturating_sub(1));
        for inode in (start..self.inodes).chain(1..start) {
            if self.load(inode)?.kind == FREE {
                self.inode_cursor = inode.saturating_add(1);
                return Ok(inode);
            }
        }
        Err(Error::Full)
    }

    pub fn read(&mut self, inode: u32, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let node = self.load(inode)?;
        let len = usize::try_from(node.size.saturating_sub(offset))
            .map_or(buffer.len(), |left| left.min(buffer.len()));
        let (mut rest, _) = buffer.split_at_mut(len);
        let mut position = offset;
        let mut run = None;
        while !rest.is_empty() {
            let (index, within) = place(position);
            let block = match run {
                Some((next, block, left)) if next == index && left > 0 => Some((block, left)),
                _ => self.locate(&node, index)?,
            };
            run = block.map(|(block, left)| {
                (
                    index.wrapping_add(1),
                    block.saturating_add(1),
                    left.saturating_sub(1),
                )
            });
            let mut data = [0; BLOCK];
            if let Some((block, _)) = block {
                self.get(block, &mut data)?;
            }
            let from = data.get(within..).ok_or(Error::Corrupt)?;
            let chunk = from.len().min(rest.len());
            let (piece, tail) = core::mem::take(&mut rest).split_at_mut(chunk);
            piece.copy_from_slice(from.split_at(chunk).0);
            position = position.saturating_add(chunk as u64);
            rest = tail;
        }
        Ok(len)
    }

    /// Replaces the contents of a file. Data larger than one transaction is written
    /// into a spare inode over several transactions and swapped in by a last one, so a
    /// crash leaves either the old or the new contents.
    pub fn write(&mut self, inode: u32, data: &[u8]) -> Result<()> {
        if data.len() as u64 > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let node = self.load(inode)?;
        if node.kind() != Some(Kind::File) {
            return Err(Error::IsDirectory);
        }
        if node.small() && data.len() <= self.budget() {
            let result = self.transaction(|fs| {
                let mut node = fs.load(inode)?;
                fs.release(&mut node)?;
                fs.store(inode, &mut node)?;
                fs.write_range(inode, 0, data)
            });
            if result != Err(Error::TooLarge) {
                return result;
            }
        }
        self.through_spare(data, |fs, spare| fs.swap(inode, spare))
    }

    /// Writes `data` to a new orphan, then runs `finish` on it in one
    /// transaction, which takes the data or leaves it to be freed with the
    /// orphan.
    fn through_spare<T>(
        &mut self,
        data: &[u8],
        finish: impl FnOnce(&mut Self, u32) -> Result<T>,
    ) -> Result<T> {
        let spare = self.transaction(|fs| {
            let spare = fs.free_inode()?;
            fs.orphan(spare, &Inode::default())?;
            Ok(spare)
        })?;
        let finished = self
            .write_parts(spare, 0, data)
            .and_then(|()| self.transaction(|fs| finish(fs, spare)));
        let reaped = self.reap();
        finished.and_then(|value| reaped.map(|()| value))
    }

    fn swap(&mut self, inode: u32, spare: u32) -> Result<()> {
        let mut node = self.load(inode)?;
        let mut shadow = self.load(spare)?;
        if node.kind() != Some(Kind::File) || shadow.kind != ORPHAN {
            return Err(Error::Corrupt);
        }
        core::mem::swap(&mut node.size, &mut shadow.size);
        core::mem::swap(&mut node.chain, &mut shadow.chain);
        core::mem::swap(&mut node.extents, &mut shadow.extents);
        self.store(inode, &mut node)?;
        self.store(spare, &mut shadow)
    }

    /// Writes at an offset, in as many transactions as the data needs. A crash keeps
    /// every whole transaction already committed.
    pub fn write_at(&mut self, inode: u32, offset: u64, data: &[u8]) -> Result<()> {
        if self.load(inode)?.kind() != Some(Kind::File) {
            return Err(Error::IsDirectory);
        }
        self.write_parts(inode, offset, data)
    }

    fn write_parts(&mut self, inode: u32, offset: u64, data: &[u8]) -> Result<()> {
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > MAX_FILE)
        {
            return Err(Error::TooLarge);
        }
        let mut part = self.budget();
        let mut rest = data;
        let mut position = offset;
        while !rest.is_empty() {
            let (piece, tail) = rest.split_at(part.min(rest.len()));
            match self.transaction(|fs| fs.write_range(inode, position, piece)) {
                Ok(()) => {
                    position = position.saturating_add(piece.len() as u64);
                    rest = tail;
                }
                Err(Error::TooLarge) if piece.len() > BLOCK => part = piece.len() / 2,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Visits every entry of a directory, leaf by leaf in the order its extents list
    /// the blocks. Following the extents reads each block of the directory once, so
    /// the work and memory follow the blocks on disk, not the size the inode claims
    /// nor the links of its trie. Mapping more blocks than that size or the volume
    /// holds, or a block that is neither an inner node nor a leaf, is corrupt.
    pub fn list(&mut self, inode: u32, mut visit: impl FnMut(Entry<'_>)) -> Result<()> {
        let node = self.load(inode)?;
        if node.kind() != Some(Kind::Directory) {
            return Err(Error::NotDirectory);
        }
        let end = node.size / BLOCK_BYTES;
        let mut left = end.min(self.blocks);
        self.each_extent(&node, |fs, extent| {
            let mapped = end
                .saturating_sub(extent.logical)
                .min(u64::from(extent.len));
            for block in extent.start..extent.start.saturating_add(mapped) {
                left = left.checked_sub(1).ok_or(Error::Corrupt)?;
                let mut data = [0; BLOCK];
                fs.get(block, &mut data)?;
                match data[0] {
                    INNER => {}
                    LEAF => fs.visit_leaf(&data, &mut visit)?,
                    _ => return Err(Error::Corrupt),
                }
            }
            Ok(())
        })
    }

    fn visit_leaf(&mut self, leaf: &[u8; BLOCK], visit: &mut impl FnMut(Entry<'_>)) -> Result<()> {
        for record in entries(leaf)? {
            let child = self.load(record.inode)?;
            visit(Entry {
                name: record.name,
                kind: child.kind().ok_or(Error::Corrupt)?,
                size: child.size,
            });
        }
        Ok(())
    }

    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.transaction(|fs| {
            let (parent, name) = fs.parent(path)?;
            let (block, at, inode) = fs.find(parent, name)?.ok_or(Error::NotFound)?;
            let node = fs.load(inode)?;
            if node.kind() == Some(Kind::Directory) {
                let mut empty = true;
                fs.list(inode, |_| empty = false)?;
                if !empty {
                    return Err(Error::NotEmpty);
                }
            }
            fs.unlink(parent, block, at)?;
            fs.discard(inode, node)
        })?;
        self.reap()
    }

    /// Moves `from` to `to` in one transaction. An existing file at `to` is replaced
    /// by a file; a directory is never replaced nor moved below itself.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.transaction(|fs| {
            let (source_parent, source_name) = fs.parent(from)?;
            let (target_parent, target_name) = fs.parent(to)?;
            let (block, at, inode) = fs
                .find(source_parent, source_name)?
                .ok_or(Error::NotFound)?;
            if (source_parent, source_name) == (target_parent, target_name) {
                return Ok(());
            }
            let moved = fs.load(inode)?;
            let mut inside = segments(to);
            if moved.kind() == Some(Kind::Directory)
                && segments(from).all(|part| inside.next() == Some(part))
            {
                return Err(Error::BadName);
            }
            if let Some((old_block, old_at, old)) = fs.find(target_parent, target_name)? {
                let replaced = fs.load(old)?;
                if replaced.kind() != Some(Kind::File) || moved.kind() != Some(Kind::File) {
                    return Err(Error::Exists);
                }
                fs.unlink(target_parent, old_block, old_at)?;
                fs.discard(old, replaced)?;
            }
            let (block, at, _) = if source_parent == target_parent {
                fs.find(source_parent, source_name)?.ok_or(Error::Corrupt)?
            } else {
                (block, at, inode)
            };
            fs.unlink(source_parent, block, at)?;
            fs.insert(target_parent, target_name, inode)
        })?;
        self.reap()
    }

    fn discard(&mut self, inode: u32, mut node: Inode) -> Result<()> {
        if !node.small() {
            return self.orphan(inode, &node);
        }
        self.release(&mut node)?;
        node.kind = FREE;
        self.store(inode, &mut node)
    }

    fn write_range(&mut self, inode: u32, offset: u64, data: &[u8]) -> Result<()> {
        let mut node = self.load(inode)?;
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > MAX_FILE)
        {
            return Err(Error::TooLarge);
        }
        let mut position = offset;
        let mut rest = data;
        let result = loop {
            if rest.is_empty() {
                break Ok(());
            }
            let (index, within) = place(position);
            let (chunk, tail) = rest.split_at(BLOCK.saturating_sub(within).min(rest.len()));
            if let Err(error) = self.write_chunk(&mut node, index, within, chunk) {
                break Err(error);
            }
            position = position.saturating_add(chunk.len() as u64);
            rest = tail;
        };
        node.size = node.size.max(position);
        self.store(inode, &mut node)?;
        result
    }

    fn write_chunk(
        &mut self,
        node: &mut Inode,
        index: u64,
        within: usize,
        chunk: &[u8],
    ) -> Result<()> {
        let mapped = if index < node.size.div_ceil(BLOCK_BYTES) {
            self.locate(node, index)?.map(|(block, _)| block)
        } else {
            None
        };
        let block = match mapped {
            Some(block) => block,
            None => self.attach(node, index)?,
        };
        let mut buffer = [0; BLOCK];
        if chunk.len() < BLOCK {
            self.get(block, &mut buffer)?;
        }
        buffer
            .get_mut(within..)
            .and_then(|tail| tail.get_mut(..chunk.len()))
            .ok_or(Error::Corrupt)?
            .copy_from_slice(chunk);
        self.put(block, &buffer)
    }

    fn locate(&mut self, node: &Inode, index: u64) -> Result<Option<(u64, u64)>> {
        let hit = |extent: &Extent| {
            let offset = index.wrapping_sub(extent.logical);
            (offset < u64::from(extent.len)).then(|| {
                (
                    extent.start.saturating_add(offset),
                    u64::from(extent.len).saturating_sub(offset),
                )
            })
        };
        if let Some(found) = node.extents.iter().find_map(hit) {
            return Ok(Some(found));
        }
        let mut chain = node.chain;
        let mut hops = Hops::from(chain);
        while chain != 0 {
            let data = self.chain(chain)?;
            if let Some(found) = chain_extents(&data).find_map(|extent| hit(&extent)) {
                return Ok(Some(found));
            }
            chain = long::<0, _>(&data);
            hops.to(chain)?;
        }
        Ok(None)
    }

    fn attach(&mut self, node: &mut Inode, index: u64) -> Result<u64> {
        let mut goal = self.cursor;
        if let Some((slot, mut extent)) = self.last(node)? {
            goal = extent.end();
            if extent.logical.checked_add(u64::from(extent.len)) == Some(index)
                && extent.len < u32::MAX
                && goal < self.blocks
                && !self.used(goal)?
            {
                self.claim(goal)?;
                extent.len = extent.len.saturating_add(1);
                self.set(node, slot, extent)?;
                return Ok(goal);
            }
        }
        let block = self.allocate(goal)?;
        let extent = Extent {
            logical: index,
            start: block,
            len: 1,
        };
        if let Some(free) = node
            .extents
            .iter_mut()
            .find(|extent| extent.len == 0)
            .filter(|_| node.chain == 0)
        {
            *free = extent;
            return Ok(block);
        }
        if node.chain != 0 {
            let mut data = self.chain(node.chain)?;
            let at = count(&data);
            if let Some(slot) = chain_slots_mut(&mut data).get_mut(at) {
                *slot = extent.bytes();
                set_count(&mut data, at.saturating_add(1));
                self.put(node.chain, &data)?;
                return Ok(block);
            }
        }
        let fresh = self.allocate(block.saturating_add(1))?;
        let mut data = [0; BLOCK];
        data[..8].copy_from_slice(&node.chain.to_le_bytes());
        set_count(&mut data, 1);
        data[CHAIN_HEADER..CHAIN_HEADER + EXTENT].copy_from_slice(&extent.bytes());
        self.put(fresh, &data)?;
        node.chain = fresh;
        Ok(block)
    }

    fn last(&mut self, node: &Inode) -> Result<Option<(Slot, Extent)>> {
        if node.chain != 0 {
            let data = self.chain(node.chain)?;
            let (at, extent) = chain_extents(&data)
                .enumerate()
                .last()
                .ok_or(Error::Corrupt)?;
            return Ok(Some((Slot::Chain(node.chain, at), extent)));
        }
        Ok(node
            .extents
            .into_iter()
            .enumerate()
            .rfind(|(_, extent)| extent.len != 0)
            .map(|(at, extent)| (Slot::Inline(at), extent)))
    }

    fn set(&mut self, node: &mut Inode, slot: Slot, extent: Extent) -> Result<()> {
        match slot {
            Slot::Inline(at) => {
                *node.extents.get_mut(at).ok_or(Error::Corrupt)? = extent;
                Ok(())
            }
            Slot::Chain(block, at) => {
                let mut data = self.chain(block)?;
                if extent.len == 0 {
                    set_count(&mut data, at);
                    if at == 0 {
                        node.chain = long::<0, _>(&data);
                        return self.mark(block, 1, false);
                    }
                }
                *chain_slots_mut(&mut data)
                    .get_mut(at)
                    .ok_or(Error::Corrupt)? = extent.bytes();
                self.put(block, &data)
            }
        }
    }

    /// Calls `each` with every extent of `node`: the inline ones, then those of its chain.
    fn each_extent(
        &mut self,
        node: &Inode,
        mut each: impl FnMut(&mut Self, Extent) -> Result<()>,
    ) -> Result<()> {
        for extent in node.extents.into_iter().filter(|extent| extent.len != 0) {
            each(self, extent)?;
        }
        let mut chain = node.chain;
        let mut hops = Hops::from(chain);
        while chain != 0 {
            let data = self.chain(chain)?;
            for extent in chain_extents(&data) {
                each(self, extent)?;
            }
            chain = long::<0, _>(&data);
            hops.to(chain)?;
        }
        Ok(())
    }

    fn chain(&mut self, block: u64) -> Result<[u8; BLOCK]> {
        if block < self.data_start() {
            return Err(Error::Corrupt);
        }
        let mut data = [0; BLOCK];
        self.get(block, &mut data)?;
        let valid = count(&data) <= PER_CHAIN
            && chain_extents(&data).all(|extent| extent.len != 0 && self.holds(extent));
        if valid { Ok(data) } else { Err(Error::Corrupt) }
    }

    fn holds(&self, extent: Extent) -> bool {
        extent.len == 0 || (extent.start >= self.data_start() && extent.end() <= self.blocks)
    }

    fn release(&mut self, node: &mut Inode) -> Result<()> {
        for extent in node.extents.into_iter().filter(|extent| extent.len != 0) {
            self.mark(extent.start, u64::from(extent.len), false)?;
        }
        node.extents = [Extent::default(); INLINE];
        node.size = 0;
        Ok(())
    }

    fn orphan(&mut self, inode: u32, node: &Inode) -> Result<()> {
        let mut orphan = Inode {
            kind: ORPHAN,
            next: self.orphans()?,
            ..*node
        };
        self.store(inode, &mut orphan)?;
        self.set_orphans(inode.saturating_add(1))
    }

    /// Frees every orphan, one transaction at a time. Each orphan's chain is
    /// checked once, when it reaches the head of the list, so one that loops is
    /// refused before any of it is freed; reaping never makes a loop.
    fn reap(&mut self) -> Result<()> {
        let mut checked = None;
        loop {
            let Some(inode) = self.orphans()?.checked_sub(1) else {
                return Ok(());
            };
            if checked != Some(inode) {
                let node = self.load(inode)?;
                self.check_chain(&node)?;
                checked = Some(inode);
            }
            self.transaction(|fs| fs.reap_step(inode))?;
        }
    }

    /// Refuses a chain of extent blocks that loops or holds a bad block.
    fn check_chain(&mut self, node: &Inode) -> Result<()> {
        self.each_extent(node, |_, _| Ok(()))
    }

    /// Frees the blocks of orphan `inode` from its end, as many as one
    /// transaction holds.
    fn reap_step(&mut self, inode: u32) -> Result<()> {
        let mut node = self.load(inode)?;
        if node.kind != ORPHAN {
            return Err(Error::Corrupt);
        }
        while self.journaled_blocks().saturating_add(self.reserve()) <= self.capacity() {
            let Some((slot, mut extent)) = self.last(&node)? else {
                let next = node.next;
                node = Inode::default();
                self.store(inode, &mut node)?;
                return self.set_orphans(next);
            };
            let end = extent.end();
            let in_map = match end % BITS {
                0 => BITS,
                rest => rest,
            };
            let piece = u32::try_from(in_map).map_or(extent.len, |piece| piece.min(extent.len));
            self.mark(
                end.saturating_sub(u64::from(piece)),
                u64::from(piece),
                false,
            )?;
            extent.len = extent.len.saturating_sub(piece);
            self.set(&mut node, slot, extent)?;
        }
        self.store(inode, &mut node)
    }

    fn orphans(&mut self) -> Result<u32> {
        let mut first = [0; BLOCK];
        self.get(0, &mut first)?;
        Ok(superblock::orphans(&first))
    }

    fn set_orphans(&mut self, head: u32) -> Result<()> {
        let mut first = [0; BLOCK];
        self.get(0, &mut first)?;
        superblock::set_orphans(&mut first, head);
        self.put(0, &first)
    }

    fn allocate(&mut self, goal: u64) -> Result<u64> {
        let first = self.data_start();
        let goal = if (first..self.blocks).contains(&goal) {
            goal
        } else {
            first
        };
        for (from, to) in [(goal, self.blocks), (first, goal)] {
            let mut block = from;
            while block < to {
                let stop = to.min(next_map(block));
                let mut bits = [0; BLOCK];
                self.get(self.bitmap_block(block), &mut bits)?;
                while block < stop {
                    let (at, mask) = bit(block);
                    let byte = *bits.get(at).ok_or(Error::Corrupt)?;
                    if byte & mask == 0 {
                        self.claim(block)?;
                        self.cursor = block.saturating_add(1);
                        return Ok(block);
                    }
                    block = if byte == u8::MAX {
                        (block | 7).saturating_add(1)
                    } else {
                        block.saturating_add(1)
                    };
                }
                block = stop;
            }
        }
        Err(Error::Full)
    }

    fn claim(&mut self, block: u64) -> Result<()> {
        self.mark(block, 1, true)?;
        self.put(block, &[0; BLOCK])
    }

    fn used(&mut self, block: u64) -> Result<bool> {
        let mut bits = [0; BLOCK];
        self.get(self.bitmap_block(block), &mut bits)?;
        let (at, mask) = bit(block);
        Ok(bits.get(at).ok_or(Error::Corrupt)? & mask != 0)
    }

    fn mark(&mut self, mut block: u64, len: u64, used: bool) -> Result<()> {
        let end = block
            .checked_add(len)
            .filter(|&end| end <= self.blocks && (used || block >= self.data_start()))
            .ok_or(Error::Corrupt)?;
        while block < end {
            let map = self.bitmap_block(block);
            let stop = end.min(next_map(block));
            let mut bits = [0; BLOCK];
            self.get(map, &mut bits)?;
            for each in block..stop {
                let (at, mask) = bit(each);
                let byte = bits.get_mut(at).ok_or(Error::Corrupt)?;
                if used {
                    *byte |= mask;
                } else {
                    *byte &= !mask;
                }
            }
            self.put(map, &bits)?;
            block = stop;
        }
        Ok(())
    }

    fn load(&mut self, inode: u32) -> Result<Inode> {
        if inode >= self.inodes {
            return Err(Error::Corrupt);
        }
        let mut data = [0; BLOCK];
        self.get(self.inode_block(inode), &mut data)?;
        let raw = inode_record(&mut data, inode);
        let mut node = Inode {
            kind: raw[0],
            next: word::<4, _>(raw),
            size: long::<8, _>(raw),
            chain: long::<16, _>(raw),
            extents: [Extent::default(); INLINE],
        };
        for (extent, raw) in node
            .extents
            .iter_mut()
            .zip(raw[INODE_EXTENTS..].as_chunks().0)
        {
            *extent = Extent::read(raw);
        }
        if node.extents.iter().all(|&extent| self.holds(extent)) {
            Ok(node)
        } else {
            Err(Error::Corrupt)
        }
    }

    fn store(&mut self, inode: u32, node: &mut Inode) -> Result<()> {
        let block = self.inode_block(inode);
        let mut data = [0; BLOCK];
        self.get(block, &mut data)?;
        let raw = inode_record(&mut data, inode);
        raw.fill(0);
        raw[0] = node.kind;
        raw[4..8].copy_from_slice(&node.next.to_le_bytes());
        raw[8..16].copy_from_slice(&node.size.to_le_bytes());
        raw[16..24].copy_from_slice(&node.chain.to_le_bytes());
        for (extent, raw) in node
            .extents
            .iter()
            .zip(raw[INODE_EXTENTS..].as_chunks_mut().0)
        {
            *raw = extent.bytes();
        }
        self.put(block, &data)
    }

    fn bitmap_blocks(&self) -> u64 {
        self.blocks.div_ceil(BITS)
    }

    fn bitmap_start(&self) -> u64 {
        JOURNAL_START.saturating_add(self.journal)
    }

    /// The bitmap block that holds the bit of `block`.
    fn bitmap_block(&self, block: u64) -> u64 {
        self.bitmap_start().saturating_add(block / BITS)
    }

    fn inode_block(&self, inode: u32) -> u64 {
        self.bitmap_start()
            .saturating_add(self.bitmap_blocks())
            .saturating_add(u64::from(inode / INODES_PER_BLOCK))
    }

    fn data_start(&self) -> u64 {
        self.tree_end()
    }
}

/// The `LEN` bytes at `AT` of `raw`; a field past the end does not compile.
fn field<const AT: usize, const LEN: usize, const N: usize>(raw: &[u8; N]) -> [u8; LEN] {
    const { assert!(AT + LEN <= N) };
    let mut bytes = [0; LEN];
    bytes.copy_from_slice(&raw[AT..const { AT + LEN }]);
    bytes
}

/// The little-endian `u32` at `AT` of `raw`.
fn word<const AT: usize, const N: usize>(raw: &[u8; N]) -> u32 {
    u32::from_le_bytes(field::<AT, 4, N>(raw))
}

/// The little-endian `u64` at `AT` of `raw`.
fn long<const AT: usize, const N: usize>(raw: &[u8; N]) -> u64 {
    u64::from_le_bytes(field::<AT, 8, N>(raw))
}

/// The record of `inode` in its block of the inode table.
#[expect(
    clippy::indexing_slicing,
    reason = "the remainder is below INODES_PER_BLOCK, the records a block holds"
)]
fn inode_record(data: &mut [u8; BLOCK], inode: u32) -> &mut [u8; INODE] {
    &mut data.as_chunks_mut().0[(inode % INODES_PER_BLOCK) as usize]
}

/// The first block that the bitmap block after the one of `block` maps.
fn next_map(block: u64) -> u64 {
    (block / BITS).saturating_add(1).saturating_mul(BITS)
}

/// The byte of its bitmap block that holds the bit of `block`, and the bit's mask.
fn bit(block: u64) -> (usize, u8) {
    let bit = block % BITS;
    ((bit / 8) as usize, 1 << (bit % 8))
}

fn set_count(chain: &mut [u8; BLOCK], count: usize) {
    chain[8..12].copy_from_slice(&u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes());
}

fn count(chain: &[u8; BLOCK]) -> usize {
    word::<8, _>(chain) as usize
}

fn chain_slots(chain: &[u8; BLOCK]) -> &[[u8; EXTENT]] {
    chain[CHAIN_HEADER..].as_chunks().0
}

fn chain_slots_mut(chain: &mut [u8; BLOCK]) -> &mut [[u8; EXTENT]] {
    chain[CHAIN_HEADER..].as_chunks_mut().0
}

/// The extents of a chain block, as many as its count says up to the slots it has.
fn chain_extents(chain: &[u8; BLOCK]) -> impl Iterator<Item = Extent> + '_ {
    chain_slots(chain)
        .iter()
        .take(count(chain))
        .map(Extent::read)
}

/// One entry of a directory leaf.
#[derive(Debug, Clone, Copy)]
struct Record<'a> {
    /// The offset of the entry in its leaf.
    at: usize,
    inode: u32,
    name: &'a str,
}

/// Removes the entry at `at` from a leaf and closes the gap; `None` when no
/// entry fits there.
fn cut(leaf: &mut [u8; BLOCK], at: usize) -> Option<()> {
    let used = used(leaf);
    let end = NODE_HEADER.saturating_add(used);
    let len = ENTRY_HEADER.saturating_add(usize::from(*leaf.get(at.checked_add(4)?)?));
    let span = leaf.get_mut(at..end)?;
    let kept = span.len().checked_sub(len)?;
    span.rotate_left(len);
    span.get_mut(kept..)?.fill(0);
    set_used(leaf, used.checked_sub(len)?);
    Some(())
}

#[cfg(test)]
mod limits;
#[cfg(kani)]
mod proofs;
#[cfg(test)]
mod props;
#[cfg(test)]
mod tests;
