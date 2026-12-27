//! A volume as numbered blocks: each one read is checked by the tags above it,
//! up to the superblock, and changes reach the disk all at once or not at all.
//!
//! Attack: `fuzz fs_v7_volume`,
//! `libs/fs/src/v7/volume/power_cuts.rs::a_power_cut_keeps_whole_commits`

use super::crypt::{Keys, NO_TAG, Tag};
use super::groups::{self, Journal, Space, bitmap, levels, mark_used, tag_of, tree_node};
use super::inode::{Extent, INODE, Inode, Kind, PER_BLOCK};
use super::superblock::{Access, Flags, Superblock};
use super::{BLOCK, Block, Refused, zeros};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use commit::Transaction;

mod commit;
mod nodes;

/// The disk under a volume, in blocks of 4096 bytes.
pub trait Device {
    /// Reads the blocks from `first` on; false when the disk refuses.
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool;
    /// Writes `blocks` from `first` on; false when the disk refuses.
    fn write(&mut self, first: u64, blocks: &[Block]) -> bool;
    /// Makes every write that returned true safe from a power loss, past any
    /// cache of the disk. Until then one may drop or reorder them.
    fn flush(&mut self) -> bool;
}

/// Why the volume did not do what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The disk refused.
    Device,
    /// The volume does not hold what it should.
    Refused(Refused),
    /// The change does not fit in one transaction.
    TooLarge,
    /// The volume, or that file, may only be read.
    ReadOnly,
    /// No block is free, or no more names fit in a directory.
    Full,
    NotFound,
    Exists,
    NotEmpty,
    NotDirectory,
    IsDirectory,
    BadName,
}

impl From<Refused> for Error {
    fn from(refused: Refused) -> Self {
        Self::Refused(refused)
    }
}

const CORRUPT: Error = Error::Refused(Refused::Corrupt);

/// What the header says of the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub suite: u16,
    pub volume: [u8; 32],
    /// The blocks there are for it.
    pub available: u64,
}

/// What a new volume starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct New {
    /// The key of the directory hash, random.
    pub name_key: [u8; 16],
    pub epoch: u64,
    pub header_generation: u64,
    /// The date of the root directory.
    pub created: u64,
}

/// A volume in use. Changes wait in memory until [`Volume::commit`].
#[expect(
    missing_debug_implementations,
    reason = "it holds the keys, which are never formatted"
)]
pub struct Volume<D> {
    device: D,
    keys: Keys,
    identity: Identity,
    /// The superblock in force, with the bytes of a newer release.
    in_force: Box<Block>,
    /// The superblock of a commit that failed, which the disk may have taken.
    in_doubt: Option<Box<Block>>,
    current: Superblock,
    /// The superblock the next commit makes.
    next: Superblock,
    /// A transaction the disk may not have taken home yet.
    held: Option<Transaction>,
    nodes: nodes::Checked,
    /// Changed blocks, which go through the journal.
    changed: BTreeMap<u64, Box<Block>>,
    /// The tags of blocks written straight to free places, and of freed ones.
    tags: BTreeMap<u64, Tag>,
    /// The tree nodes that the next commit changes.
    path: BTreeSet<u64>,
    /// Whether blocks were written that no flush has made safe.
    unsafe_writes: bool,
    /// Whether the disk refused blocks written straight to their places, so
    /// what they hold is unknown and the changes cannot be kept.
    half_written: bool,
    /// Whether a commit failed, so only the disk knows what is in force.
    failed: bool,
}

impl<D: Device> Volume<D> {
    /// Makes a volume with an empty root directory, whatever the disk held.
    ///
    /// # Errors
    ///
    /// [`Error::Device`] when the disk refuses, and [`Error::TooLarge`] when
    /// no volume fits in what is available.
    pub fn create(device: D, keys: Keys, identity: Identity, new: &New) -> Result<Self, Error> {
        let blocks = groups::volume_blocks(identity.available).ok_or(Error::TooLarge)?;
        let space = Space::new(blocks, Journal::for_volume(blocks)).ok_or(Error::TooLarge)?;
        let first_inodes = space.journal().blocks().end;
        let empty = new_superblock(space, identity, new, first_inodes);
        let mut volume = Self::with(device, keys, identity, zeros(), &empty);
        volume.put(first_inodes, &new_inodes(new.created))?;
        let mut used = space.new_bitmap(first_inodes);
        mark_used(&mut used, first_inodes);
        volume.put(bitmap(first_inodes), &used)?;
        volume.commit()?;
        Ok(volume)
    }

    /// Opens a volume, without writing to the disk: a commit that a power loss
    /// cut short is read from memory, and the first change finishes it.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] when it is not the volume of `identity` or has a
    /// feature this release does not know, and [`Error::Device`] when the disk
    /// refuses.
    pub fn mount(mut device: D, keys: Keys, identity: Identity) -> Result<Self, Error> {
        let found = commit::load(&mut device, &keys, &identity)?;
        let mut volume = Self::with(device, keys, identity, found.first, &found.superblock);
        volume.held = found.transaction;
        Ok(volume)
    }

    fn with(
        device: D,
        keys: Keys,
        identity: Identity,
        in_force: Box<Block>,
        superblock: &Superblock,
    ) -> Self {
        Self {
            device,
            keys,
            identity,
            in_force,
            in_doubt: None,
            current: *superblock,
            next: *superblock,
            held: None,
            nodes: nodes::Checked::new(),
            changed: BTreeMap::new(),
            tags: BTreeMap::new(),
            path: BTreeSet::new(),
            unsafe_writes: false,
            half_written: false,
            failed: false,
        }
    }

    /// The superblock with the changes made since the last commit.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::mount`], after a commit that failed.
    pub fn superblock(&mut self) -> Result<&Superblock, Error> {
        self.recover()?;
        Ok(&self.next)
    }

    /// The superblock, to change what the next commit writes in it. The commit
    /// itself sets its generation, root and digest, and refuses a superblock
    /// that would not mount or is of another size.
    ///
    /// # Errors
    ///
    /// [`Error::ReadOnly`], and [`Error::Device`] when the disk refuses.
    pub fn superblock_mut(&mut self) -> Result<&mut Superblock, Error> {
        self.check_writable()?;
        Ok(&mut self.next)
    }

    /// Reads `block`, which holds data or is a bitmap.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] when the disk returns other bytes than were written.
    pub fn read(&mut self, block: u64, content: &mut Block) -> Result<(), Error> {
        self.recover()?;
        self.check_place(block)?;
        if let Some(changed) = self.changed.get(&block) {
            *content = **changed;
            return Ok(());
        }
        let tag = match self.tags.get(&block) {
            Some(tag) => *tag,
            None => self.tag_in_force(block)?,
        };
        if tag == NO_TAG && block == bitmap(block) {
            *content = *self.current.space.new_bitmap(block);
            return Ok(());
        }
        self.read_checked(block, &tag, content)
    }

    /// Reads the blocks from `first` on, those the disk has in one request.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::read`].
    pub fn read_run(&mut self, first: u64, contents: &mut [Block]) -> Result<(), Error> {
        let end = first.checked_add(contents.len() as u64).ok_or(CORRUPT)?;
        self.recover()?;
        if self.held.is_some() || self.changed.range(first..end).next().is_some() {
            let mut blocks = (first..end).zip(contents);
            return blocks.try_for_each(|(block, content)| self.read(block, content));
        }
        let mut tags = Vec::with_capacity(contents.len());
        for block in first..end {
            self.check_place(block)?;
            tags.push(match self.tags.get(&block) {
                Some(tag) => *tag,
                None => self.tag_in_force(block)?,
            });
        }
        if !self.device.read(first, contents) {
            return Err(Error::Device);
        }
        for ((block, content), tag) in (first..end).zip(contents).zip(&tags) {
            self.open(block, tag, content)?;
        }
        Ok(())
    }

    /// Changes `block` in the next commit, through the journal.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] when the commit has no room for it, and nothing
    /// changes.
    pub fn put(&mut self, block: u64, content: &Block) -> Result<(), Error> {
        let own = usize::from(!self.changed.contains_key(&block));
        self.reserve([block], own)?;
        self.tags.remove(&block);
        self.changed.insert(block, Box::new(*content));
        Ok(())
    }

    /// Like [`Volume::put`], for a block that was free.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::put`], and [`Error::Refused`] when the block is in use
    /// in the volume in force.
    pub fn put_new(&mut self, block: u64, content: &Block) -> Result<(), Error> {
        self.check_free(block)?;
        self.put(block, content)
    }

    /// Writes `contents` from block `first` on, which become part of the volume
    /// with the next commit. The blocks must be free in the volume in force:
    /// a power loss before the commit may leave anything in them.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] when one of them is in use, [`Error::TooLarge`]
    /// when the commit has no room for their tags, and [`Error::Device`] when
    /// the disk refuses; the next commit then fails and forgets every change.
    pub fn write(&mut self, first: u64, contents: &[Block]) -> Result<(), Error> {
        let end = first.checked_add(contents.len() as u64);
        let numbers = first..end.ok_or(CORRUPT)?;
        self.recover()?;
        for block in numbers.clone() {
            self.check_free(block)?;
        }
        self.reserve(numbers.clone(), 0)?;
        let mut stored = contents.to_vec();
        for (number, block) in numbers.clone().zip(&mut stored) {
            self.keys.encrypt(number, block);
        }
        self.unsafe_writes = true;
        if !self.device.write(first, &stored) {
            self.half_written = true;
            return Err(Error::Device);
        }
        for (number, block) in numbers.zip(&stored) {
            self.changed.remove(&number);
            self.tags.insert(number, self.keys.tag(number, block));
        }
        Ok(())
    }

    /// Makes a `block` of data one never written, from the next commit on.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] when the commit has no room for it.
    pub fn free(&mut self, block: u64) -> Result<(), Error> {
        if block == bitmap(block) {
            return Err(CORRUPT);
        }
        self.reserve([block], 0)?;
        self.changed.remove(&block);
        self.tags.insert(block, NO_TAG);
        Ok(())
    }

    #[cfg(test)]
    pub(super) const fn device(&mut self) -> &mut D {
        &mut self.device
    }

    #[cfg(test)]
    pub(super) fn into_device(self) -> D {
        self.device
    }

    /// The blocks the next commit still has room for, with the tree nodes above
    /// them.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::superblock`].
    pub fn room(&mut self) -> Result<usize, Error> {
        let slots = self.superblock()?.space.journal().slots() as usize;
        let used = self.changed.len().saturating_add(self.path.len());
        Ok(slots.saturating_sub(used).saturating_sub(1))
    }

    /// Forgets every change since the last commit.
    pub fn abort(&mut self) {
        self.changed.clear();
        self.tags.clear();
        self.path.clear();
        self.half_written = false;
        self.next = self.current;
    }

    /// Refuses a block of the volume that is in use.
    fn check_free(&mut self, block: u64) -> Result<(), Error> {
        self.check_place(block)?;
        if self.tag_in_force(block)? != NO_TAG || block == bitmap(block) {
            return Err(CORRUPT);
        }
        Ok(())
    }

    /// Whether the volume can take changes now.
    fn check_writable(&mut self) -> Result<(), Error> {
        self.recover()?;
        if self.current.flags.access() != Ok(Access::Write) {
            return Err(Error::ReadOnly);
        }
        if self.held.is_some() && !self.land() {
            return Err(Error::Device);
        }
        Ok(())
    }

    /// Makes room in the next commit for the tags of `blocks` and for `own` more
    /// slots, or changes nothing.
    fn reserve(&mut self, blocks: impl IntoIterator<Item = u64>, own: usize) -> Result<(), Error> {
        self.check_writable()?;
        let top = levels(self.current.space.blocks());
        let mut above = BTreeSet::new();
        for block in blocks {
            self.check_place(block)?;
            above.extend((0..top).map(|level| tree_node(level, block)));
        }
        let new = above.difference(&self.path).count();
        let used = [1, self.changed.len(), self.path.len(), new, own];
        if used.iter().sum::<usize>() > self.current.space.journal().slots() as usize {
            return Err(Error::TooLarge);
        }
        self.path.extend(above);
        Ok(())
    }

    /// Refuses a block that is neither data nor a bitmap of the volume.
    fn check_place(&self, block: u64) -> Result<(), Error> {
        let space = self.current.space;
        let is_bitmap = block == bitmap(block) && block < space.blocks();
        if is_bitmap || space.holds_data(block, 1) {
            Ok(())
        } else {
            Err(CORRUPT)
        }
    }

    /// The tag of `block` in the volume in force.
    fn tag_in_force(&mut self, block: u64) -> Result<Tag, Error> {
        let leaf = self.node(0, block)?;
        Ok(tag_of(leaf, 0, block))
    }

    /// The tree node of `level` on the way to `block`, in the volume in force.
    fn node(&mut self, level: u32, block: u64) -> Result<&Block, Error> {
        let top = levels(self.current.space.blocks());
        let known = (level..top).find_map(|at| {
            let node = self.nodes.get(tree_node(at, block))?;
            Some((at, tag_of(node, at, block)))
        });
        let (known, mut tag) = known.unwrap_or((top, self.current.root));
        for at in (level..known).rev() {
            let node = tree_node(at, block);
            let mut content = zeros();
            self.read_checked(node, &tag, &mut content)?;
            tag = tag_of(&content, at, block);
            self.nodes.keep(node, content);
        }
        self.nodes.get(tree_node(level, block)).ok_or(CORRUPT)
    }

    /// Reads block `number`, whose tag is `tag`.
    fn read_checked(&mut self, number: u64, tag: &Tag, content: &mut Block) -> Result<(), Error> {
        if *tag == NO_TAG {
            *content = [0; BLOCK];
            return Ok(());
        }
        let held = self.held.as_ref().and_then(|held| held.block(number));
        if let Some(stored) = held {
            *content = *stored;
        } else if !self.device.read(number, core::slice::from_mut(content)) {
            return Err(Error::Device);
        }
        self.open(number, tag, content)
    }

    /// Checks and decrypts what the disk has in block `number`, whose tag is
    /// `tag`.
    fn open(&self, number: u64, tag: &Tag, content: &mut Block) -> Result<(), Error> {
        if *tag == NO_TAG {
            *content = [0; BLOCK];
            return Ok(());
        }
        if !self.keys.is_genuine(number, content, tag) {
            *content = [0; BLOCK];
            return Err(CORRUPT);
        }
        self.keys.decrypt(number, content);
        Ok(())
    }
}

/// The superblock of an empty volume, before its first commit.
fn new_superblock(space: Space, identity: Identity, new: &New, first_inodes: u64) -> Superblock {
    let inodes = Extent {
        logical: 0,
        physical: first_inodes,
        len: 1,
        unwritten: false,
    };
    Superblock {
        space,
        flags: Flags::default(),
        suite: identity.suite,
        volume: identity.volume,
        name_key: new.name_key,
        generation: 0,
        epoch: new.epoch,
        header_generation: new.header_generation,
        first_unfinished: 0,
        first_free: 2,
        inodes: PER_BLOCK as u64,
        root: NO_TAG,
        digest: NO_TAG,
        inode_file: Inode {
            kind: Kind::File,
            size: BLOCK as u64,
            created: new.created,
            content_changed: new.created,
            inode_changed: new.created,
            extents: [Some(inodes), None],
            ..Inode::default()
        },
    }
}

/// The first block of the inode file: number 0, which is never used, the root
/// directory, and the others free.
fn new_inodes(created: u64) -> Box<Block> {
    let mut block = zeros();
    let raw = block.as_chunks_mut::<INODE>().0;
    for (number, raw) in (0_u64..).zip(raw) {
        let inode = match number {
            0 => Inode::default(),
            1 => Inode {
                kind: Kind::Directory,
                generation: 1,
                created,
                content_changed: created,
                inode_changed: created,
                ..Inode::default()
            },
            _ => Inode {
                next: match number.saturating_add(1) {
                    after if after < PER_BLOCK as u64 => after,
                    _ => 0,
                },
                ..Inode::default()
            },
        };
        inode.encode(raw);
    }
    block
}

#[cfg(test)]
mod power_cuts;
#[cfg(test)]
pub(super) mod tests;
