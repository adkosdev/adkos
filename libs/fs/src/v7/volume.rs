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
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use changes::{Change, Changes};
use commit::Transaction;
use log::Log;

mod changes;
mod commit;
mod log;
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
    /// Tells the disk that nothing needs what `len` blocks from `first` on
    /// hold, so it may erase them. A write after it stays. The disk may ignore
    /// it.
    fn discard(&mut self, first: u64, len: u64);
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
    /// The next file made will have another handle than the one given.
    OtherHandle,
    NotEmpty,
    NotDirectory,
    IsDirectory,
    /// The content does not come as that file keeps it: encrypted and in whole
    /// blocks if it has a key of its own, and in clear otherwise.
    WrongContent,
    BadName,
    /// As many files are aside as may be.
    TooManyAside,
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
    /// The blocks the volume has after the next commit.
    space: Space,
    /// A transaction the disk may not have taken home yet.
    held: Option<Transaction>,
    nodes: nodes::Checked,
    /// What the logical commits since the superblock in force changed, which
    /// the next block commit carries out.
    logged: Changes,
    /// What changed since the last commit.
    pending: Changes,
    /// Where the logical commits known to be safe end.
    log_end: log::Next,
    log_use: LogUse,
    /// The log as the disk had it, until it is carried out.
    found: Option<Log>,
    state: State,
    /// Whether blocks were written that no flush has made safe.
    unsafe_writes: bool,
    /// Whether the disk refused blocks written straight to their places, so
    /// what they hold is unknown and the changes cannot be kept.
    half_written: bool,
    /// Whether nothing is written until the next mount.
    only_read: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    InUse,
    /// The changes of the log are being made again, in memory only.
    Replaying,
    /// A commit failed, so only the disk knows what is in force.
    Failed,
}

/// Whether the log takes more: not before a block commit, once it was read, so
/// no block of it is written twice under one generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogUse {
    Open,
    /// The disk had none.
    Closed,
    /// The disk had one, which only a block commit makes stale.
    Old,
}

impl LogUse {
    fn after_reading(log: &Log) -> Self {
        if log.is_empty() {
            Self::Closed
        } else {
            Self::Old
        }
    }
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
        let (log, log_end) = log::load(&mut device, &keys, &found, None)?;
        let mut volume = Self::with(device, keys, identity, found.first, &found.superblock);
        volume.held = found.transaction;
        volume.unsafe_writes = !log.is_empty();
        volume.log_use = LogUse::after_reading(&log);
        volume.found = Some(log);
        volume.log_end = log_end;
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
            log_end: log::Next::after(&in_force),
            log_use: LogUse::Closed,
            in_force,
            in_doubt: None,
            current: *superblock,
            space: superblock.space,
            held: None,
            nodes: nodes::Checked::new(),
            logged: Changes::on(superblock),
            pending: Changes::on(superblock),
            found: None,
            state: State::InUse,
            unsafe_writes: false,
            half_written: false,
            only_read: false,
        }
    }

    /// Writes nothing more to the disk, whatever it would take, and forgets
    /// every change since the last commit: from here on a change is answered
    /// [`Error::ReadOnly`].
    pub(super) fn only_read(&mut self) {
        self.abort();
        self.only_read = true;
    }

    /// Whether [`Self::only_read`] was asked.
    pub(super) const fn is_only_read(&self) -> bool {
        self.only_read
    }

    /// The superblock with the changes made since the last commit.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::mount`], after a commit that failed.
    pub fn superblock(&mut self) -> Result<&Superblock, Error> {
        self.recover()?;
        Ok(&self.pending.superblock)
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
        Ok(&mut self.pending.superblock)
    }

    /// Reads `block`, which holds data or is a bitmap.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] when the disk returns other bytes than were written.
    pub fn read(&mut self, block: u64, content: &mut Block) -> Result<(), Error> {
        self.recover()?;
        self.check_place(block)?;
        let tag = match self.change(block) {
            Some(Change::Content(changed)) => {
                *content = *changed;
                return Ok(());
            }
            Some(Change::Tag(tag)) => tag,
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
        let in_memory = [&self.logged, &self.pending]
            .iter()
            .any(|changes| changes.contents.range(first..end).next().is_some());
        if self.held.is_some() || in_memory {
            let mut blocks = (first..end).zip(contents);
            return blocks.try_for_each(|(block, content)| self.read(block, content));
        }
        let mut tags = Vec::with_capacity(contents.len());
        for block in first..end {
            self.check_place(block)?;
            tags.push(match self.change(block) {
                Some(Change::Tag(tag)) => tag,
                _ => self.tag_in_force(block)?,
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
        let is_new = [&self.logged, &self.pending]
            .iter()
            .all(|changes| !changes.contents.contains_key(&block));
        let own = usize::from(is_new);
        self.reserve([block], own)?;
        self.pending.put(block, Box::new(*content));
        Ok(())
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
            self.pending.tag(number, self.keys.tag(number, block));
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
        self.pending.tag(block, NO_TAG);
        Ok(())
    }

    /// Makes the volume take the whole of what its header says it has, which
    /// loses nothing: a volume never shrinks. The changes since the last commit
    /// go in a commit before it. The answer says whether it grew.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::commit`].
    pub fn grow(&mut self) -> Result<bool, Error> {
        self.check_writable()?;
        let old = self.current.space;
        let blocks = groups::volume_blocks(self.identity.available).ok_or(CORRUPT)?;
        if blocks == old.blocks() {
            return Ok(false);
        }
        self.commit()?;
        let space = Space::new(blocks, old.journal()).ok_or(CORRUPT)?;
        self.open_last_group(space)?;
        (self.space, self.pending.superblock.space) = (space, space);
        self.commit()?;
        Ok(true)
    }

    /// Frees the blocks that `space` adds to the last group, in its bitmap if
    /// it was ever used. When that bitmap or its tag is damaged the group has none
    /// free.
    fn open_last_group(&mut self, space: Space) -> Result<(), Error> {
        let old = self.current.space;
        let last = bitmap(old.blocks().saturating_sub(1));
        self.nodes.forget();
        match self.tag_in_force(last) {
            Ok(NO_TAG) | Err(Error::Refused(_)) => return Ok(()),
            tag => tag?,
        };
        let mut used = zeros();
        match self.read(last, &mut used) {
            Err(Error::Refused(_)) => return Ok(()),
            read => read?,
        }
        let (before, after) = (old.new_bitmap(last), space.new_bitmap(last));
        for ((byte, before), after) in used.iter_mut().zip(before).zip(after) {
            *byte &= !(before & !after);
        }
        self.put(last, &used)
    }

    /// Tells the disk that it may erase blocks that hold nothing in the volume in
    /// force.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] when one of them is in use or there is none, with
    /// nothing discarded, and those of [`Volume::commit`].
    pub fn discard(&mut self, first: u64, len: u64) -> Result<(), Error> {
        self.check_writable()?;
        if len == 0 {
            return Err(CORRUPT);
        }
        for block in first..first.checked_add(len).ok_or(CORRUPT)? {
            self.check_free(block)?;
            if self.pending.get(block).is_some() {
                return Err(CORRUPT);
            }
        }
        self.device.discard(first, len);
        Ok(())
    }

    /// The disk of the volume, for what lies outside it.
    pub const fn device(&mut self) -> &mut D {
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
        Ok(slots.saturating_sub(self.logged.slots(&self.pending)))
    }

    /// Forgets every change since the last commit.
    pub fn abort(&mut self) {
        self.pending = Changes::on(&self.logged.superblock);
        self.half_written = false;
        self.space = self.current.space;
    }

    /// Whether anything changed since the last commit.
    pub(super) fn is_changed(&self) -> bool {
        !self.pending.is_empty(&self.logged.superblock)
    }

    /// What `block` is since the superblock in force, if it changed.
    fn change(&self, block: u64) -> Option<Change<'_>> {
        self.pending.get(block).or_else(|| self.logged.get(block))
    }

    /// Refuses a block that a power loss could still bring back, or that is not
    /// for data.
    fn check_free(&mut self, block: u64) -> Result<(), Error> {
        if self.is_free(block)? {
            Ok(())
        } else {
            Err(CORRUPT)
        }
    }

    /// Whether `block` is for data and holds none in the volume in force nor in
    /// the log.
    pub(super) fn is_free(&mut self, block: u64) -> Result<bool, Error> {
        let may_hold = self.check_place(block).is_ok()
            && block != bitmap(block)
            && self.logged.get(block).is_none();
        Ok(may_hold && self.tag_in_force(block)? == NO_TAG)
    }

    /// Whether the volume can take changes now. A replay changes only what is in
    /// memory.
    pub(super) fn check_writable(&mut self) -> Result<(), Error> {
        self.recover()?;
        if self.state == State::Replaying {
            return Ok(());
        }
        if self.only_read || self.current.flags.access() != Ok(Access::Write) {
            return Err(Error::ReadOnly);
        }
        if self.held.is_some() && !self.land() {
            return Err(Error::Device);
        }
        Ok(())
    }

    /// Makes room in the next commit for the tags of `blocks` and for `own` more
    /// slots, or changes nothing. Damage to those tags is met here, so that no
    /// change goes in the log that a block commit cannot carry out.
    fn reserve(&mut self, blocks: impl IntoIterator<Item = u64>, own: usize) -> Result<(), Error> {
        self.check_writable()?;
        let top = levels(self.current.space.blocks());
        let mut above = BTreeSet::new();
        for block in blocks {
            self.check_place(block)?;
            self.check_way(block, top)?;
            above.extend((0..top).map(|level| tree_node(level, block)));
        }
        above.retain(|node| !self.logged.path.contains(node));
        let new = above.difference(&self.pending.path).count();
        let used = [self.logged.slots(&self.pending), new, own];
        if used.iter().sum::<usize>() > self.current.space.journal().slots() as usize {
            return Err(Error::TooLarge);
        }
        self.pending.path.extend(above);
        Ok(())
    }

    /// Refuses a block with damage in the tree nodes of the levels below `top` on
    /// the way to it. None stays in memory then, or it would hide the damage
    /// above it from whoever looks for another block.
    fn check_way(&mut self, block: u64, top: u32) -> Result<(), Error> {
        for level in 0..top {
            if let Err(error) = self.node(level, block) {
                self.nodes.forget();
                return Err(error);
            }
        }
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
