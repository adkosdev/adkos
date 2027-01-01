//! What small files made aside hold, in memory until they are placed, so that
//! the disk takes each of them in one commit instead of one for every change.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/aside_props.rs::what_is_aside_is_never_seen_half_placed`

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::super::BLOCK;
use super::super::extents::Owner;
use super::super::inode::{INLINE, Inode, Kind, PER_BLOCK};
use super::super::volume::Error;
use super::operations::new_inode;

/// The most bytes that a file made aside holds in memory. Any journal holds
/// the commit that writes them, also when each block is in another group.
pub const MAX_DRAFT: usize = 64 << 10;
/// The most bytes that all of them hold in memory together, in whole blocks.
pub const MAX_DRAFTS: usize = 4 * MAX_DRAFT;
/// The handles of files made aside are from this number on, where no volume has
/// an inode, and all of one generation.
const FIRST: u64 = 1 << 63;
const GENERATION: u64 = 1;

/// Whether a handle is of a file made aside.
pub(super) const fn is_draft(owner: Owner) -> bool {
    owner.inode >= FIRST
}

/// The files made aside, by the number of their handle.
#[derive(Debug, Default)]
pub(super) struct Drafts {
    all: BTreeMap<u64, Draft>,
    made: u64,
}

/// Where a file made aside is.
#[derive(Debug)]
enum Draft {
    InMemory(Content),
    OnDisk(Owner),
}

/// A file in memory.
#[derive(Debug)]
pub(super) struct Content {
    pub bytes: Vec<u8>,
    pub created: u64,
    pub modified: u64,
    pub changed: u64,
}

impl Content {
    fn inode(&self) -> Inode {
        Inode {
            generation: GENERATION,
            size: self.bytes.len() as u64,
            content_changed: self.modified,
            inode_changed: self.changed,
            ..new_inode(Kind::Orphan, self.created)
        }
    }

    /// Copies the bytes from `offset` on, and gives how many there were.
    pub(super) fn read(&self, offset: u64, buffer: &mut [u8]) -> usize {
        let from = usize::try_from(offset).unwrap_or(usize::MAX);
        let bytes = self.bytes.get(from..).unwrap_or_default();
        let pairs = buffer.iter_mut().zip(bytes);
        pairs.map(|(to, byte)| *to = *byte).count()
    }

    /// Writes `data` from `offset` on, which the limits hold.
    pub(super) fn write(&mut self, offset: u64, data: &[u8], now: u64) {
        if data.is_empty() {
            return;
        }
        let from = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = from.saturating_add(data.len());
        self.set_len(end.max(self.bytes.len()));
        if let Some(place) = self.bytes.get_mut(from..end) {
            place.copy_from_slice(data);
        }
        (self.modified, self.changed) = (now, now);
    }

    /// Cuts it to `size` bytes, which the limits hold, or makes it longer with
    /// zeros.
    pub(super) fn resize(&mut self, size: u64, now: u64) {
        self.set_len(usize::try_from(size).unwrap_or(0));
        (self.modified, self.changed) = (now, now);
    }

    /// Keeps the memory of the blocks that `len` bytes take, and no more.
    fn set_len(&mut self, len: usize) {
        let whole = len.next_multiple_of(BLOCK);
        self.bytes.truncate(len);
        self.bytes.shrink_to(whole);
        self.bytes
            .reserve_exact(whole.saturating_sub(self.bytes.len()));
        self.bytes.resize(len, 0);
    }
}

impl Drafts {
    /// Adds an empty file, and gives its handle.
    pub(super) fn add(&mut self, now: u64) -> Owner {
        let owner = Owner {
            inode: FIRST.saturating_add(self.made),
            generation: GENERATION,
        };
        self.made = self.made.saturating_add(1);
        let content = Content {
            bytes: Vec::new(),
            created: now,
            modified: now,
            changed: now,
        };
        self.keep(owner, content);
        owner
    }

    /// How many are in memory.
    pub(super) fn in_memory(&self) -> usize {
        self.contents().count()
    }

    fn contents(&self) -> impl Iterator<Item = &Content> {
        self.all.values().filter_map(|draft| match draft {
            Draft::InMemory(content) => Some(content),
            Draft::OnDisk(_) => None,
        })
    }

    /// Whether the file of `owner` is in memory and may hold `size` bytes there.
    pub(super) fn may_hold(&self, owner: Owner, size: u64) -> bool {
        let Some(content) = self.content(owner) else {
            return false;
        };
        let held: usize = self.contents().map(blocks).sum();
        let others = held.saturating_sub(blocks(content));
        let most = (MAX_DRAFTS / BLOCK).saturating_sub(others);
        size <= MAX_DRAFT as u64 && size.div_ceil(BLOCK as u64) <= most as u64
    }

    /// The blocks that the disk needs at most to take every file in memory: for
    /// what they hold, for a tree of the extents of each that has more than an
    /// inode names, and for their inodes and the tree of these.
    pub(super) fn reserved(&self) -> usize {
        let held = self.contents().map(|content| {
            let blocks = blocks(content);
            blocks.saturating_add(usize::from(blocks > INLINE))
        });
        let inodes = self.in_memory().div_ceil(PER_BLOCK);
        let tree = usize::from(inodes != 0);
        held.sum::<usize>()
            .saturating_add(inodes)
            .saturating_add(tree)
    }

    /// The file of `owner`, if it is in memory.
    pub(super) fn content(&self, owner: Owner) -> Option<&Content> {
        match self.all.get(&owner.inode) {
            Some(Draft::InMemory(content)) if owner.generation == GENERATION => Some(content),
            _ => None,
        }
    }

    /// As [`Self::content`], to change it.
    pub(super) fn content_mut(&mut self, owner: Owner) -> Option<&mut Content> {
        match self.all.get_mut(&owner.inode) {
            Some(Draft::InMemory(content)) if owner.generation == GENERATION => Some(content),
            _ => None,
        }
    }

    /// The inode of the file of `owner`, if it is in memory.
    pub(super) fn inode(&self, owner: Owner) -> Option<Inode> {
        self.content(owner).map(Content::inode)
    }

    /// Makes the file of `owner`, in memory, `size` bytes long if it is shorter,
    /// and gives how long it was.
    pub(super) fn grow(&mut self, owner: Owner, size: u64) -> usize {
        let Some(content) = self.content_mut(owner) else {
            return 0;
        };
        let len = content.bytes.len();
        content.set_len(len.max(usize::try_from(size).unwrap_or(0)));
        len
    }

    /// Cuts the file of `owner`, in memory, to `len` bytes.
    pub(super) fn cut(&mut self, owner: Owner, len: usize) {
        if let Some(content) = self.content_mut(owner) {
            content.set_len(len);
        }
    }

    /// Takes out the file of `owner`, if it is in memory, until [`Self::keep`]
    /// or [`Self::move_to`].
    pub(super) fn take(&mut self, owner: Owner) -> Option<Content> {
        self.content(owner)?;
        match self.all.remove(&owner.inode) {
            Some(Draft::InMemory(content)) => Some(content),
            _ => None,
        }
    }

    /// Notes that the file of `owner` is in memory and holds `content`.
    pub(super) fn keep(&mut self, owner: Owner, content: Content) {
        self.all.insert(owner.inode, Draft::InMemory(content));
    }

    /// Notes that the file of `owner` is on the disk from now on, as `there`.
    pub(super) fn move_to(&mut self, owner: Owner, there: Owner) {
        self.all.insert(owner.inode, Draft::OnDisk(there));
    }

    /// The handle on the disk of the file of `owner`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] for a file made aside that is in memory or no longer
    /// there.
    pub(super) fn on_disk(&self, owner: Owner) -> Result<Owner, Error> {
        match self.all.get(&owner.inode) {
            _ if !is_draft(owner) => Ok(owner),
            Some(Draft::OnDisk(there)) if owner.generation == GENERATION => Ok(*there),
            _ => Err(Error::NotFound),
        }
    }

    /// Forgets the file of `owner`.
    pub(super) fn end(&mut self, owner: Owner) {
        if owner.generation == GENERATION {
            self.all.remove(&owner.inode);
        }
    }
}

/// The blocks that `content` takes.
fn blocks(content: &Content) -> usize {
    content.bytes.len().div_ceil(BLOCK)
}
