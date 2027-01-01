//! What small files made aside hold, in memory until they are placed, and the
//! end of the larger ones, so that the disk takes each of them in one commit
//! instead of one for every change.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/aside_props.rs::what_is_aside_is_never_seen_half_placed`

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::Range;

use super::super::extents::{MAX_LEVEL, Owner};
use super::super::inode::{INLINE, Inode, Kind, PER_BLOCK};
use super::super::volume::Error;
use super::super::{BLOCK, MAX_FILE};
use super::content::place;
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

/// What the disk has of a file whose end is in memory.
#[derive(Debug)]
pub(super) struct Before {
    pub there: Owner,
    pub size: u64,
    /// The levels of its tree of extents, if it has one.
    pub levels: Option<u8>,
}

impl Before {
    /// The most nodes that the extents of [`MAX_DRAFT`] bytes add to its tree: a
    /// first one, or one in each level, where a node that splits in two has room
    /// for all of them, and a new top while there may be one.
    fn new_nodes(&self) -> usize {
        let levels = self.levels.unwrap_or(0).min(MAX_LEVEL);
        usize::from(levels).saturating_add(1)
    }
}

/// A file in memory, or its end.
#[derive(Debug)]
pub(super) struct Content {
    /// What comes before `bytes`, when they are only the end.
    pub before: Option<Before>,
    pub bytes: Vec<u8>,
    pub created: u64,
    pub modified: u64,
    pub changed: u64,
}

impl Content {
    /// Where its bytes start in the file.
    pub(super) fn start(&self) -> u64 {
        self.before.as_ref().map_or(0, |before| before.size)
    }

    /// Which of its bytes is the one at `offset` of the file.
    fn index(&self, offset: u64) -> usize {
        usize::try_from(offset.saturating_sub(self.start())).unwrap_or(usize::MAX)
    }

    fn inode(&self) -> Inode {
        Inode {
            generation: GENERATION,
            size: self.start().saturating_add(self.bytes.len() as u64),
            content_changed: self.modified,
            inode_changed: self.changed,
            ..new_inode(Kind::Orphan, self.created)
        }
    }

    /// Copies the bytes from `offset` on, and gives how many there were.
    pub(super) fn read(&self, offset: u64, buffer: &mut [u8]) -> usize {
        let from = self.index(offset);
        let bytes = self.bytes.get(from..).unwrap_or_default();
        let pairs = buffer.iter_mut().zip(bytes);
        pairs.map(|(to, byte)| *to = *byte).count()
    }

    /// Writes `data` from `offset` on, which the limits hold.
    pub(super) fn write(&mut self, offset: u64, data: &[u8], now: u64) {
        if data.is_empty() {
            return;
        }
        let from = self.index(offset);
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
        self.set_len(self.index(size));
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
            before: None,
            bytes: Vec::new(),
            created: now,
            modified: now,
            changed: now,
        };
        self.keep(owner, content);
        owner
    }

    /// How many are whole in memory.
    pub(super) fn in_memory(&self) -> usize {
        let whole = self.contents().filter(|content| content.before.is_none());
        whole.count()
    }

    fn contents(&self) -> impl Iterator<Item = &Content> {
        self.all.values().filter_map(|draft| match draft {
            Draft::InMemory(content) => Some(content),
            Draft::OnDisk(_) => None,
        })
    }

    /// Whether the file of `owner` is in memory, and may have `bytes` there.
    pub(super) fn may_hold(&self, owner: Owner, bytes: &Range<u64>) -> bool {
        let Some(content) = self.content(owner) else {
            return false;
        };
        let held: usize = self.contents().map(blocks).sum();
        let others = held.saturating_sub(blocks(content));
        let most = (MAX_DRAFTS / BLOCK).saturating_sub(others);
        let len = content.index(bytes.end);
        let fits = len <= MAX_DRAFT && len.div_ceil(BLOCK) <= most;
        fits && bytes.start >= content.start() && bytes.end <= MAX_FILE
    }

    /// The blocks that the disk needs at most to take every file in memory: for
    /// what they hold, for a tree of the extents of each that has more than an
    /// inode names, or what the one on the disk grows, and for the inodes of
    /// those not there yet and the tree of these.
    pub(super) fn reserved(&self) -> usize {
        let held = self.contents().map(|content| {
            let blocks = new_blocks(content);
            blocks.saturating_add(match &content.before {
                None => usize::from(blocks > INLINE),
                Some(before) => before.new_nodes(),
            })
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
        self.content(owner)?;
        match self.all.get_mut(&owner.inode) {
            Some(Draft::InMemory(content)) => Some(content),
            _ => None,
        }
    }

    /// The inode of the file of `owner`, if it is in memory.
    pub(super) fn inode(&self, owner: Owner) -> Option<Inode> {
        self.content(owner).map(Content::inode)
    }

    /// Makes the file of `owner`, in memory, `size` bytes long if it is shorter,
    /// and gives how many bytes were in memory.
    pub(super) fn grow(&mut self, owner: Owner, size: u64) -> usize {
        let Some(content) = self.content_mut(owner) else {
            return 0;
        };
        let len = content.bytes.len();
        content.set_len(len.max(content.index(size)));
        len
    }

    /// Cuts what is in memory of the file of `owner` to `len` bytes.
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

    /// Notes that the file of `owner`, or its end, is in memory as `content`.
    pub(super) fn keep(&mut self, owner: Owner, content: Content) {
        self.all.insert(owner.inode, Draft::InMemory(content));
    }

    /// Notes that all the file of `owner` is on the disk from now on, as `there`.
    pub(super) fn move_to(&mut self, owner: Owner, there: Owner) {
        self.all.insert(owner.inode, Draft::OnDisk(there));
    }

    /// The handle on the disk of the file of `owner`, which may have its end in
    /// memory.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] for a file made aside that is whole in memory or no
    /// longer there.
    pub(super) fn on_disk(&self, owner: Owner) -> Result<Owner, Error> {
        if !is_draft(owner) {
            return Ok(owner);
        }
        let draft = self.all.get(&owner.inode);
        let there = match draft.filter(|_| owner.generation == GENERATION) {
            Some(Draft::OnDisk(there)) => Some(*there),
            Some(Draft::InMemory(content)) => content.before.as_ref().map(|before| before.there),
            None => None,
        };
        there.ok_or(Error::NotFound)
    }

    /// Forgets the file of `owner`.
    pub(super) fn end(&mut self, owner: Owner) {
        if owner.generation == GENERATION {
            self.all.remove(&owner.inode);
        }
    }
}

/// The blocks of the disk that `content` may take, as it need not start with one.
fn new_blocks(content: &Content) -> usize {
    if content.bytes.is_empty() {
        return 0;
    }
    let before = place(content.start());
    before.saturating_add(content.bytes.len()).div_ceil(BLOCK)
}

/// The blocks of memory that `content` takes.
fn blocks(content: &Content) -> usize {
    content.bytes.len().div_ceil(BLOCK)
}
