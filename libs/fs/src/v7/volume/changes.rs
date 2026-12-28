//! Changes that are only in memory: those of the next commit, and under them
//! those that only the log has on the disk.
//!
//! Attack: `fuzz fs_v7_volume`

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};

use super::super::Block;
use super::super::crypt::Tag;
use super::super::superblock::Superblock;

/// What a block becomes.
#[derive(Clone, Copy)]
pub(super) enum Change<'c> {
    /// This content, which goes through the journal.
    Content(&'c Block),
    /// What was written straight to its free place, under this tag, or freed.
    Tag(Tag),
}

pub(super) struct Changes {
    pub superblock: Superblock,
    /// Changed blocks, which go through the journal.
    pub contents: BTreeMap<u64, Box<Block>>,
    /// The tags of blocks written straight to free places, and of freed ones.
    pub tags: BTreeMap<u64, Tag>,
    /// The tree nodes above all those blocks.
    pub path: BTreeSet<u64>,
}

impl Changes {
    /// None yet, on top of `superblock`.
    pub const fn on(superblock: &Superblock) -> Self {
        Self {
            superblock: *superblock,
            contents: BTreeMap::new(),
            tags: BTreeMap::new(),
            path: BTreeSet::new(),
        }
    }

    pub fn get(&self, block: u64) -> Option<Change<'_>> {
        let content = self.contents.get(&block);
        content
            .map(|content| Change::Content(content))
            .or_else(|| self.tags.get(&block).map(|tag| Change::Tag(*tag)))
    }

    /// Whether these change anything `on` a volume of that superblock.
    pub fn is_empty(&self, on: &Superblock) -> bool {
        self.contents.is_empty() && self.tags.is_empty() && self.superblock == *on
    }

    /// The slots of a block commit that these and the `later` ones take, each
    /// block once, and the superblock.
    pub fn slots(&self, later: &Self) -> usize {
        let contents = later.contents.keys();
        let contents = contents.filter(|block| !self.contents.contains_key(block));
        let new = contents
            .count()
            .saturating_add(later.path.difference(&self.path).count());
        let own = self.contents.len().saturating_add(self.path.len());
        own.saturating_add(new).saturating_add(1)
    }

    pub fn put(&mut self, block: u64, content: Box<Block>) {
        self.tags.remove(&block);
        self.contents.insert(block, content);
    }

    pub fn tag(&mut self, block: u64, tag: Tag) {
        self.contents.remove(&block);
        self.tags.insert(block, tag);
    }

    /// Makes `later` changes on top of these.
    pub fn add(&mut self, later: Self) {
        for (block, content) in later.contents {
            self.put(block, content);
        }
        for (block, tag) in later.tags {
            self.tag(block, tag);
        }
        self.path.extend(later.path);
        self.superblock = later.superblock;
    }
}
