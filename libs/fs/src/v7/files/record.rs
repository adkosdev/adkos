//! What an operation did, as entries of the log, so that a small one needs no
//! block commit.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/tree_props.rs::a_power_cut_keeps_whole_operations`

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::super::extents::PER_LEAF;
use super::super::inode::INLINE;
use super::super::log::Entry;

/// How the extents of a file grew since the last block commit.
#[derive(Clone, Copy)]
pub(super) struct Growth {
    /// The extents it had in its inode.
    inline: usize,
    /// The levels its tree had, if it has not been emptied since.
    levels: Option<u8>,
    pub had_tree: bool,
    /// Those added since, as if none could be joined.
    added: usize,
    /// The blocks that its trees took before it last had no extent left.
    before: usize,
}

impl Growth {
    pub const fn from(inline: usize, levels: Option<u8>) -> Self {
        Self {
            inline,
            levels,
            had_tree: levels.is_some(),
            added: 0,
            before: 0,
        }
    }

    /// The most blocks its trees took since then; `None` when one that was made
    /// since would split.
    fn nodes(self) -> Option<usize> {
        let now = if let Some(levels) = self.levels {
            usize::from(levels)
                .checked_add(1)?
                .checked_mul(self.added)?
        } else {
            match self.inline.checked_add(self.added)? {
                0..=INLINE => 0,
                count if count <= PER_LEAF => 1,
                _ => return None,
            }
        };
        self.before.checked_add(now)
    }

    /// The same file once it has no extent: the next ones start another tree.
    fn emptied(self) -> Option<Self> {
        let before = self.nodes()?;
        Some(Self {
            before,
            had_tree: self.had_tree,
            ..Self::from(0, None)
        })
    }
}

/// The blocks that carrying out the log takes where it finds them.
#[derive(Clone, Default)]
struct Chosen {
    /// Those of extent trees, by inode.
    files: BTreeMap<u64, Growth>,
    /// The nodes of directories and the blocks of the inode file.
    others: usize,
}

/// The entries since the last commit.
pub(super) struct Record {
    /// `None` once something was done that only a block commit can hold.
    entries: Option<Vec<u8>>,
    chosen: Chosen,
    /// What was chosen up to the last commit.
    committed: Chosen,
}

impl Record {
    pub fn new() -> Self {
        Self {
            entries: Some(Vec::new()),
            chosen: Chosen::default(),
            committed: Chosen::default(),
        }
    }

    pub fn add(&mut self, entry: &Entry) {
        if let Some(entries) = &mut self.entries {
            entry.encode(entries);
        }
    }

    /// Leaves what was done to a block commit.
    pub fn refuse(&mut self) {
        self.entries = None;
    }

    pub fn growth(&self, inode: u64) -> Option<Growth> {
        self.chosen.files.get(&inode).copied()
    }

    pub fn start_growth(&mut self, inode: u64, growth: Growth) {
        self.chosen.files.insert(inode, growth);
    }

    /// Counts an extent more in the file of `inode`.
    pub fn grow(&mut self, inode: u64) {
        if let Some(growth) = self.chosen.files.get_mut(&inode) {
            growth.added = growth.added.saturating_add(1);
        }
    }

    /// Notes that the file of `inode` has no extent left.
    pub fn empty(&mut self, inode: u64) {
        if let Some(growth) = self.chosen.files.get_mut(&inode)
            && let Some(emptied) = growth.emptied()
        {
            *growth = emptied;
        }
    }

    /// Counts `blocks` more of a directory or of the inode file.
    pub fn choose(&mut self, blocks: usize) {
        self.chosen.others = self.chosen.others.saturating_add(blocks);
    }

    /// The entries and the most blocks that carrying out the log then has to
    /// choose, or `None` when a block commit has to hold them.
    pub fn entries(&self) -> Option<(&[u8], usize)> {
        let entries = self.entries.as_ref().filter(|entries| !entries.is_empty());
        let trees = self.chosen.files.values().map(|growth| growth.nodes());
        let trees = trees.sum::<Option<usize>>()?;
        Some((entries?, trees.checked_add(self.chosen.others)?))
    }

    /// Starts again after a logical commit.
    pub fn keep(&mut self) {
        self.entries = Some(Vec::new());
        self.committed = self.chosen.clone();
    }

    /// Forgets what was done since the last commit.
    pub fn undo(&mut self) {
        self.entries = Some(Vec::new());
        self.chosen = self.committed.clone();
    }
}
