//! Where each block of the volume's own is. A volume is cut into groups of
//! 64 MiB, each with the same first blocks, so a tree node and a bitmap have
//! a place that does not depend on the size of the volume.
//!
//! Attack: `fuzz fs_v7_structures`

use alloc::boxed::Box;

use core::ops::Range;

use super::{BLOCK, Block, TAG, zeros};

/// The tags a tree node holds.
pub const ARITY: u64 = 128;
/// The blocks of a group.
pub const GROUP: u64 = ARITY * ARITY;
/// The blocks at the start of each group that hold no data.
pub const GROUP_METADATA: u64 = 136;
/// The descriptor of the journal, its first block.
pub const JOURNAL: u64 = GROUP_METADATA;
/// The blocks a volume has at least, and its last group.
pub const MIN_BLOCKS: u64 = 1024;
/// The blocks a volume has at most.
pub const MAX_BLOCKS: u64 = 1 << 48;
/// The most levels of the tree, those of the largest volume.
pub const MAX_LEVELS: u32 = 7;

const BITMAP: u64 = 135;
const FIRST_LEAF: u64 = 1;
/// The node of level 1 is one block past this one, that of level 2 two, ...
const BEFORE_NODES: u64 = 128;
/// The bits of a block number that choose a tag in a node.
const LEVEL_BITS: u32 = ARITY.ilog2();

const MIN_JOURNAL: u64 = 145;
const MAX_JOURNAL: u64 = 2048;
pub(super) const MIN_SLOTS: u32 = 128;
/// The most blocks of a block transaction.
pub const MAX_SLOTS: u32 = 496;
const MIN_LOG: u32 = 16;

const _: () = assert!(ARITY * TAG as u64 == BLOCK as u64);
const _: () = assert!(JOURNAL + MAX_JOURNAL < GROUP);
const _: () = assert!(JOURNAL + MIN_JOURNAL < MIN_BLOCKS);
const _: () = assert!(MAX_BLOCKS <= 1 << (LEVEL_BITS * MAX_LEVELS));
const _: () = assert!(MIN_JOURNAL == 1 + MIN_SLOTS as u64 + MIN_LOG as u64);

/// The blocks of the volume that fits in `available` blocks: all of them but a
/// last group that would be too short, and `None` when no volume fits.
#[must_use]
pub fn volume_blocks(available: u64) -> Option<u64> {
    let blocks = available.min(MAX_BLOCKS);
    let last = blocks % GROUP;
    let blocks = if last < MIN_BLOCKS {
        blocks.saturating_sub(last)
    } else {
        blocks
    };
    if blocks == 0 { None } else { Some(blocks) }
}

/// Whether a volume may have this many blocks.
#[must_use]
pub fn is_volume(blocks: u64) -> bool {
    volume_blocks(blocks) == Some(blocks)
}

/// The levels of the tree of a volume of `blocks`: the fewest whose nodes
/// cover it, at least two.
#[must_use]
pub fn levels(blocks: u64) -> u32 {
    let bits = u64::BITS.saturating_sub(blocks.saturating_sub(1).leading_zeros());
    bits.div_ceil(LEVEL_BITS).clamp(2, MAX_LEVELS)
}

/// The tree node of `level` on the way from `block` to the top. Level 0 holds
/// the tags of blocks, a higher one those of the nodes of the level below.
#[must_use]
pub const fn tree_node(level: u32, block: u64) -> u64 {
    let first = group_of(block);
    if level == 0 {
        return first
            .saturating_add(FIRST_LEAF)
            .saturating_add(block % GROUP / ARITY);
    }
    let covered = LEVEL_BITS.saturating_mul(level.saturating_add(1));
    ((block >> covered) << covered)
        .saturating_add(BEFORE_NODES)
        .saturating_add(level as u64)
}

/// The place in [`tree_node`] of the tag that leads to `block`.
#[must_use]
pub const fn tag_place(level: u32, block: u64) -> usize {
    ((block >> LEVEL_BITS.saturating_mul(level)) % ARITY) as usize
}

/// The bitmap that says whether `block` is in use.
#[must_use]
pub const fn bitmap(block: u64) -> u64 {
    group_of(block).saturating_add(BITMAP)
}

/// The byte of [`bitmap`] and the bit in it for `block`.
#[must_use]
pub const fn bitmap_place(block: u64) -> (usize, u8) {
    let place = block % GROUP;
    ((place / 8) as usize, 1 << (place % 8))
}

/// Marks `block` in use in its bitmap.
#[expect(
    clippy::indexing_slicing,
    reason = "a group has as many blocks as half a bitmap has bits"
)]
pub fn mark_used(bitmap: &mut Block, block: u64) {
    let (byte, bit) = bitmap_place(block);
    bitmap[byte] |= bit;
}

/// The tag that leads to `block` in a `node` of `level`.
#[expect(
    clippy::indexing_slicing,
    reason = "`tag_place` is below ARITY, the tags of a node"
)]
#[must_use]
pub fn tag_of(node: &Block, level: u32, block: u64) -> [u8; TAG] {
    node.as_chunks().0[tag_place(level, block)]
}

/// Puts `tag` where [`tag_of`] finds it.
#[expect(
    clippy::indexing_slicing,
    reason = "`tag_place` is below ARITY, the tags of a node"
)]
pub fn set_tag(node: &mut Block, level: u32, block: u64, tag: [u8; TAG]) {
    node.as_chunks_mut().0[tag_place(level, block)] = tag;
}

/// The first block of the group of `block`.
const fn group_of(block: u64) -> u64 {
    block.saturating_sub(block % GROUP)
}

/// The blocks of a volume and those its journal takes, which say where data
/// may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    blocks: u64,
    journal: Journal,
}

impl Space {
    /// A volume of `blocks` with `journal`, or `None` when no volume is like
    /// that: one only grows, so its journal is never longer than a new one's.
    #[must_use]
    pub fn new(blocks: u64, journal: Journal) -> Option<Self> {
        let longest = Journal::for_volume(blocks).blocks().end;
        (is_volume(blocks) && journal.blocks().end <= longest).then_some(Self { blocks, journal })
    }

    #[must_use]
    pub const fn blocks(self) -> u64 {
        self.blocks
    }

    #[must_use]
    pub const fn journal(self) -> Journal {
        self.journal
    }

    /// The bitmap of the group of `block` while nothing in it was ever used.
    #[must_use]
    pub fn new_bitmap(self, block: u64) -> Box<Block> {
        let first = group_of(block);
        let mut bitmap = zeros();
        for number in first..first.saturating_add(GROUP) {
            if !self.holds_data(number, 1) {
                mark_used(&mut bitmap, number);
            }
        }
        bitmap
    }

    /// Whether `len` blocks from `first` may hold data: inside the volume, in
    /// one group, and past what the group keeps for itself and the journal.
    #[must_use]
    pub fn holds_data(self, first: u64, len: u64) -> bool {
        let place = first % GROUP;
        let kept = if first == place {
            self.journal.blocks().end
        } else {
            GROUP_METADATA
        };
        len != 0
            && place >= kept
            && place.checked_add(len).is_some_and(|end| end <= GROUP)
            && first.checked_add(len).is_some_and(|end| end <= self.blocks)
    }
}

/// The sizes of the journal, set when the volume is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Journal {
    slots: u32,
    log: u32,
}

impl Journal {
    /// The journal of a new volume of `blocks`.
    #[must_use]
    pub fn for_volume(blocks: u64) -> Self {
        let len = (blocks / 64).clamp(MIN_JOURNAL, MAX_JOURNAL);
        let after_descriptor = u32::try_from(len.saturating_sub(1)).unwrap_or(u32::MAX);
        let slots = after_descriptor.saturating_sub(MIN_LOG).min(MAX_SLOTS);
        Self {
            slots,
            log: after_descriptor.saturating_sub(slots),
        }
    }

    /// The journal a superblock describes, or `None` when no volume has one of
    /// these sizes.
    #[must_use]
    pub fn new(slots: u32, log: u32) -> Option<Self> {
        let len = slots.checked_add(log)?.checked_add(1)?;
        let is_one = (MIN_SLOTS..=MAX_SLOTS).contains(&slots)
            && log >= MIN_LOG
            && u64::from(len) <= MAX_JOURNAL
            && (slots == MAX_SLOTS || log == MIN_LOG);
        is_one.then_some(Self { slots, log })
    }

    /// The most blocks of a block transaction, the superblock included.
    #[must_use]
    pub const fn slots(self) -> u32 {
        self.slots
    }

    /// The blocks of the logical log.
    #[must_use]
    pub const fn log(self) -> u32 {
        self.log
    }

    /// The first slot.
    #[must_use]
    pub const fn first_slot(self) -> u64 {
        JOURNAL + 1
    }

    /// The first block of the logical log.
    #[must_use]
    pub const fn first_log(self) -> u64 {
        self.first_slot().saturating_add(self.slots as u64)
    }

    /// Every block of the journal.
    #[must_use]
    pub const fn blocks(self) -> Range<u64> {
        JOURNAL..self.first_log().saturating_add(self.log as u64)
    }
}

#[cfg(test)]
mod tests;
