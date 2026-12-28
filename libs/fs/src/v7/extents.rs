//! A block of the extent tree, which maps a file of more extents than its
//! inode holds.
//!
//! Attack: `fuzz fs_v7_structures`

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::groups::Space;
use super::inode::{EXTENT, Extent, MAX_FILE_BLOCKS};
use super::{BLOCK, Block, Refused, Reserved, ensure, half, put, zeros};
use crate::long;

const HEADER: usize = 32;
/// The extents a block of level 0 holds.
pub const PER_LEAF: usize = (BLOCK - HEADER) / EXTENT;
/// The bytes of a [`Below`].
const PAIR: usize = 16;
/// The blocks that a block of a higher level leads to.
pub const PER_INNER: usize = (BLOCK - HEADER) / PAIR;
/// The highest level a tree has.
pub const MAX_LEVEL: u8 = 6;

/// A file, by the number and the generation of its inode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Owner {
    pub inode: u64,
    pub generation: u64,
}

/// A block one level down, with the part of the file from `logical` to the
/// next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Below {
    pub logical: u64,
    pub block: u64,
}

/// What a block of the tree holds, in the order of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Extents(Vec<Extent>),
    /// The level, from 1, and the blocks below.
    Inner(u8, Vec<Below>),
}

impl Node {
    /// The level of the block, 0 for one of extents.
    #[must_use]
    pub const fn level(&self) -> u8 {
        match self {
            Self::Extents(_) => 0,
            Self::Inner(level, _) => *level,
        }
    }

    /// The block of the tree of `owner` in `raw`, in a volume of this `space`.
    ///
    /// # Errors
    ///
    /// [`Refused::Corrupt`] when it belongs to another file or breaks a rule of
    /// the format.
    pub fn decode(
        raw: &Block,
        owner: Owner,
        space: Space,
        reserved: Reserved,
    ) -> Result<Self, Refused> {
        let (level, count) = (raw[0], usize::from(half::<2, _>(raw)));
        reserved.check(&raw[1..2])?;
        reserved.check(&raw[4..8])?;
        reserved.check(&raw[24..HEADER])?;
        ensure(level <= MAX_LEVEL && count != 0)?;
        ensure(long::<8, _>(raw) == owner.inode && long::<16, _>(raw) == owner.generation)?;
        if level == 0 {
            let extents = entries::<EXTENT>(raw, count)?
                .iter()
                .map(|raw| Extent::decode(raw, space, reserved))
                .collect::<Result<Vec<_>, _>>()?;
            ensure(extents.is_sorted_by(|one, next| one.logical_end() <= next.logical))?;
            return Ok(Self::Extents(extents));
        }
        let below: Vec<Below> = entries::<PAIR>(raw, count)?
            .iter()
            .map(|raw| Below {
                logical: long::<0, _>(raw),
                block: long::<8, _>(raw),
            })
            .collect();
        ensure(below.is_sorted_by(|one, next| one.logical < next.logical))?;
        let fits =
            |below: &Below| below.logical < MAX_FILE_BLOCKS && space.holds_data(below.block, 1);
        ensure(below.iter().all(fits))?;
        Ok(Self::Inner(level, below))
    }

    /// The bytes of the block in the tree of `owner`; `None` when it holds
    /// nothing or more than fits.
    #[must_use]
    pub fn encode(&self, owner: Owner) -> Option<Box<Block>> {
        let mut block = zeros();
        let raw = &mut *block;
        let count = match self {
            Self::Extents(extents) => {
                fill(raw, extents.iter().map(|extent| extent.encode()))?;
                extents.len()
            }
            Self::Inner(_, below) => {
                fill(raw, below.iter().map(|below| below.encode()))?;
                below.len()
            }
        };
        raw[0] = self.level();
        put::<2, 2, _>(raw, u16::try_from(count).ok()?.to_le_bytes());
        put::<8, 8, _>(raw, owner.inode.to_le_bytes());
        put::<16, 8, _>(raw, owner.generation.to_le_bytes());
        (count != 0).then_some(block)
    }
}

impl Below {
    fn encode(self) -> [u8; PAIR] {
        let mut raw = [0; PAIR];
        put::<0, 8, _>(&mut raw, self.logical.to_le_bytes());
        put::<8, 8, _>(&mut raw, self.block.to_le_bytes());
        raw
    }
}

/// The first `count` entries of `LEN` bytes, when there is room for them and
/// only zeros follow.
fn entries<const LEN: usize>(raw: &Block, count: usize) -> Result<&[[u8; LEN]], Refused> {
    let (used, free) = raw[HEADER..]
        .as_chunks()
        .0
        .split_at_checked(count)
        .ok_or(Refused::Corrupt)?;
    ensure(free.iter().all(|entry| *entry == [0; LEN]))?;
    Ok(used)
}

/// Writes `entries` one after another past the header, when they fit.
fn fill<const LEN: usize>(
    raw: &mut Block,
    entries: impl ExactSizeIterator<Item = [u8; LEN]>,
) -> Option<()> {
    let places = raw[HEADER..].as_chunks_mut().0.get_mut(..entries.len())?;
    for (place, entry) in places.iter_mut().zip(entries) {
        *place = entry;
    }
    Some(())
}

#[cfg(test)]
mod tests;
