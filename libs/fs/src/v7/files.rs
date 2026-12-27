//! Files on a volume: which blocks are free and which ones hold each file.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/props.rs::a_file_map_is_what_was_put_in_it`

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};

use super::Block;
use super::volume::{Device, Error, Volume};

mod content;
mod inodes;
mod map;
mod names;
mod operations;
mod space;
mod unfinished;

pub use operations::{Listed, ROOT};

/// The files of a volume.
#[expect(
    missing_debug_implementations,
    reason = "the volume holds the keys, which are never formatted"
)]
pub struct Files<D> {
    volume: Volume<D>,
    /// The blocks freed since the last commit, as bits of the bitmaps they are
    /// in. A power loss may still bring back what they held, so nothing takes
    /// them before.
    freed: BTreeMap<u64, Box<Block>>,
    /// The blocks that their bitmap gives as free and nothing may take, since they
    /// are in use or their tags are damaged, as bits of that bitmap.
    unusable: BTreeMap<u64, Box<Block>>,
    /// The bitmaps without a free block or damaged, so they are not searched again.
    full: BTreeSet<u64>,
    /// The inodes that left the list of files to free with blocks they still
    /// have.
    lost: BTreeSet<u64>,
    /// The bitmaps of the groups where blocks were freed that the disk was not
    /// told of.
    to_discard: BTreeSet<u64>,
}

impl<D: Device> Files<D> {
    const fn new(volume: Volume<D>) -> Self {
        Self {
            volume,
            freed: BTreeMap::new(),
            unusable: BTreeMap::new(),
            full: BTreeSet::new(),
            lost: BTreeSet::new(),
            to_discard: BTreeSet::new(),
        }
    }

    /// How many files, removed or cut, could not be freed since the mount because
    /// their structures are damaged. Their blocks stay in use.
    #[must_use]
    pub fn lost(&self) -> usize {
        self.lost.len()
    }

    /// Puts every change since the last commit on the disk, all or none.
    fn commit(&mut self) -> Result<(), Error> {
        self.to_discard.extend(self.freed.keys());
        self.volume.commit()?;
        for bitmap in core::mem::take(&mut self.freed).into_keys() {
            self.full.remove(&bitmap);
        }
        Ok(())
    }

    /// Forgets every change since the last commit.
    fn abort(&mut self) {
        self.volume.abort();
        self.full.clear();
        self.freed.clear();
    }
}

#[cfg(test)]
mod damage_props;
#[cfg(test)]
mod props;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tree_props;
