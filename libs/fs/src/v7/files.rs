//! Files on a volume: which blocks are free and which ones hold each file.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/props.rs::a_file_map_is_what_was_put_in_it`

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use aside::Aside;
use drafts::Drafts;
use record::Record;

use super::Block;
use super::superblock::Superblock;
use super::volume::{Device, Error, Volume};

mod aside;
mod content;
mod drafts;
mod encrypted;
mod inodes;
mod map;
mod names;
mod operations;
mod record;
mod replay;
mod space;
mod unfinished;

pub use aside::MAX_ASIDE;
pub use drafts::{MAX_DRAFT, MAX_DRAFTS};
pub use encrypted::{MAX_READ, MAX_WRITTEN};
pub use operations::{Listed, ROOT};

/// The files of a volume.
#[expect(
    missing_debug_implementations,
    reason = "the volume holds the keys, which are never formatted"
)]
pub struct Files<D> {
    volume: Volume<D>,
    /// The blocks freed since the last block commit, as bits of the bitmaps they
    /// are in, and during a replay those the log names. A power loss may still
    /// bring back what they held, so nothing takes them before.
    freed: BTreeMap<u64, Box<Block>>,
    /// The blocks that their bitmap gives as free and nothing may take, since they
    /// are in use or their tags are damaged, as bits of that bitmap.
    unusable: BTreeMap<u64, Box<Block>>,
    /// The bitmaps without a free block or damaged, so they are not searched again.
    full: BTreeSet<u64>,
    /// The damaged inodes that left the list of files to free with blocks they
    /// still have, or whose changes in the log were left out.
    lost: BTreeSet<u64>,
    /// The bitmaps of the groups where blocks were freed that the disk was not
    /// told of.
    to_discard: BTreeSet<u64>,
    /// The inodes freed since the last block commit, which puts them in the list
    /// of free ones. None is made again before: in a log whose commits may be left
    /// out one by one, a number is always the same file.
    freed_inodes: Vec<u64>,
    /// How many of those the last commit had.
    freed_before: usize,
    /// The files made aside that the disk has, by their inode, which wait in the
    /// unfinished list.
    aside: BTreeMap<u64, Aside>,
    /// Every file made aside, by its handle.
    drafts: Drafts,
    /// Whether the inode file grows no more until the next mount.
    is_inode_file_full: bool,
    /// Whether what was done since the last commit took a free block.
    has_taken: bool,
    /// What was done since the last commit.
    record: Record,
    /// Whether a commit may have changed the volume since it last recorded an
    /// epoch.
    is_written: bool,
}

impl<D: Device> Files<D> {
    fn new(volume: Volume<D>) -> Self {
        Self {
            volume,
            freed: BTreeMap::new(),
            unusable: BTreeMap::new(),
            full: BTreeSet::new(),
            lost: BTreeSet::new(),
            to_discard: BTreeSet::new(),
            freed_inodes: Vec::new(),
            freed_before: 0,
            aside: BTreeMap::new(),
            drafts: Drafts::default(),
            is_inode_file_full: false,
            has_taken: false,
            record: Record::new(),
            is_written: true,
        }
    }

    /// How many files and directories are so damaged that, since the mount, what
    /// was removed or cut of them could not be freed, or what the log says of
    /// them could not be done. Their blocks stay in use.
    #[must_use]
    pub fn lost(&self) -> usize {
        self.lost.len()
    }

    /// The disk of the volume, for what lies outside it.
    pub const fn device(&mut self) -> &mut D {
        self.volume.device()
    }

    /// The superblock: the size of the volume and what it recorded last.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::superblock`].
    pub fn superblock(&mut self) -> Result<&Superblock, Error> {
        self.ready()?;
        self.volume.superblock()
    }

    /// Whether the volume may have changed since it last recorded an epoch: a
    /// disk that was only mounted may hold writes from after it.
    #[must_use]
    pub const fn is_written(&self) -> bool {
        self.is_written
    }

    /// Writes nothing more to the disk until the next mount, for a volume that
    /// could not record a boot: a change is answered
    /// [`Error::ReadOnly`].
    pub fn only_read(&mut self) {
        self.abort();
        self.volume.only_read();
    }

    /// Whether [`Self::only_read`] was asked.
    #[must_use]
    pub const fn is_only_read(&self) -> bool {
        self.volume.is_only_read()
    }

    /// Records the `epoch` of the boot counter and the lowest generation of the
    /// header that is taken, in one commit, also when the volume has both
    /// already. Once it answers they are safe from a power loss, and the disk
    /// took a write.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::commit`], with nothing recorded.
    pub fn record_boot(&mut self, epoch: u64, header_generation: u64) -> Result<(), Error> {
        let before = *self.superblock()?;
        self.finish()?;
        let was_written = self.is_written;
        let superblock = self.volume.superblock_mut()?;
        (superblock.epoch, superblock.header_generation) = (epoch, header_generation);
        let recorded = self.commit_blocks_with(Volume::commit_always);
        match recorded {
            Ok(()) => {
                let is_new = before.header_generation != header_generation;
                self.is_written = before.epoch == epoch && (was_written || is_new);
            }
            Err(_) => self.abort(),
        }
        recorded
    }

    /// Puts every change since the last commit on the disk, all or none: in the
    /// log when it can hold them, and otherwise in a block commit.
    fn commit(&mut self) -> Result<(), Error> {
        self.is_written |= self.volume.is_changed();
        if !self.volume.is_changed() || self.commit_to_log()? {
            self.freed_before = self.freed_inodes.len();
            self.record.keep();
            return Ok(());
        }
        self.commit_blocks()
    }

    fn commit_to_log(&mut self) -> Result<bool, Error> {
        let Some((entries, chosen)) = self.record.entries() else {
            return Ok(false);
        };
        let entries = entries.to_vec();
        let first_unfinished = self.volume.superblock()?.first_unfinished;
        let is_changed = first_unfinished != self.volume.committed().first_unfinished;
        if is_changed || self.is_unfinished()? || !self.has_free(chosen)? {
            return Ok(false);
        }
        self.volume.log(&entries, chosen)
    }

    /// Puts the changes since the last commit and those of the log in the volume
    /// itself.
    fn commit_blocks(&mut self) -> Result<(), Error> {
        self.commit_blocks_with(Volume::commit)
    }

    /// [`Self::commit_blocks`] with `commit`, one of the volume's.
    fn commit_blocks_with(
        &mut self,
        commit: impl FnOnce(&mut Volume<D>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.is_written = true;
        self.to_discard.extend(self.freed.keys());
        let done = self
            .list_freed_inodes()
            .and_then(|()| commit(&mut self.volume));
        if done.is_err() {
            self.abort();
            return done;
        }
        self.freed_inodes.clear();
        self.freed_before = 0;
        for bitmap in core::mem::take(&mut self.freed).into_keys() {
            self.full.remove(&bitmap);
        }
        self.record = Record::new();
        Ok(())
    }

    /// Forgets every change since the last commit. What they freed stays aside
    /// until the next block commit, although it is in use again.
    fn abort(&mut self) {
        self.volume.abort();
        self.full.clear();
        self.freed_inodes.truncate(self.freed_before);
        self.record.undo();
    }
}

#[cfg(test)]
mod aside_props;
#[cfg(test)]
mod damage_props;
#[cfg(test)]
mod draft_tests;
#[cfg(test)]
mod encrypted_props;
#[cfg(test)]
mod handle_props;
#[cfg(test)]
mod keyed_props;
#[cfg(test)]
mod log_props;
#[cfg(test)]
mod props;
#[cfg(test)]
mod recorded;
#[cfg(test)]
mod refusal_props;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tree_props;
