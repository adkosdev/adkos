//! The log: small changes that wait there, in as many logical commits, until
//! the next block commit carries them all out.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/tree_props.rs::a_power_cut_keeps_whole_operations`

use alloc::vec;
use alloc::vec::Vec;
use core::iter;

use super::super::crypt::{Keys, NO_TAG, Tag};
use super::super::groups::levels;
use super::super::inode::Extent;
use super::super::log::{self, Entry, Place};
use super::super::superblock::{Superblock, tag_in};
use super::super::{BLOCK, Block};
use super::changes::Changes;
use super::commit::Found;
use super::{CORRUPT, Device, Error, LogUse, State, Volume};

/// The blocks of the log read at once.
const READ: usize = 16;

/// Where the next logical commit goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Next {
    sequence: u32,
    /// The tag of the block before it, or the superblock's own.
    before: Tag,
}

impl Next {
    /// The start of the log after the block commit of the superblock `first`.
    pub(super) fn after(first: &Block) -> Self {
        Self {
            sequence: 0,
            before: tag_in(first),
        }
    }

    /// The place after the block of the log that goes here, whose tag is `tag`.
    const fn then(self, tag: Tag) -> Self {
        Self {
            sequence: self.sequence.saturating_add(1),
            before: tag,
        }
    }
}

/// What the disk has of the log.
#[derive(Default)]
pub(in crate::v7) struct Log {
    pub commits: Vec<Vec<Entry>>,
    /// The entries of a last one whose data the disk lacks. They are not done,
    /// but would count again if their blocks held that data.
    pub left_out: Vec<Entry>,
}

impl Log {
    pub(super) fn is_empty(&self) -> bool {
        self.commits.iter().all(Vec::is_empty) && self.left_out.is_empty()
    }
}

/// Every logical commit on top of the superblock in force, in order, and where
/// they end. Each one was safe before the next was written, so
/// only the last may be without its data after a power loss: in any other, data
/// that does not match was damaged since, and reading it says so. Refused when
/// they do not reach `safe`, where those known to be safe end.
pub(super) fn load(
    device: &mut impl Device,
    keys: &Keys,
    found: &Found,
    safe: Option<Next>,
) -> Result<(Log, Next), Error> {
    let start = Next::after(&found.first);
    let mut commits = read_commits(device, keys, found, start)?;
    let last = commits.last().filter(|(_, end)| Some(*end) != safe);
    let has_last = last.map(|(entries, _)| has_data(device, keys, entries));
    let is_left_out = has_last.transpose()? == Some(false);
    let left_out = if is_left_out { commits.pop() } else { None };
    let left_out = left_out.map_or_else(Vec::new, |(entries, _)| entries);
    let ends = || iter::once(start).chain(commits.iter().map(|(_, end)| *end));
    if safe.is_some_and(|safe| !ends().any(|end| end == safe)) {
        return Err(CORRUPT);
    }
    let end = ends().last().unwrap_or(start);
    let commits = commits.into_iter().map(|(entries, _)| entries).collect();
    Ok((Log { commits, left_out }, end))
}

/// The entries of each logical commit from `next` on, with where it ends.
fn read_commits(
    device: &mut impl Device,
    keys: &Keys,
    found: &Found,
    mut next: Next,
) -> Result<Vec<(Vec<Entry>, Next)>, Error> {
    let journal = found.superblock.space.journal();
    let mut commits = Vec::new();
    let mut blocks = vec![[0; BLOCK]; READ];
    for start in (0..journal.log()).step_by(READ) {
        let first = journal.first_log().saturating_add(start.into());
        let left = journal.log().saturating_sub(start) as usize;
        let read = blocks.get_mut(..left.min(READ)).ok_or(CORRUPT)?;
        if !device.read(first, read) {
            return Err(Error::Device);
        }
        for (number, raw) in (first..).zip(read) {
            keys.decrypt(number, raw);
            let place = Place {
                sequence: next.sequence,
                generation: found.superblock.generation,
            };
            let Some(tag) = log::check(raw, place, &next.before, keys) else {
                return Ok(commits);
            };
            next = next.then(tag);
            commits.push((entries_in(raw, &found.superblock)?, next));
        }
    }
    Ok(commits)
}

fn entries_in(raw: &Block, superblock: &Superblock) -> Result<Vec<Entry>, Error> {
    let reserved = superblock.flags.reserved_elsewhere();
    Ok(log::decode(raw, superblock.space, reserved)?)
}

/// Whether the disk has every block that `entries` add. A power loss may have
/// kept their log block and not them.
fn has_data(device: &mut impl Device, keys: &Keys, entries: &[Entry]) -> Result<bool, Error> {
    for entry in entries {
        if let Entry::AddExtent { extent, tags, .. } = entry
            && !extent.unwritten
        {
            let mut stored = vec![[0; BLOCK]; tags.len()];
            if !device.read(extent.physical, &mut stored) {
                return Err(Error::Device);
            }
            let mut blocks = (extent.physical..).zip(&stored).zip(tags);
            if !blocks.all(|((number, stored), tag)| keys.is_genuine(number, stored, tag)) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

impl<D: Device> Volume<D> {
    /// Puts every change since the last commit on the disk as `entries` of the
    /// log, safe from a power loss, or changes nothing and says false when only
    /// a block commit can. `chosen` are the blocks that whoever carries out the
    /// log may have to choose.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::commit`].
    pub fn log(&mut self, entries: &[u8], chosen: usize) -> Result<bool, Error> {
        self.check_writable()?;
        if self.half_written {
            self.abort();
            return Err(Error::Device);
        }
        let journal = self.current.space.journal();
        let next = self.log_end;
        if self.log_use != LogUse::Open || next.sequence >= journal.log() || !self.fits(chosen) {
            return Ok(false);
        }
        let place = Place {
            sequence: next.sequence,
            generation: self.current.generation,
        };
        let encoded = log::encode(place, entries, &next.before, &self.keys);
        let Some((mut raw, tag)) = encoded else {
            return Ok(false);
        };
        let number = journal.first_log().saturating_add(next.sequence.into());
        self.keys.encrypt(number, &mut raw);
        if !self.device.write(number, core::slice::from_ref(&raw)) || !self.device.flush() {
            self.abort();
            self.state = State::Failed;
            return Err(Error::Device);
        }
        self.unsafe_writes = false;
        self.log_end = next.then(tag);
        self.keep();
        Ok(true)
    }

    /// Whether one block commit has room for every change not carried out yet,
    /// with `chosen` more blocks, each in a group of its own: the block, the way
    /// to it, its bitmap and the leaf of that.
    fn fits(&self, chosen: usize) -> bool {
        let each = (levels(self.current.space.blocks()) as usize).saturating_add(3);
        let used = self.logged.slots(&self.pending);
        let all = chosen
            .checked_mul(each)
            .and_then(|all| all.checked_add(used));
        all.is_some_and(|all| all <= self.current.space.journal().slots() as usize)
    }

    /// The logical commits that wait for a block commit.
    #[cfg(test)]
    pub(in crate::v7) const fn log_len(&self) -> u32 {
        if matches!(self.log_use, LogUse::Open) {
            self.log_end.sequence
        } else {
            0
        }
    }

    /// Lets a release that does not know a feature of the volume write, as the
    /// one that knows it would.
    #[cfg(test)]
    pub(in crate::v7) fn know(&mut self) {
        for superblock in [
            &mut self.current,
            &mut self.logged.superblock,
            &mut self.pending.superblock,
        ] {
            superblock.flags = super::Flags::default();
        }
    }

    /// Whether a block commit has something to do besides the changes since the
    /// last commit: carry out those of the log, or make an old log stale.
    pub(in crate::v7) fn is_logged(&self) -> bool {
        self.log_use == LogUse::Old || !self.logged.is_empty(&self.current)
    }

    /// The superblock with the changes up to the last commit.
    pub(in crate::v7) const fn committed(&self) -> &Superblock {
        &self.logged.superblock
    }

    /// Leaves the changes since the last commit to the next block commit.
    pub(in crate::v7) fn keep(&mut self) {
        let none = Changes::on(&self.pending.superblock);
        let pending = core::mem::replace(&mut self.pending, none);
        self.logged.add(pending);
    }

    /// The entries of the log that the disk had when the volume was read from
    /// it, once each time: at the mount, and after a commit that failed. The
    /// volume then takes the changes they say, in memory only, until
    /// [`Volume::end_replay`]. Nothing else may be read before.
    pub(in crate::v7) fn start_replay(&mut self) -> Result<Option<Log>, Error> {
        self.reload()?;
        let found = self.found.take();
        if found.is_some() {
            self.state = State::Replaying;
        }
        Ok(found)
    }

    /// Ends the replay. Its changes stay in memory until the next commit, which
    /// is a block commit that carries them out, so a disk that refuses to write
    /// can still be read. When it was not `done`, the volume is read from the
    /// disk again.
    pub(in crate::v7) fn end_replay(&mut self, done: bool) {
        if done {
            self.state = State::InUse;
            self.keep();
        } else {
            self.state = State::Failed;
            self.abort();
        }
    }

    /// The tags of `len` blocks written straight to their places from `first` on
    /// since the last commit.
    pub(in crate::v7) fn written_tags(&self, first: u64, len: u32) -> Vec<Tag> {
        let end = first.saturating_add(len.into());
        let tags = self.pending.tags.range(first..end);
        tags.map(|(_, tag)| *tag).collect()
    }

    /// Makes the blocks of `extent`, which a logical commit wrote under `tags`,
    /// part of the volume.
    pub(in crate::v7) fn adopt(&mut self, extent: Extent, tags: &[Tag]) -> Result<(), Error> {
        let blocks = extent.physical..extent.physical_end();
        for block in blocks.clone() {
            self.check_free(block)?;
        }
        self.reserve(blocks.clone(), 0)?;
        for (block, tag) in blocks.zip(tags) {
            if *tag != NO_TAG {
                self.pending.tag(block, *tag);
            }
        }
        Ok(())
    }
}
