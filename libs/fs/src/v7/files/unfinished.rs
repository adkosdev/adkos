//! The unfinished list: files removed or cut whose blocks may take several
//! commits to free, and after them the files made aside. A power loss leaves
//! them all to the next mount, which frees them.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/tree_props.rs::a_power_cut_keeps_whole_operations`

use core::num::NonZeroU64;

use super::super::extents::Owner;
use super::super::inode::{Inode, Kind, MAX_FILE_BLOCKS};
use super::super::volume::{Device, Error};
use super::super::{BLOCK, Refused};
use super::Files;
use super::space::Run;

const CORRUPT: Error = Error::Refused(Refused::Corrupt);
/// The blocks freed at once.
const PART: u32 = 2048;
/// The slots that freeing a part may need: its tags, and the way to each block
/// of a tree of seven levels, to its bitmap and to its inode.
const PART_SLOTS: usize = 100;

/// What a commit frees of the blocks that a file has to give up.
pub(super) enum Freed {
    All,
    /// The rest waits for the next commit.
    Part,
}

impl<D: Device> Files<D> {
    /// Puts the file of `owner`, just removed or cut, in the list, as `inode`
    /// says. Each operation leaves there only the files made aside before the
    /// next one.
    pub(super) fn begin(&mut self, owner: Owner, mut inode: Inode) -> Result<(), Error> {
        if self.is_unfinished()? {
            return Err(CORRUPT);
        }
        let superblock = self.volume.superblock_mut()?;
        inode.next = core::mem::replace(&mut superblock.first_unfinished, owner.inode);
        self.store(owner.inode, &inode)
    }

    /// Whether the first file of the list waits to be freed.
    pub(super) fn is_unfinished(&mut self) -> Result<bool, Error> {
        let first = self.volume.superblock()?.first_unfinished;
        Ok(first != 0 && !self.is_aside(first))
    }

    /// Frees what the files of the list have left besides those still aside, in
    /// as many commits as it needs. A file whose structures are damaged leaves
    /// the list with its blocks, so it never keeps the volume from being used.
    pub(super) fn finish(&mut self) -> Result<(), Error> {
        self.ready()?;
        self.finish_waiting()?;
        for _ in 0..self.aside.len() {
            if !self.bring_dropped()? {
                break;
            }
            self.finish_waiting()?;
        }
        Ok(())
    }

    /// Frees the files at the start of the list, up to one still aside.
    fn finish_waiting(&mut self) -> Result<(), Error> {
        while let Some(first) = NonZeroU64::new(self.volume.superblock()?.first_unfinished) {
            let first = first.get();
            if self.is_aside(first) {
                break;
            }
            let step = self.transaction(|files| files.finish_first().map(|_| ()));
            if step == Err(CORRUPT) {
                self.transaction(|files| {
                    let given_up = files.give_up(first)?;
                    files.volume.superblock_mut()?.first_unfinished = given_up.next;
                    Ok(())
                })?;
            } else {
                step?;
            }
        }
        Ok(())
    }

    /// Ends the wait of the file `first`, which keeps the blocks it has, and gives
    /// its inode as it was: an empty one, with nothing after it in the list, when
    /// it cannot be read or is of a kind that is never there.
    fn give_up(&mut self, first: u64) -> Result<Inode, Error> {
        self.lost.insert(first);
        match self.load(first) {
            Ok(inode) if matches!(inode.kind, Kind::Free | Kind::Directory) => Ok(Inode::default()),
            Ok(given_up) => {
                let mut alone = given_up;
                alone.next = 0;
                self.store(first, &alone)?;
                Ok(given_up)
            }
            Err(Error::Refused(_)) => Ok(Inode::default()),
            Err(error) => Err(error),
        }
    }

    /// Frees what fits in this commit of the first file of the list, and takes
    /// it out when nothing is left.
    pub(super) fn finish_first(&mut self) -> Result<Freed, Error> {
        let number = self.volume.superblock()?.first_unfinished;
        let mut inode = self.load(number)?;
        let owner = Owner {
            inode: number,
            generation: inode.generation,
        };
        let is_orphan = match inode.kind {
            Kind::Orphan => true,
            Kind::File | Kind::GuestLink => false,
            Kind::Free | Kind::Directory => return Err(CORRUPT),
        };
        let kept = if is_orphan {
            0
        } else {
            inode.size.div_ceil(BLOCK as u64)
        };
        match self.cut(owner, &mut inode, kept)? {
            Freed::Part => {
                self.store(number, &inode)?;
                return Ok(Freed::Part);
            }
            Freed::All => {}
        }
        self.volume.superblock_mut()?.first_unfinished = inode.next;
        if !is_orphan {
            inode.next = 0;
            self.store(number, &inode)?;
            return Ok(Freed::All);
        }
        let (first, bytes) = inode.guest_attributes;
        if first != 0 {
            let len = u32::try_from(u64::from(bytes).div_ceil(BLOCK as u64)).unwrap_or(u32::MAX);
            self.release(Run { first, len })?;
            self.record.refuse();
        }
        if self.had_tree(owner) {
            self.record.refuse();
        }
        self.free_inode(owner)?;
        Ok(Freed::All)
    }

    /// Whether the file had a tree at the last block commit, which its replay may
    /// have left with more nodes.
    fn had_tree(&self, owner: Owner) -> bool {
        let growth = self.record.growth(owner.inode);
        growth.is_some_and(|growth| growth.had_tree)
    }

    /// Frees blocks from the end of the file down to its first `kept` ones, a part
    /// at least and more while this commit has room.
    pub(super) fn cut(
        &mut self,
        owner: Owner,
        inode: &mut Inode,
        kept: u64,
    ) -> Result<Freed, Error> {
        let mut is_cut = false;
        let mut last_end = u64::MAX;
        while let Some(last) = self.last_extent(inode)? {
            let end = last.logical_end();
            if end <= kept {
                break;
            }
            if end >= last_end {
                return Err(CORRUPT);
            }
            last_end = end;
            if is_cut && !(PART_SLOTS..).contains(&self.volume.room()?) {
                return Ok(Freed::Part);
            }
            let start = last.logical.max(end.saturating_sub(u64::from(PART)));
            is_cut |= self.take_out(owner, inode, start.max(kept)..end)?;
        }
        if is_cut {
            self.record_free(owner, kept..MAX_FILE_BLOCKS);
        }
        Ok(Freed::All)
    }
}
