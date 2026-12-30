//! What a file holds. New content always goes to free blocks, so a power loss
//! leaves what the last commit had.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/props.rs::a_file_is_what_was_written_in_it`

use alloc::vec;
use core::ops::Range;

use super::super::extents::Owner;
use super::super::inode::{Extent, INLINE, Inode};
use super::super::log::Entry;
use super::super::volume::{Device, Error};
use super::super::{BLOCK, Block, MAX_FILE, Refused, zeros};
use super::Files;
use super::map::{Spot, part};
use super::space::Run;

const CORRUPT: Error = Error::Refused(Refused::Corrupt);
const BLOCK_BYTES: u64 = BLOCK as u64;

/// The blocks read at once.
const READ_BLOCKS: usize = 64;

/// Blocks of a file and the first one of them on the disk, `None` for zeros.
pub(super) struct ContentRun {
    pub first: Option<u64>,
    pub len: u64,
}

impl<D: Device> Files<D> {
    /// Reads the file `inode` from `offset` on into `buffer`, and gives how
    /// many bytes there were.
    pub(super) fn read_content(
        &mut self,
        inode: &Inode,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, Error> {
        let left = usize::try_from(inode.size.saturating_sub(offset)).unwrap_or(usize::MAX);
        let len = left.min(buffer.len());
        let mut at = offset;
        let mut rest = buffer.get_mut(..len).unwrap_or_default();
        while !rest.is_empty() {
            let logical = at / BLOCK_BYTES;
            let wanted = place(at).saturating_add(rest.len()).div_ceil(BLOCK);
            let run = self.run(inode, logical, wanted.min(READ_BLOCKS) as u64)?;
            let len = usize::try_from(run.len).map_err(|_| CORRUPT)?;
            let mut content = vec![[0; BLOCK]; len];
            if let Some(first) = run.first {
                self.volume.read_run(first, &mut content)?;
            }
            let from = content.as_flattened().get(place(at)..).unwrap_or_default();
            let count = from.len().min(rest.len());
            if count == 0 {
                return Err(CORRUPT);
            }
            let (now, later) = rest.split_at_mut(count);
            now.copy_from_slice(from.get(..count).unwrap_or_default());
            at = at.saturating_add(count as u64);
            rest = later;
        }
        Ok(len)
    }

    /// The blocks of a file from `logical` on, `wanted` at most, that follow
    /// each other on the disk or are not there.
    pub(super) fn run(
        &mut self,
        inode: &Inode,
        logical: u64,
        wanted: u64,
    ) -> Result<ContentRun, Error> {
        let (first, end) = match self.find(inode, logical)? {
            Spot::Extent(extent) => {
                let inside = logical.saturating_sub(extent.logical);
                let first = extent.physical.saturating_add(inside);
                ((!extent.unwritten).then_some(first), extent.logical_end())
            }
            Spot::Hole(end) => (None, end),
        };
        let len = end.saturating_sub(logical).min(wanted);
        Ok(ContentRun { first, len })
    }

    /// Reads the block `logical` of a file, zeros where nothing was written.
    pub(super) fn read_block(
        &mut self,
        inode: &Inode,
        logical: u64,
        content: &mut Block,
    ) -> Result<(), Error> {
        *content = [0; BLOCK];
        if let Some(block) = self.run(inode, logical, 1)?.first {
            self.volume.read(block, content)?;
        }
        Ok(())
    }

    /// Refuses to make a file longer while it still has blocks written past its
    /// size, whose old content would come back. The hole that nothing follows
    /// ends where the longest file does, and so does a search from there.
    pub(super) fn check_growth(&mut self, inode: &Inode) -> Result<(), Error> {
        let mut at = inode.size.div_ceil(BLOCK_BYTES);
        loop {
            let next = match self.find(inode, at)? {
                Spot::Extent(extent) if extent.unwritten => extent.logical_end(),
                Spot::Extent(_) => return Err(CORRUPT),
                Spot::Hole(end) => end,
            };
            if next == at {
                return Ok(());
            }
            at = next;
        }
    }

    /// Writes `data` in the file from `offset` on, and makes it longer when it
    /// ends past its size. The caller keeps the inode.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] past the longest file, or when one commit has no room
    /// for the change.
    pub(super) fn write_content(
        &mut self,
        owner: Owner,
        inode: &mut Inode,
        offset: u64,
        data: &[u8],
    ) -> Result<(), Error> {
        let end = offset.checked_add(data.len() as u64);
        let end = end.filter(|end| *end <= MAX_FILE).ok_or(Error::TooLarge)?;
        if data.is_empty() {
            return Ok(());
        }
        if end > inode.size {
            self.check_growth(inode)?;
        }
        let blocks = offset / BLOCK_BYTES..end.div_ceil(BLOCK_BYTES);
        let count = blocks.end.saturating_sub(blocks.start);
        let mut content = vec![[0; BLOCK]; usize::try_from(count).map_err(|_| Error::TooLarge)?];
        if let Some(first) = content.first_mut()
            && !offset.is_multiple_of(BLOCK_BYTES)
        {
            self.read_block(inode, blocks.start, first)?;
        }
        let last = blocks.end.saturating_sub(1);
        if let Some(content) = content.last_mut()
            && !end.is_multiple_of(BLOCK_BYTES)
            && (blocks.start != last || offset.is_multiple_of(BLOCK_BYTES))
        {
            self.read_block(inode, last, content)?;
        }
        let bytes = content.as_flattened_mut().get_mut(place(offset)..);
        for (to, from) in bytes.unwrap_or_default().iter_mut().zip(data) {
            *to = *from;
        }
        self.write_blocks(owner, inode, blocks.start, &content)?;
        inode.size = inode.size.max(end);
        Ok(())
    }

    /// Writes whole blocks of a file from `logical` on to free places, and
    /// frees the ones they replace.
    pub(super) fn write_blocks(
        &mut self,
        owner: Owner,
        inode: &mut Inode,
        logical: u64,
        contents: &[Block],
    ) -> Result<(), Error> {
        let end = logical.saturating_add(contents.len() as u64);
        self.unmap(owner, inode, logical..end)?;
        let mut at = logical;
        let mut left = contents;
        while !left.is_empty() {
            let near = self.near(inode, at)?;
            let wanted = u32::try_from(left.len()).unwrap_or(u32::MAX);
            let Run { first, len } = self.allocate(near, wanted)?;
            let (now, later) = left.split_at_checked(len as usize).unwrap_or((left, &[]));
            self.volume.write(first, now)?;
            let extent = Extent {
                logical: at,
                physical: first,
                len,
                unwritten: false,
            };
            let entry = Entry::AddExtent {
                inode: owner.inode,
                extent,
                tags: self.volume.written_tags(first, len),
            };
            self.record.add(&entry);
            self.add_extent(owner, inode, extent)?;
            at = extent.logical_end();
            left = later;
        }
        Ok(())
    }

    /// The place on the disk that would follow what the file has before its
    /// block `logical`.
    pub(super) fn near(&mut self, inode: &Inode, logical: u64) -> Result<u64, Error> {
        let Some(before) = logical.checked_sub(1) else {
            return Ok(0);
        };
        Ok(match self.find(inode, before)? {
            Spot::Extent(extent) => extent.physical_end(),
            Spot::Hole(_) => 0,
        })
    }

    /// Makes zeros of what the block that holds byte `size` has from it on.
    pub(super) fn clear_tail(&mut self, inode: &Inode, size: u64) -> Result<(), Error> {
        if size.is_multiple_of(BLOCK_BYTES) {
            return Ok(());
        }
        let Some(block) = self.run(inode, size / BLOCK_BYTES, 1)?.first else {
            return Ok(());
        };
        self.record.refuse();
        let mut content = zeros();
        self.volume.read(block, &mut content)?;
        content.get_mut(place(size)..).unwrap_or_default().fill(0);
        self.volume.put(block, &content)
    }

    /// Frees what the file has in `range`, which becomes a hole. It takes a block
    /// only to split an extent in two, never at the end of the file.
    pub(super) fn unmap(
        &mut self,
        owner: Owner,
        inode: &mut Inode,
        range: Range<u64>,
    ) -> Result<(), Error> {
        if self.take_out(owner, inode, range.clone())? {
            self.record_free(owner, range);
        }
        Ok(())
    }

    /// Records that a file has nothing in `range`.
    pub(super) fn record_free(&mut self, owner: Owner, range: Range<u64>) {
        self.record.add(&Entry::FreeRange {
            inode: owner.inode,
            logical: range.start,
            blocks: range.end.saturating_sub(range.start),
        });
    }

    /// Does what [`Files::unmap`] says without recording it, and says whether
    /// there was anything.
    pub(super) fn take_out(
        &mut self,
        owner: Owner,
        inode: &mut Inode,
        range: Range<u64>,
    ) -> Result<bool, Error> {
        self.watch(owner, inode)?;
        let mut had_extents = false;
        let mut at = range.start;
        while at != range.end {
            let extent = match self.find(inode, at)? {
                Spot::Extent(extent) => extent,
                Spot::Hole(end) => {
                    at = end.min(range.end);
                    continue;
                }
            };
            had_extents = true;
            let taken = extent.logical.max(range.start)..extent.logical_end().min(range.end);
            let middle = part(extent, taken.clone());
            self.release(Run {
                first: middle.physical,
                len: middle.len,
            })?;
            let before = part(extent, extent.logical..taken.start);
            let after = part(extent, taken.end..extent.logical_end());
            match (before.len, after.len) {
                (0, 0) => self.remove_extent(inode, extent)?,
                (0, _) => self.shorten_extent(inode, extent, after)?,
                (_, 0) => self.shorten_extent(inode, extent, before)?,
                _ => {
                    self.shorten_extent(inode, extent, before)?;
                    self.add_extent(owner, inode, after)?;
                }
            }
            at = taken.end;
        }
        if inode.extent_tree == 0 && inode.extents == [None; INLINE] {
            self.record.empty(owner.inode);
        }
        Ok(had_extents)
    }
}

/// Where byte `offset` of a file is in its block.
pub(super) const fn place(offset: u64) -> usize {
    (offset % BLOCK_BYTES) as usize
}
