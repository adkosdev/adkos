//! Block I/O: the cache of recently read blocks, and the reads and writes
//! that go through it to the device. Reads serve blocks of the open
//! transaction first and check a sealed volume's blocks against its tag
//! tree; writes queue in the transaction for the journal.
//!
//! Attack: `fuzz fs_image`, `fuzz serve_file`

use super::{BLOCK, BLOCK_BYTES, Device, Error, Fs, PAGES, Page, Result};

pub(crate) const PAGE_BLOCKS: usize = 8;
const PAGE_SPAN: u64 = PAGE_BLOCKS as u64;

impl<D: Device> Fs<D> {
    pub(crate) fn get(&mut self, block: u64, data: &mut [u8; BLOCK]) -> Result<()> {
        if let Some(pending) = self.pending.get(&block) {
            *data = *pending;
            return Ok(());
        }
        if let (0, Some(seal)) = (block, &self.seal) {
            *data = seal.first;
            return Ok(());
        }
        let cached = self.raw_get(block, data)?;
        if !self.covered(block) {
            return Ok(());
        }
        let slot = page(&mut self.cache, block);
        if cached && slot.checked.get(within(block)) == Some(&true) {
            return Ok(());
        }
        self.verify(block, data)?;
        let slot = page(&mut self.cache, block);
        let line_still_holds_block = slot.first == page_start(block);
        if cached && line_still_holds_block {
            let at = within(block);
            if let Some((copy, checked)) = slot.block(at) {
                *copy = *data;
                *checked = true;
            }
        }
        Ok(())
    }

    /// Reads `block` through the page cache, unchecked; true when the block
    /// is in the cache.
    pub(crate) fn raw_get(&mut self, block: u64, data: &mut [u8; BLOCK]) -> Result<bool> {
        if block >= self.blocks {
            return Err(Error::Device);
        }
        let first = page_start(block);
        let slot = page(&mut self.cache, block);
        if slot.first != first {
            let count = usize::try_from(self.blocks.saturating_sub(first))
                .map_or(PAGE_BLOCKS, |left| left.min(PAGE_BLOCKS));
            slot.count = count;
            slot.checked.fill(false);
            slot.first = u64::MAX;
            if !self.device.read_blocks(first, slot.held()) {
                return if self.device.read(block, data) {
                    Ok(false)
                } else {
                    Err(Error::Device)
                };
            }
            slot.first = first;
        }
        *data = *slot.held().get(within(block)).ok_or(Error::Corrupt)?;
        Ok(true)
    }

    pub(crate) fn put(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<()> {
        if !self.journaling && self.sealed() {
            self.pending.insert(block, *data);
            return Ok(());
        }
        if !self.journaling {
            return self.raw_put(block, data);
        }
        if block >= self.blocks || (1..self.bitmap_start()).contains(&block) {
            return Err(Error::Corrupt);
        }
        if !self.pending.contains_key(&block) && !self.reserve_path(block) {
            return Err(Error::TooLarge);
        }
        self.pending.insert(block, *data);
        Ok(())
    }

    /// Waits until every write so far is on stable storage.
    pub(crate) fn barrier(&mut self) -> Result<()> {
        if self.device.flush() {
            Ok(())
        } else {
            self.failed = true;
            Err(Error::Device)
        }
    }

    pub(crate) fn raw_put(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<()> {
        if block < self.blocks && self.device_write(block, data) {
            Ok(())
        } else {
            Err(Error::Device)
        }
    }

    pub(crate) fn device_write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let written = self.device.write(block, data);
        let slot = page(&mut self.cache, block);
        if slot.first == page_start(block) {
            let at = within(block);
            match slot.block(at) {
                Some((cached, checked)) if written => {
                    *cached = *data;
                    *checked = false;
                }
                _ => slot.first = u64::MAX,
            }
        }
        written
    }
}

impl Page {
    /// The blocks this line holds.
    fn held(&mut self) -> &mut [[u8; BLOCK]] {
        self.blocks.get_mut(..self.count).unwrap_or_default()
    }

    /// The block at `at` of those this line holds, and its checked mark.
    fn block(&mut self, at: usize) -> Option<(&mut [u8; BLOCK], &mut bool)> {
        let held = self.blocks.get_mut(..self.count)?;
        Some((held.get_mut(at)?, self.checked.get_mut(at)?))
    }
}

pub(crate) fn place(position: u64) -> (u64, usize) {
    (
        position / BLOCK_BYTES,
        usize::try_from(position % BLOCK_BYTES).unwrap_or(0),
    )
}

fn within(block: u64) -> usize {
    usize::try_from(block % PAGE_SPAN).unwrap_or(0)
}

pub(crate) fn line(block: u64) -> usize {
    usize::try_from(block / PAGE_SPAN % PAGES).unwrap_or(0)
}

/// The first block of the cache page that holds `block`.
fn page_start(block: u64) -> u64 {
    block.saturating_sub(block % PAGE_SPAN)
}

/// The cache page that holds `block` when it is cached.
#[expect(
    clippy::indexing_slicing,
    reason = "the cache holds PAGES pages from `new` on and `line` is below PAGES"
)]
fn page(cache: &mut [Page], block: u64) -> &mut Page {
    &mut cache[line(block)]
}
