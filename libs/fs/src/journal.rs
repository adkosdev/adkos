//! The journal: every change is written to the journal first, then to its
//! home, so a commit cut by a power loss replays whole or not at all.
//!
//! Attack: `fuzz fs_image`, `fuzz serve_file`

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use adkos_bytes::le;

use super::{
    BLOCK, DESCRIPTOR, DESCRIPTOR_HEADER, DESCRIPTORS, Device, Error, Fs, Health, JOURNAL_START,
    MAX_TRANSACTION, Result, word,
};

pub(crate) const JOURNAL_MAGIC: [u8; 8] = *b"adkjrnl\x02";
/// The first journal slot, where the copy of the first pending block goes.
const SLOTS: u64 = JOURNAL_START + DESCRIPTORS;

impl<D: Device> Fs<D> {
    pub(crate) fn transaction<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.recover_if_failed()?;
        self.settle_debts()?;
        let result = work(self);
        if result.is_err() {
            self.pending.clear();
            if let Some(seal) = self.seal.as_mut() {
                seal.dirty.clear();
            }
            return result;
        }
        self.commit()?;
        result
    }

    /// Finishes what the last recovery left undone because the disk refused
    /// writes, before the volume changes again.
    fn settle_debts(&mut self) -> Result<()> {
        self.land()?;
        if self.health != Health::Unreaped {
            return Ok(());
        }
        self.health = Health::Sound;
        let reaped = self.reap();
        if reaped.is_err() && self.health == Health::Sound {
            self.health = Health::Unreaped;
        }
        reaped
    }

    /// Writes the held blocks home, the journal that carries them first and
    /// with the bytes it had: after a failed flush the disk may have lost it,
    /// and a power loss must not find the homes half written without it.
    /// While the disk refuses, they stay held.
    pub(crate) fn land(&mut self) -> Result<()> {
        if self.held.is_empty() {
            return Ok(());
        }
        let held = core::mem::take(&mut self.held);
        let descriptor = core::mem::take(&mut self.held_by);
        if self.write_through(&descriptor, &held) {
            Ok(())
        } else {
            self.held = held;
            self.held_by = descriptor;
            Err(Error::Device)
        }
    }

    /// Drops changes that never reached the device, so that reads do not see
    /// them, and marks the volume failed.
    fn discard_pending(&mut self) {
        self.pending.clear();
        if let Some(seal) = self.seal.as_mut() {
            seal.dirty.clear();
        }
        self.health = Health::Failed;
    }

    /// Writes the pending blocks through the journal. When sealing them
    /// fails nothing has reached the device, so the changes are dropped.
    fn commit(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        if let Err(error) = self.seal_pending() {
            self.discard_pending();
            return Err(error);
        }
        let pending = core::mem::take(&mut self.pending);
        self.sequence = self.sequence.wrapping_add(1);
        let mut descriptor = [0; DESCRIPTOR];
        descriptor[..8].copy_from_slice(&JOURNAL_MAGIC);
        descriptor[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        let count = u32::try_from(pending.len()).map_err(|_| Error::TooLarge)?;
        descriptor[16..20].copy_from_slice(&count.to_le_bytes());
        let homes = homes_mut(&mut descriptor);
        for (index, &block) in pending.keys().enumerate() {
            *homes.get_mut(index).ok_or(Error::TooLarge)? = block.to_le_bytes();
        }
        let sum = checksum(&descriptor, pending.values());
        descriptor[20..24].copy_from_slice(&sum.to_le_bytes());
        if !self.write_through(descriptor.as_chunks().0, &pending) {
            self.health = Health::Failed;
            self.landing = pending.get(&0).copied();
            return Err(Error::Device);
        }
        self.sealed_written(&pending);
        Ok(())
    }

    /// Writes `blocks` to the journal under `descriptor` and then home, in
    /// the order of [`steps`]; false once the device refuses one.
    fn write_through(
        &mut self,
        descriptor: &[[u8; BLOCK]],
        blocks: &BTreeMap<u64, [u8; BLOCK]>,
    ) -> bool {
        let blocks: Vec<(u64, &[u8; BLOCK])> =
            blocks.iter().map(|(&at, data)| (at, data)).collect();
        steps(blocks.len()).all(|step| {
            #[expect(
                clippy::indexing_slicing,
                clippy::arithmetic_side_effects,
                reason = "`steps(blocks.len())` yields indices below `blocks.len()` and `DESCRIPTORS`"
            )]
            match step {
                Step::Copy(index) => self.device_write(SLOTS + index as u64, blocks[index].1),
                Step::Descriptor(index) => {
                    self.device_write(JOURNAL_START + index as u64, &descriptor[index])
                }
                Step::Home(index) => self.device_write(blocks[index].0, blocks[index].1),
                Step::Clear => self.device_write(JOURNAL_START, &[0; BLOCK]),
                Step::Flush => self.device.flush(),
            }
        })
    }

    /// Takes the transaction in the journal, if it holds a whole one: reads
    /// find its blocks in memory until [`Fs::land`] writes them home.
    pub(crate) fn replay(&mut self, current: bool) -> Result<()> {
        let mut descriptor = [0; DESCRIPTOR];
        for (part, slot) in descriptor.as_chunks_mut().0.iter_mut().zip(JOURNAL_START..) {
            self.get(slot, part)?;
        }
        let Some(count) = journaled(&descriptor, self.capacity()) else {
            return Ok(());
        };
        let stored = word::<20, _>(&descriptor);
        let mut blocks = vec![[0; BLOCK]; count];
        for (data, slot) in blocks.iter_mut().zip(SLOTS..) {
            self.get(slot, data)?;
        }
        let read = descriptor.as_chunks().0.to_vec();
        descriptor[20..24].fill(0);
        if checksum(&descriptor, blocks.iter()) != stored {
            return Ok(());
        }
        let mut targets = Vec::with_capacity(count);
        for (index, data) in blocks.into_iter().enumerate() {
            let at = target(&descriptor, index, self.bitmap_start(), self.blocks)?;
            targets.push((at, data));
        }
        if !self.replayable(&targets, current) {
            return Ok(());
        }
        for page in &mut self.cache {
            page.checked.fill(false);
        }
        if let Some(seal) = self.seal.as_mut() {
            seal.forget();
            if let Some((_, first)) = targets.iter().find(|(at, _)| *at == 0) {
                seal.first = *first;
            }
        }
        self.recovered = true;
        self.held = targets.into_iter().collect();
        self.held_by = read;
        Ok(())
    }
}

/// One device operation of a commit, in the order `commit` issues them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Copy pending block `n` into journal slot `n`.
    Copy(usize),
    /// Write descriptor block `n`; block 0 carries the magic and goes last.
    Descriptor(usize),
    /// Write pending block `n` to its home.
    Home(usize),
    /// Clear descriptor block 0, ending the transaction.
    Clear,
    /// Wait until every write before is on stable storage. Between two
    /// flushes a disk with a write cache may land writes in any order or not
    /// at all, so the checksum guards the journal and the flushes keep the
    /// homes after it and the clear after them.
    Flush,
}

pub(crate) fn steps(count: usize) -> impl Iterator<Item = Step> {
    (0..count)
        .map(Step::Copy)
        .chain((0..DESCRIPTOR / BLOCK).rev().map(Step::Descriptor))
        .chain(core::iter::once(Step::Flush))
        .chain((0..count).map(Step::Home))
        .chain([Step::Flush, Step::Clear])
}

/// The number of blocks a journal descriptor claims, if it holds a transaction at all.
pub(crate) fn journaled(descriptor: &[u8; DESCRIPTOR], capacity: usize) -> Option<usize> {
    let count = word::<16, _>(descriptor) as usize;
    (descriptor[..8] == JOURNAL_MAGIC && (1..=capacity.min(MAX_TRANSACTION)).contains(&count))
        .then_some(count)
}

/// Target of journaled block `index`; never the journal itself nor past the volume.
pub(crate) fn target(
    descriptor: &[u8; DESCRIPTOR],
    index: usize,
    journal_end: u64,
    blocks: u64,
) -> Result<u64> {
    let target = homes(descriptor)
        .get(index)
        .map(|target| le::u64(*target))
        .ok_or(Error::Corrupt)?;
    if (1..journal_end).contains(&target) || target >= blocks {
        return Err(Error::Corrupt);
    }
    Ok(target)
}

pub(crate) fn checksum<'a>(
    descriptor: &[u8],
    blocks: impl Iterator<Item = &'a [u8; BLOCK]>,
) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(descriptor);
    for block in blocks {
        hasher.update(block);
    }
    hasher.finalize()
}

/// The home blocks a journal descriptor lists, one per journaled block.
pub(crate) fn homes(descriptor: &[u8; DESCRIPTOR]) -> &[[u8; 8]] {
    descriptor[DESCRIPTOR_HEADER..].as_chunks().0
}

fn homes_mut(descriptor: &mut [u8; DESCRIPTOR]) -> &mut [[u8; 8]] {
    descriptor[DESCRIPTOR_HEADER..].as_chunks_mut().0
}
