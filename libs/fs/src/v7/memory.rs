//! A disk in memory, for a volume built or checked without a disk.
//!
//! Attack: `fuzz serve_directory`

use alloc::boxed::Box;
use alloc::collections::BTreeMap;

use super::volume::Device;
use super::{BLOCK, Block};

/// The disk. It takes room only for the blocks written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Memory {
    /// How many blocks it has.
    pub len: u64,
    /// The blocks written, by number; the others are zeros.
    pub blocks: BTreeMap<u64, Box<Block>>,
}

impl Memory {
    /// A disk of `len` blocks of zeros.
    #[must_use]
    pub const fn new(len: u64) -> Self {
        Self {
            len,
            blocks: BTreeMap::new(),
        }
    }

    fn has(&self, first: u64, count: usize) -> bool {
        let end = first.checked_add(count as u64);
        end.is_some_and(|end| end <= self.len)
    }
}

impl Device for &mut Memory {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        if !self.has(first, blocks.len()) {
            return false;
        }
        for (number, block) in (first..).zip(blocks) {
            let stored = self.blocks.get(&number);
            *block = stored.map_or([0; BLOCK], |stored| **stored);
        }
        true
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        if !self.has(first, blocks.len()) {
            return false;
        }
        for (number, block) in (first..).zip(blocks) {
            self.blocks.insert(number, Box::new(*block));
        }
        true
    }

    fn flush(&mut self) -> bool {
        true
    }

    fn discard(&mut self, first: u64, len: u64) {
        for number in first..first.saturating_add(len) {
            self.blocks.remove(&number);
        }
    }
}

#[cfg(test)]
mod tests;
