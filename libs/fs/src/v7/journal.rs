//! A block transaction in the journal: its blocks go to the slots before they
//! go home, so a power loss leaves all of them or none.
//!
//! Attack: `fuzz fs_v7_volume`,
//! `libs/fs/src/v7/volume/power_cuts.rs::a_power_cut_keeps_whole_commits`

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::groups::{JOURNAL, MAX_SLOTS};
use super::{BLOCK, Block, Reserved, put, zeros};
use crate::{long, word};

/// What every block of the journal starts with.
pub(super) const MAGIC: [u8; 8] = *b"adkjrnl\x03";
const BLOCK_COMMIT: u8 = 1;
/// Where the numbers of the blocks start.
const NUMBERS: usize = 128;
/// Where the copies of a transaction's blocks start.
pub(super) const FIRST_SLOT: u64 = JOURNAL + 1;

const _: () = assert!(NUMBERS + 8 * MAX_SLOTS as usize == BLOCK);

/// The first block of the journal: the blocks of a transaction and where they
/// go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// The generation the transaction makes.
    pub generation: u64,
    /// Where each block goes, in the order of the slots.
    pub numbers: Vec<u64>,
}

impl Descriptor {
    /// The descriptor in `raw`; `None` when it is none, or when its numbers do
    /// not rise from the superblock's.
    #[must_use]
    pub fn decode(raw: &Block, reserved: Reserved) -> Option<Self> {
        let count = word::<12, _>(raw);
        let is_one = raw[..8] == MAGIC && raw[8] == BLOCK_COMMIT && count <= MAX_SLOTS;
        reserved.check(&raw[9..12]).ok()?;
        reserved.check(&raw[24..NUMBERS]).ok()?;
        let places = raw[NUMBERS..].as_chunks::<8>().0;
        let (used, free) = places.split_at_checked(count as usize)?;
        reserved.check(free.as_flattened()).ok()?;
        let numbers: Vec<u64> = used.iter().map(long::<0, _>).collect();
        let rise = numbers.first() == Some(&0) && numbers.is_sorted_by(|one, next| one < next);
        (is_one && rise).then_some(Self {
            generation: long::<16, _>(raw),
            numbers,
        })
    }

    /// The bytes of the descriptor; `None` when it names more blocks than fit.
    #[must_use]
    pub fn encode(&self) -> Option<Box<Block>> {
        let mut block = zeros();
        let raw = &mut *block;
        put::<0, 8, _>(raw, MAGIC);
        raw[8] = BLOCK_COMMIT;
        put::<12, 4, _>(raw, u32::try_from(self.numbers.len()).ok()?.to_le_bytes());
        put::<16, 8, _>(raw, self.generation.to_le_bytes());
        let places = raw[NUMBERS..].as_chunks_mut::<8>().0;
        let places = places.get_mut(..self.numbers.len())?;
        for (place, number) in places.iter_mut().zip(&self.numbers) {
            *place = number.to_le_bytes();
        }
        Some(block)
    }
}

#[cfg(test)]
mod tests;
