//! DMA memory that a device and its driver share: what is written is handed
//! over at once, and what is read is taken back first.
//!
//! Attack: none, moves bytes to and from memory the driver owns; each driver
//! judges what the device left there

use crate::{Dma, Error};

/// Writes `bytes` at `at` in `memory` and hands them over, so the device
/// sees them before anything written later: only what tells it to look has to
/// come after.
pub fn put(memory: &mut Dma, at: usize, bytes: &[u8]) -> Result<(), Error> {
    if memory.write(at, bytes) {
        memory.hand_over(at..at.saturating_add(bytes.len()))
    } else {
        Err(Error::BadAddress)
    }
}

/// The same for a word, in one write that the device cannot see half of.
pub fn put_word(memory: &mut Dma, at: usize, word: u32) -> Result<(), Error> {
    if memory.store_u32(at, word) {
        memory.hand_over(at..at.saturating_add(4))
    } else {
        Err(Error::BadAddress)
    }
}

/// The `N` bytes at `at` in `memory`, as the device left them once it
/// said, in an event or its cycle bit, that they are there.
pub fn taken<const N: usize>(memory: &mut Dma, at: usize) -> Result<[u8; N], Error> {
    memory.take_back(at..at.saturating_add(N))?;
    memory.read(at).ok_or(Error::BadAddress)
}

/// The same for the word at `at`, in one read that the device cannot
/// tear.
pub fn taken_word(memory: &mut Dma, at: usize) -> Result<u32, Error> {
    memory.take_back(at..at.saturating_add(4))?;
    memory.word(at).ok_or(Error::BadAddress)
}

/// The bus address of offset `at` in `memory`.
#[must_use]
pub const fn bus_address(memory: &Dma, at: usize) -> u64 {
    memory.address().saturating_add(at as u64)
}
