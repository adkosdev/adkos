//! Shared memory that carries volume headers between `files` and `users`,
//! which are larger than a message.
//!
//! Attack: `fuzz volume_header`

use alloc::vec::Vec;

use adkos_vault::header::COPY;

use crate::{Shared, close};

const PAGE: usize = 4096;

/// New shared memory holding `first` and then `second`, to give away; `None`
/// when there is no memory for it.
#[must_use]
pub fn lend([first, second]: [&[u8]; 2]) -> Option<u64> {
    let len = first.len().checked_add(second.len())?;
    let pages = u64::try_from(len.div_ceil(PAGE).max(1)).ok()?;
    let (handle, memory) = Shared::create(pages).ok()?;
    let written = memory.write_bytes(0, first) == first.len()
        && memory.write_bytes(first.len(), second) == second.len();
    if written {
        return Some(handle);
    }
    let _ = close(handle);
    None
}

/// Copies the `lens` bytes that `memory` holds one after another, and closes
/// it; `None` when a length is past a copy of a header or it holds fewer.
#[must_use]
pub fn take(memory: u64, lens: [u32; 2]) -> Option<[Vec<u8>; 2]> {
    let taken = copy(memory, lens);
    let _ = close(memory);
    taken
}

fn copy(memory: u64, [first, second]: [u32; 2]) -> Option<[Vec<u8>; 2]> {
    let shared = Shared::map(memory).ok()?;
    let part = |offset, len: u32| {
        let len = usize::try_from(len).ok().filter(|len| *len <= COPY)?;
        let mut bytes = alloc::vec![0; len];
        (shared.read_bytes(offset, &mut bytes) == len).then_some(bytes)
    };
    let first = part(0, first)?;
    let second = part(first.len(), second)?;
    Some([first, second])
}
