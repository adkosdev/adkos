//! Shared memory that carries volume headers and encrypted blocks between
//! `files` and `users`, which are larger than a message.
//!
//! Attack: `fuzz volume_header`

use alloc::vec::Vec;

use adkos_fs::v7::Block;
use adkos_vault::header::COPY;

use crate::protocol::Fault;
use crate::{Error, MAX_SHARED_PAGES, Shared, release};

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
    release(handle);
    None
}

/// Runs `ask` with new memory that holds `block`, which it gives away, and
/// copies to `block` what the memory holds then.
pub fn lend_block<T, F>(
    block: &mut Block,
    ask: impl FnOnce(u64) -> Result<T, Fault<F>>,
) -> Result<T, Fault<F>> {
    let (handle, memory) = Shared::create(1).map_err(Fault::Channel)?;
    let written = memory.write_bytes(0, block) == block.len();
    let asked = if written {
        ask(handle)
    } else {
        Err(Fault::Channel(Error::BadAddress))
    };
    let answer = asked.inspect_err(|_| release(handle))?;
    if memory.read_bytes(0, block) == block.len() {
        Ok(answer)
    } else {
        Err(Fault::Channel(Error::BadAddress))
    }
}

/// Copies the `lens` bytes that `memory` holds one after another, and closes
/// it; `None` when a length is past a copy of a header or it holds fewer.
#[must_use]
pub fn take(memory: u64, lens: [u32; 2]) -> Option<[Vec<u8>; 2]> {
    let taken = read(memory, lens);
    release(memory);
    taken
}

/// As [`take`], and leaves the memory open.
#[must_use]
pub fn read(memory: u64, [first, second]: [u32; 2]) -> Option<[Vec<u8>; 2]> {
    let shared = Shared::map_lent(memory).ok()?;
    let part = |offset, len: u32| {
        let len = usize::try_from(len).ok().filter(|len| *len <= COPY)?;
        let mut bytes = alloc::vec![0; len];
        (shared.read_bytes(offset, &mut bytes) == len).then_some(bytes)
    };
    let first = part(0, first)?;
    let second = part(first.len(), second)?;
    Some([first, second])
}

/// Both copies fit one shared memory, each at the longest a header may be.
const _: () = assert!(2 * adkos_vault::header::MAX_HEADER as u64 <= MAX_SHARED_PAGES * PAGE as u64);
