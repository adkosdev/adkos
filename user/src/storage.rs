//! Whole files, read from the files service an answer at a time.
//!
//! Attack: `mutants user/src/storage.rs`

use alloc::vec::Vec;

use crate::file::Fault;

/// All that `get` appends from each offset on until it appends nothing;
/// `None` once that is more than `most` bytes.
pub fn whole(
    most: usize,
    mut get: impl FnMut(u64, &mut Vec<u8>) -> Result<usize, Fault>,
) -> Result<Option<Vec<u8>>, Fault> {
    let mut bytes = Vec::new();
    while get(bytes.len() as u64, &mut bytes)? > 0 {
        if bytes.len() > most {
            return Ok(None);
        }
    }
    Ok(Some(bytes))
}
