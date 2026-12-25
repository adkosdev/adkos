//! The kernel's records of the boot, as the bytes and fields read from them.
//!
//! Attack: `mutants user/src/boot_records.rs`

use alloc::vec::Vec;

use crate::MAX_MESSAGE;

type Failure = &'static str;

/// The whole record that `read` copies pieces of from an offset on, refused
/// past `limit` bytes.
///
/// # Errors
///
/// That it cannot be read or is too large.
pub fn read_whole(
    limit: usize,
    read: impl Fn(u64, &mut [u8]) -> Option<usize>,
) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    let mut chunk = [0; MAX_MESSAGE];
    loop {
        let len = read(bytes.len() as u64, &mut chunk).ok_or("unreadable")?;
        if len == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(chunk.get(..len).ok_or("unreadable")?);
        if bytes.len() > limit {
            return Err("too large");
        }
    }
}

/// The number after `name=` in `record`, whose fields spaces separate.
#[must_use]
pub fn field(record: &[u8], name: &str) -> Option<u64> {
    core::str::from_utf8(record)
        .ok()?
        .split_ascii_whitespace()
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests;
