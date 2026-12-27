//! `BLAKE2b` (RFC 7693) from `libcrux-blake2`: generated from HACL\*, proved
//! correct, memory safe and free of secret-dependent timing.
//!
//! Crypto: wraps libcrux-blake2
//!
//! Attack: pending AUD-1, replaced by audited libraries

use libcrux_blake2::{Blake2bBuilder, Error};

/// The longest `BLAKE2b` digest.
const LONGEST: usize = 64;

/// The longest piece handed over in one call: the wrapper takes lengths as `u32`.
const PIECE: usize = 1 << 30;

/// Writes the unkeyed `BLAKE2b` digest of the joined `parts`, with a digest
/// length of `out.len()`, into `out`. Past 64 bytes only the first 64 are
/// written, as a 64-byte digest; an empty `out` gets nothing.
pub fn blake2b(out: &mut [u8], parts: &[&[u8]]) {
    let len = out.len().min(LONGEST);
    if len == 0 {
        return;
    }
    if let Err(error) = digest(&mut out[..len], parts) {
        refuse(&error);
    }
}

/// Writes the 32-byte `BLAKE2b` digest of the joined `parts` under `key`
/// into `out`. The library frees its copy of the key without wiping it, so a
/// secret `key` may stay in the memory of the process: use one only where the
/// process holds it anyway for as long as it lives.
pub fn blake2b_keyed(out: &mut [u8; 32], key: &[u8; 32], parts: &[&[u8]]) {
    if let Err(error) = keyed_digest(out, key, parts) {
        refuse(&error);
    }
}

/// `out` holds 1 to 64 bytes, so the digest length is valid.
fn digest(out: &mut [u8], parts: &[&[u8]]) -> Result<(), Error> {
    let mut state = Blake2bBuilder::new_unkeyed().build_var_digest_len(out.len() as u8)?;
    for piece in pieces(parts) {
        state.update(piece)?;
    }
    state.finalize(out)?;
    Ok(())
}

fn keyed_digest(out: &mut [u8; 32], key: &[u8; 32], parts: &[&[u8]]) -> Result<(), Error> {
    let mut state = Blake2bBuilder::new_keyed_const(key).build_var_digest_len(32)?;
    for piece in pieces(parts) {
        state.update(piece)?;
    }
    state.finalize(out)?;
    Ok(())
}

fn pieces<'a>(parts: &'a [&'a [u8]]) -> impl Iterator<Item = &'a [u8]> {
    parts.iter().flat_map(|part| part.chunks(PIECE))
}

/// The wrapper's errors cannot happen here: the digest length is 1 to 64,
/// every piece is under 4 GiB, `out` is exactly the digest length, and no
/// caller can hash 2^64 bytes. Stopping is safer than returning a wrong tag.
#[expect(
    clippy::panic,
    reason = "an unreachable error must stop, not yield a wrong digest"
)]
fn refuse(error: &Error) -> ! {
    panic!("BLAKE2b: {error}")
}
