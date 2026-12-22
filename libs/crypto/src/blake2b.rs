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

/// `out` holds 1 to 64 bytes, so the digest length is valid.
fn digest(out: &mut [u8], parts: &[&[u8]]) -> Result<(), Error> {
    let mut state = Blake2bBuilder::new_unkeyed().build_var_digest_len(out.len() as u8)?;
    for part in parts {
        for piece in part.chunks(PIECE) {
            state.update(piece)?;
        }
    }
    state.finalize(out)?;
    Ok(())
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
