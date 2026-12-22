//! SHA-512 and SHA-384 from `libcrux-sha2`: the streaming code generated from
//! HACL\*, proved correct, memory safe and free of secret-dependent timing.
//!
//! Crypto: wraps libcrux-sha2
//!
//! Attack: pending COB-6, mutants over the crate, every survivor killed

use core::fmt;

use libcrux_sha2::hacl::{self, state_t_512};

/// The longest piece handed to HACL\* in one call: it takes lengths as `u32`.
const PIECE: usize = 1 << 30;

#[derive(Clone)]
pub struct Sha512 {
    state: state_t_512,
}

impl fmt::Debug for Sha512 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Sha512").finish_non_exhaustive()
    }
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: start(hacl::h512),
        }
    }

    /// Adds `data`. HACL\* refuses input past SHA-2's length limit (2^64 bytes here),
    /// which no caller can reach, so its error code is not checked.
    pub fn update(&mut self, data: &[u8]) {
        for (piece, len) in pieces(data) {
            hacl::update_512(&mut self.state, piece, len);
        }
    }

    #[must_use]
    pub fn finish(self) -> [u8; 64] {
        let mut out = [0; 64];
        hacl::digest_512(&self.state, &mut out);
        out
    }
}

#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finish()
}

#[must_use]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut state = start(hacl::h384);
    for (piece, len) in pieces(data) {
        hacl::update_384(&mut state, piece, len);
    }
    let mut out = [0; 48];
    hacl::digest_384(&state, &mut out);
    out
}

/// A state as HACL\*'s `malloc_512` and `malloc_384` make it.
const fn start(initial: [u64; 8]) -> state_t_512 {
    state_t_512 {
        block_state: initial,
        buf: [0; 128],
        total_len: 0,
    }
}

/// `data` in pieces short enough for HACL\*, each with its length.
fn pieces(data: &[u8]) -> impl Iterator<Item = (&[u8], u32)> {
    data.chunks(PIECE).map(|piece| (piece, piece.len() as u32))
}
