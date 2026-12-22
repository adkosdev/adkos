//! SHA-256 from `libcrux-sha2`: the streaming code generated from HACL\*,
//! proved correct, memory safe and free of secret-dependent timing.
//!
//! Crypto: wraps libcrux-sha2
//!
//! Attack: pending AUD-1, replaced by audited libraries

use core::fmt;

use libcrux_sha2::hacl::{self, state_t_256};

/// The longest piece handed to HACL\* in one call: it takes lengths as `u32`.
const PIECE: usize = 1 << 30;

#[derive(Clone)]
pub struct Sha256 {
    state: state_t_256,
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Sha256").finish_non_exhaustive()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// A state as HACL\*'s `malloc_256` makes it.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: state_t_256 {
                block_state: hacl::h256,
                buf: [0; 64],
                total_len: 0,
            },
        }
    }

    /// Adds `data`. HACL\* refuses input past SHA-2's length limit (2^61 bytes),
    /// which no caller can reach, so its error code is not checked.
    pub fn update(&mut self, data: &[u8]) {
        for piece in data.chunks(PIECE) {
            hacl::update_256(&mut self.state, piece, piece.len() as u32);
        }
    }

    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        let mut out = [0; 32];
        hacl::digest_256(&self.state, &mut out);
        out
    }
}

#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(data);
    hash.finish()
}
