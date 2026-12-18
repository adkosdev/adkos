//! Argon2id (RFC 9106), through `RustCrypto`'s `argon2`: one lane, version
//! 0x13, no secret key and no associated data.
//!
//! Attack: `mutants libs/crypto/src/argon2.rs`

use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub memory_kib: u32,
    pub passes: u32,
}

/// Fills `out` with the Argon2id hash of `password` and `salt` at `cost`.
/// `false`, with `out` unspecified, when the parameters are outside what
/// RFC 9106 allows: no pass, less than 8 KiB of memory, a salt shorter than
/// 8 bytes, an output shorter than 4 bytes, or a password, salt or output
/// of 2^32 bytes or more, or when its work area cannot be reserved. The
/// work area, which holds what the password became, is wiped before it is
/// freed.
#[must_use]
pub fn argon2id(password: &[u8], salt: &[u8], cost: Cost, out: &mut [u8]) -> bool {
    let Ok(params) = Params::new(cost.memory_kib, cost.passes, 1, Some(out.len())) else {
        return false;
    };
    let mut memory = Vec::new();
    if memory.try_reserve_exact(params.block_count()).is_err() {
        return false;
    }
    memory.resize(params.block_count(), Block::new());
    let hashed = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, out, &mut memory)
        .is_ok();
    memory.zeroize();
    hashed
}
