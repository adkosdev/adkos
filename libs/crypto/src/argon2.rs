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

/// Why [`argon2id`] stretched nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Parameters RFC 9106 does not allow: no pass, less than 8 KiB of
    /// memory, a salt shorter than 8 bytes, an output shorter than 4 bytes,
    /// or a password, salt or output of 2^32 bytes or more.
    BadCost,
    /// The memory the cost asks for could not be had.
    NoMemory,
}

/// Stretches `password` with `salt` into `out` at `cost`. The work area,
/// which holds what the password became, is wiped before it is freed.
///
/// # Errors
///
/// [`Refused::BadCost`] for parameters Argon2id does not take, and
/// [`Refused::NoMemory`] when the memory it asks for could not be had, so
/// a caller can tell a secret it never checked from a wrong one.
pub fn argon2id(password: &[u8], salt: &[u8], cost: Cost, out: &mut [u8]) -> Result<(), Refused> {
    let params = Params::new(cost.memory_kib, cost.passes, 1, Some(out.len()))
        .map_err(|_| Refused::BadCost)?;
    let mut memory = Vec::new();
    memory
        .try_reserve_exact(params.block_count())
        .map_err(|_| Refused::NoMemory)?;
    memory.resize(params.block_count(), Block::new());
    let hashed = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, out, &mut memory);
    memory.zeroize();
    hashed.map_err(|_| Refused::BadCost)
}
