//! Argon2id (RFC 9106), through `RustCrypto`'s `argon2`: version 0x13, no secret key and no associated data.
//!
//! Crypto: wraps argon2
//!
//! Attack: `mutants libs/crypto/src/argon2.rs`

use alloc::vec::Vec;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroize;

use crate::Secret;

/// The shortest salt RFC 9106 takes.
const MIN_SALT: usize = 8;

/// More stack than Argon2id takes in any build; `tests/argon2_stack.rs`
/// fails if it ever takes more.
const STACK: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub memory_kib: u32,
    pub passes: u32,
    /// The parts the memory is filled in, one after another.
    pub lanes: u32,
}

/// Why [`argon2id`] stretched nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A cost or length RFC 9106 does not take: no pass or lane, less than 8 KiB
    /// of memory a lane, a salt shorter than 8 bytes, an output shorter than 4 bytes,
    /// or a password, salt or output of 2^32 bytes or more.
    BadCost,
    /// The memory the cost asks for could not be had.
    NoMemory,
}

/// Stretches `password` with `salt` into `out` at `cost`. The work area,
/// which holds what the password became, is wiped before it is freed, and
/// the stack below the caller, where Argon2id leaves its first and last
/// blocks and the output, before this returns.
///
/// # Errors
///
/// [`Refused::BadCost`] for a cost or length Argon2id does not take, and
/// [`Refused::NoMemory`] when the memory it asks for could not be had, so
/// a caller can tell a secret it never checked from a wrong one.
pub fn argon2id(password: &[u8], salt: &[u8], cost: Cost, out: &mut [u8]) -> Result<(), Refused> {
    let stretched = stretch(password, salt, cost, out);
    wipe_stack();
    stretched
}

#[inline(never)]
fn stretch(password: &[u8], salt: &[u8], cost: Cost, out: &mut [u8]) -> Result<(), Refused> {
    let params = Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(out.len()))
        .map_err(|_| Refused::BadCost)?;
    if salt.len() < MIN_SALT {
        return Err(Refused::BadCost);
    }
    let mut memory = Secret::new(Vec::new());
    memory
        .expose_mut()
        .try_reserve_exact(params.block_count())
        .map_err(|_| Refused::NoMemory)?;
    memory
        .expose_mut()
        .resize(params.block_count(), Block::new());
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, out, memory.expose_mut())
        .map_err(|_| Refused::BadCost)
}

/// Overwrites the stack that the function called before it from the same
/// caller used, up to [`STACK`] bytes.
#[inline(never)]
fn wipe_stack() {
    let mut below = [0_u8; STACK];
    below.zeroize();
}
