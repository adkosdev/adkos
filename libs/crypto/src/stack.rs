//! The stack that work on secrets leaves behind.
//!
//! Attack: `mutants libs/crypto/src/stack.rs`

use libcrux_secrets::Zeroize;

/// Does `work` and then overwrites the `BYTES` of stack below its caller,
/// where `work` moved, copied and hashed what it worked with.
#[inline(never)]
pub fn then_wiped<const BYTES: usize, T>(work: impl FnOnce() -> T) -> T {
    let done = apart(work);
    wipe::<BYTES>();
    done
}

/// Keeps `work` in a frame of its own, below the one that wipes it.
#[inline(never)]
fn apart<T>(work: impl FnOnce() -> T) -> T {
    work()
}

#[inline(never)]
fn wipe<const BYTES: usize>() {
    let mut below = [0_u8; BYTES];
    below.zeroize();
}
