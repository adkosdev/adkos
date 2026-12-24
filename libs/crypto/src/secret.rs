//! A value that must not leave the code that uses it: a key, a password, a
//! recovery code. It is wiped when dropped, has neither `Debug` nor
//! `Display`, so no log, report or panic message can print it, and is read
//! only through [`Secret::expose`], which names each place that reads it.
//! It wipes the place it is dropped from: moving one by value, or copying
//! out what `expose` gives, can leave bytes behind on the stack, so a
//! secret is passed by reference where it can be, and `users` and the shell do
//! their work through [`then_wiped`], which wipes them.
//!
//! ```
//! let key = adkos_crypto::Secret::new([7u8; 32]);
//! assert_eq!(format!("{:?}", key.expose()), format!("{:?}", [7u8; 32]));
//! ```
//!
//! ```compile_fail
//! let key = adkos_crypto::Secret::new([7u8; 32]);
//! let _ = format!("{key:?}");
//! ```
//!
//! ```compile_fail
//! let key = adkos_crypto::Secret::new([7u8; 32]);
//! let _ = format!("{key}");
//! ```
//!
//! ```compile_fail
//! let key = adkos_crypto::Secret::new([7u8; 32]);
//! let copy = key.clone();
//! ```
//!
//! Crypto: wraps zeroize
//!
//! Attack: none, it holds values the code made and reads no input

use zeroize::Zeroize;

/// A secret value, wiped when dropped.
#[expect(
    missing_debug_implementations,
    reason = "a secret is never formatted, so a type that holds one cannot derive Debug by mistake"
)]
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// The secret, for the code that has to use it.
    #[must_use]
    pub const fn expose(&self) -> &T {
        &self.0
    }

    /// The secret, for the code that fills it in place.
    pub const fn expose_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<const N: usize> Secret<[u8; N]> {
    /// Zeros for the code that fills them in place before any use, such as
    /// a key about to be derived or drawn. The code scanner takes what this
    /// returns for no constant (`.github/codeql/extensions`), so a secret
    /// meant to stay a constant is made with [`Secret::new`] instead.
    #[must_use]
    pub const fn unfilled() -> Self {
        Self([0; N])
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Does `work` and then overwrites the `WORDS` words of stack below its caller,
/// where `work` moved, copied and hashed what it worked with.
#[inline(never)]
pub fn then_wiped<const WORDS: usize, T>(work: impl FnOnce() -> T) -> T {
    let done = apart(work);
    wipe::<WORDS>();
    done
}

/// Keeps `work` in a frame of its own, below the one that wipes it.
#[inline(never)]
fn apart<T>(work: impl FnOnce() -> T) -> T {
    work()
}

#[inline(never)]
fn wipe<const WORDS: usize>() {
    let mut below = [0_u64; WORDS];
    below.zeroize();
}
