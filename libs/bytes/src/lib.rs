//! Attack: `libs/bytes/src/proofs.rs::every_read_fits_or_is_none`,
//! `libs/bytes/src/proofs.rs::every_range_fits_or_is_none`

#![no_std]
#![forbid(unsafe_code)]

//! The one reader of numbers in bytes that come from outside: a disk, a
//! peer, a device or the firmware. Every read names its offset, its width and
//! its byte order, and gives `None` instead of reading past the end, so no
//! parser computes a range by hand or assumes the CPU's byte order. Turning
//! bytes into numbers anywhere else is refused by `clippy.toml`.

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

/// Bytes whose fields are read at an offset, each read checked against
/// their length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fields<'a>(&'a [u8]);

/// One reader per width and byte order, all built the same way.
macro_rules! numbers {
    ($($(#[$doc:meta])* $name:ident: $type:ty, $convert:ident;)*) => {
        $(
            $(#[$doc])*
            #[must_use]
            #[expect(clippy::disallowed_methods, reason = "this is the reader the rule points to")]
            pub fn $name(&self, at: usize) -> Option<$type> {
                self.array(at).map(<$type>::$convert)
            }
        )*
    };
}

impl<'a> Fields<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The `len` bytes from `at`, or `None` when they do not all fit.
    #[must_use]
    pub fn bytes(&self, at: usize, len: usize) -> Option<&'a [u8]> {
        self.0.get(at..at.checked_add(len)?)
    }

    /// The bytes from `at` to the end, as fields of their own.
    #[must_use]
    pub fn rest(&self, at: usize) -> Option<Self> {
        self.0.get(at..).map(Self)
    }

    /// The `N` bytes from `at`, or `None` when they do not all fit.
    #[must_use]
    pub fn array<const N: usize>(&self, at: usize) -> Option<[u8; N]> {
        self.bytes(at, N)?.first_chunk().copied()
    }

    #[must_use]
    pub fn u8(&self, at: usize) -> Option<u8> {
        self.0.get(at).copied()
    }

    numbers! {
        /// A little-endian `u16` at `at`.
        u16_le: u16, from_le_bytes;
        /// A little-endian `u32` at `at`.
        u32_le: u32, from_le_bytes;
        /// A little-endian `u64` at `at`.
        u64_le: u64, from_le_bytes;
        /// A big-endian `u16` at `at`.
        u16_be: u16, from_be_bytes;
        /// A big-endian `u32` at `at`.
        u32_be: u32, from_be_bytes;
        /// A big-endian `u64` at `at`.
        u64_be: u64, from_be_bytes;
    }
}
