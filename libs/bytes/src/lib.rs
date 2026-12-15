//! Attack: `libs/bytes/src/proofs.rs::every_read_fits_or_is_none`,
//! `libs/bytes/src/proofs.rs::every_range_fits_or_is_none`

#![no_std]
#![forbid(unsafe_code)]

//! The one reader of numbers in bytes that come from outside: a disk, a
//! peer, a device or the firmware. [`Fields`] reads at an offset, naming its
//! width and byte order, and gives `None` instead of reading past the end;
//! [`be`] and [`le`] turn an array a parser has already cut to width into its
//! number. So no parser computes a range by hand or assumes the CPU's byte
//! order. Turning bytes into numbers anywhere else is refused by
//! `clippy.toml`.

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;

/// Numbers from big-endian arrays already cut to their width, as when a
/// parser has split a header into its fields.
#[expect(
    clippy::disallowed_methods,
    reason = "this is the reader the rule points to"
)]
pub mod be {
    /// A `u16` from its big-endian bytes.
    #[must_use]
    pub const fn u16(bytes: [u8; 2]) -> u16 {
        u16::from_be_bytes(bytes)
    }

    /// A `u32` from its big-endian bytes.
    #[must_use]
    pub const fn u32(bytes: [u8; 4]) -> u32 {
        u32::from_be_bytes(bytes)
    }

    /// A `u64` from its big-endian bytes.
    #[must_use]
    pub const fn u64(bytes: [u8; 8]) -> u64 {
        u64::from_be_bytes(bytes)
    }
}

/// Numbers from little-endian arrays already cut to their width.
#[expect(
    clippy::disallowed_methods,
    reason = "this is the reader the rule points to"
)]
pub mod le {
    /// A `u16` from its little-endian bytes.
    #[must_use]
    pub const fn u16(bytes: [u8; 2]) -> u16 {
        u16::from_le_bytes(bytes)
    }

    /// A `u32` from its little-endian bytes.
    #[must_use]
    pub const fn u32(bytes: [u8; 4]) -> u32 {
        u32::from_le_bytes(bytes)
    }

    /// A `u64` from its little-endian bytes.
    #[must_use]
    pub const fn u64(bytes: [u8; 8]) -> u64 {
        u64::from_le_bytes(bytes)
    }
}

/// Bytes whose fields are read at an offset, each read checked against
/// their length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fields<'a>(&'a [u8]);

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

    /// A little-endian `u16` at `at`.
    #[must_use]
    pub fn u16_le(&self, at: usize) -> Option<u16> {
        self.array(at).map(le::u16)
    }

    /// A little-endian `u32` at `at`.
    #[must_use]
    pub fn u32_le(&self, at: usize) -> Option<u32> {
        self.array(at).map(le::u32)
    }

    /// A little-endian `u64` at `at`.
    #[must_use]
    pub fn u64_le(&self, at: usize) -> Option<u64> {
        self.array(at).map(le::u64)
    }

    /// A big-endian `u16` at `at`.
    #[must_use]
    pub fn u16_be(&self, at: usize) -> Option<u16> {
        self.array(at).map(be::u16)
    }

    /// A big-endian `u32` at `at`.
    #[must_use]
    pub fn u32_be(&self, at: usize) -> Option<u32> {
        self.array(at).map(be::u32)
    }

    /// A big-endian `u64` at `at`.
    #[must_use]
    pub fn u64_be(&self, at: usize) -> Option<u64> {
        self.array(at).map(be::u64)
    }
}
