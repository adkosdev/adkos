//! `adkfs`, the file system of every volume. A format is in a module of its
//! number: the one in use is [`v7`].
//!
//! Attack: `fuzz fs_v7_structures`, `fuzz fs_v7_volume`, `fuzz fs_v7_files`

#![no_std]
#![forbid(unsafe_code)]

#[expect(
    unused_imports,
    reason = "`vec!` is for cargo-mutants, which replaces a body that returns a `Vec` with one"
)]
#[macro_use]
extern crate alloc;

use adkos_bytes::le;

mod siphash;
pub mod v7;

/// The `LEN` bytes at `AT` of `raw`; a field past the end does not compile.
fn field<const AT: usize, const LEN: usize, const N: usize>(raw: &[u8; N]) -> [u8; LEN] {
    const { assert!(AT + LEN <= N) };
    let mut bytes = [0; LEN];
    bytes.copy_from_slice(&raw[AT..const { AT + LEN }]);
    bytes
}

/// The little-endian `u32` at `AT` of `raw`.
fn word<const AT: usize, const N: usize>(raw: &[u8; N]) -> u32 {
    le::u32(field::<AT, 4, N>(raw))
}

/// The little-endian `u64` at `AT` of `raw`.
fn long<const AT: usize, const N: usize>(raw: &[u8; N]) -> u64 {
    le::u64(field::<AT, 8, N>(raw))
}
