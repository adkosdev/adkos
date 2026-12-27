//! What format 7 keeps on the disk, as [its document] fixes it: where each
//! block of the volume's own is, and the superblock, inodes, extents and
//! directories as bytes. Nothing uses it yet: every volume is still format 6.
//!
//! Decoding refuses what this release does not understand. A superblock or an
//! inode is encoded over the bytes that were there, so what a newer release
//! keeps in their reserved bytes under a `compat` flag stays.
//!
//! [its document]: ../../../docs/volume/adkfs.md
//!
//! Attack: `fuzz fs_v7_structures`

use alloc::boxed::Box;

use adkos_bytes::le;

use super::field;

pub mod crypt;
pub mod directory;
pub mod extents;
pub mod files;
pub mod groups;
pub mod inode;
pub mod journal;
pub mod log;
pub mod superblock;
pub mod volume;

/// The bytes of a block.
pub const BLOCK: usize = 4096;
/// The bytes of a tag.
pub const TAG: usize = 32;
/// The bytes of a tag, digest or superblock key.
pub const KEY: usize = 32;
/// The most bytes of a file.
pub const MAX_FILE: u64 = 1 << 56;

/// One block as it is in memory, not encrypted.
pub type Block = [u8; BLOCK];

/// A block of zeros. It is not made in its caller, whose stack would hold 4 KiB
/// more until it returns.
#[inline(never)]
fn zeros() -> Box<Block> {
    Box::new([0; BLOCK])
}

/// A copy of `block`, not made in its caller either.
fn copy(block: &Block) -> Box<Block> {
    let mut copy = zeros();
    copy.copy_from_slice(block);
    copy
}

/// Why bytes are not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// They do not hold what the format says.
    Corrupt,
    /// They hold a feature of a newer release.
    Unsupported,
}

/// Whether reserved bytes must be zero, which an unknown `compat` or
/// `ro_compat` flag of the volume lifts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserved {
    Zero,
    Any,
}

impl Reserved {
    fn check(self, bytes: &[u8]) -> Result<(), Refused> {
        ensure(self == Self::Any || bytes.iter().all(|byte| *byte == 0))
    }
}

fn ensure(holds: bool) -> Result<(), Refused> {
    if holds { Ok(()) } else { Err(Refused::Corrupt) }
}

/// The little-endian `u16` at `AT` of `raw`.
fn half<const AT: usize, const N: usize>(raw: &[u8; N]) -> u16 {
    le::u16(field::<AT, 2, N>(raw))
}

/// Writes `bytes` at `AT` of `raw`; a field past the end does not compile.
fn put<const AT: usize, const LEN: usize, const N: usize>(raw: &mut [u8; N], bytes: [u8; LEN]) {
    const { assert!(AT + LEN <= N) };
    raw[AT..const { AT + LEN }].copy_from_slice(&bytes);
}
