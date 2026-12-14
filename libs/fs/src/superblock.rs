//! The layout of block 0, the superblock. Every volume has the magic, the
//! geometry (block count, inode count and journal size) and the head of the
//! orphan list; format 5 and later add the directory name key, and a sealed
//! volume (format 6) adds the root of its tag tree, a generation, the boot
//! epoch, a digest of the blocks written with it and its own tag in the last
//! bytes. All integers are little-endian.
//!
//! Attack: `fuzz fs_image`, `fuzz serve_file`

use core::ops::Range;

use super::seal::TAG;
use super::{BLOCK, field, long, word};

/// The format magic.
pub(crate) const MAGIC: Range<usize> = 0..8;
const BLOCKS: usize = 8;
const INODES: usize = 16;
const JOURNAL: usize = 20;
const ORPHANS: usize = 28;
/// The block count, inode count and journal size, which never change.
pub(crate) const GEOMETRY: Range<usize> = BLOCKS..ORPHANS;
const NAME_KEY: usize = 32;
const ROOT: usize = 48;
const GENERATION: usize = ROOT + TAG;
const EPOCH: usize = GENERATION + 8;
const DIGEST: usize = EPOCH + 8;
/// Where the superblock's own tag starts; it covers every byte before it.
pub(crate) const SEAL: usize = BLOCK - TAG;
const _: () = assert!(DIGEST + TAG <= SEAL);

/// Writes `bytes` at `AT` of `raw`; a field past the end does not compile.
fn set_field<const AT: usize, const LEN: usize, const N: usize>(
    raw: &mut [u8; N],
    bytes: [u8; LEN],
) {
    const { assert!(AT + LEN <= N) };
    raw[AT..const { AT + LEN }].copy_from_slice(&bytes);
}

/// The volume's size in blocks.
pub(crate) fn blocks(first: &[u8; BLOCK]) -> u64 {
    long::<BLOCKS, _>(first)
}

/// The number of inodes.
pub(crate) fn inodes(first: &[u8; BLOCK]) -> u32 {
    word::<INODES, _>(first)
}

/// The journal's size in blocks.
pub(crate) fn journal(first: &[u8; BLOCK]) -> u64 {
    long::<JOURNAL, _>(first)
}

pub(crate) fn set_geometry(first: &mut [u8; BLOCK], blocks: u64, inodes: u32, journal: u64) {
    set_field::<BLOCKS, 8, _>(first, blocks.to_le_bytes());
    set_field::<INODES, 4, _>(first, inodes.to_le_bytes());
    set_field::<JOURNAL, 8, _>(first, journal.to_le_bytes());
}

/// The first inode of the orphan list, or 0 when it is empty.
pub(crate) fn orphans(first: &[u8; BLOCK]) -> u32 {
    word::<ORPHANS, _>(first)
}

pub(crate) fn set_orphans(first: &mut [u8; BLOCK], head: u32) {
    set_field::<ORPHANS, 4, _>(first, head.to_le_bytes());
}

/// The key of the directory name hash.
pub(crate) fn name_key(first: &[u8; BLOCK]) -> [u64; 2] {
    [
        long::<NAME_KEY, _>(first),
        long::<{ NAME_KEY + 8 }, _>(first),
    ]
}

pub(crate) fn set_name_key(first: &mut [u8; BLOCK], key: [u64; 2]) {
    set_field::<NAME_KEY, 8, _>(first, key[0].to_le_bytes());
    set_field::<{ NAME_KEY + 8 }, 8, _>(first, key[1].to_le_bytes());
}

/// The tag of the tag tree's root node.
pub(crate) fn root(first: &[u8; BLOCK]) -> [u8; TAG] {
    field::<ROOT, TAG, _>(first)
}

pub(crate) fn set_root(first: &mut [u8; BLOCK], root: [u8; TAG]) {
    set_field::<ROOT, TAG, _>(first, root);
}

/// How many times the superblock was rewritten, so an older copy cannot
/// replace a newer one.
pub(crate) fn generation(first: &[u8; BLOCK]) -> u64 {
    long::<GENERATION, _>(first)
}

pub(crate) fn set_generation(first: &mut [u8; BLOCK], generation: u64) {
    set_field::<GENERATION, 8, _>(first, generation.to_le_bytes());
}

/// The boot epoch recorded for the TPM counter.
pub(crate) fn epoch(first: &[u8; BLOCK]) -> u64 {
    long::<EPOCH, _>(first)
}

pub(crate) fn set_epoch(first: &mut [u8; BLOCK], epoch: u64) {
    set_field::<EPOCH, 8, _>(first, epoch.to_le_bytes());
}

/// The digest of the other blocks written in the same transaction.
pub(crate) fn digest(first: &[u8; BLOCK]) -> [u8; TAG] {
    field::<DIGEST, TAG, _>(first)
}

pub(crate) fn set_digest(first: &mut [u8; BLOCK], digest: [u8; TAG]) {
    set_field::<DIGEST, TAG, _>(first, digest);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The offsets are part of the on-disk format: they must never move.
    #[test]
    fn offsets_match_the_on_disk_format() {
        assert_eq!(MAGIC, 0..8);
        assert_eq!(GEOMETRY, 8..28);
        assert_eq!(
            [BLOCKS, INODES, JOURNAL, ORPHANS, NAME_KEY],
            [8, 16, 20, 28, 32]
        );
        assert_eq!(
            [ROOT, GENERATION, EPOCH, DIGEST, SEAL],
            [48, 64, 72, 80, 496]
        );
    }
}
