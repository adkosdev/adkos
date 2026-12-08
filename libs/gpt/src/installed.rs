//! The disk of an installed machine ([installer](../../../docs/installer.md)):
//! a protective MBR, a GPT and five partitions in a fixed order, the same on
//! x86-64 and on 64-bit Arm. `cargo xtask` and the installer both write it with
//! [`table`] and [`seal`].

use crate::{BLOCK, DATA, Disk, ENTRY, ESP, Layout, SLOT, STAGING};

/// The partitions, in order: the ESP, base slots A and B, staging and data.
pub const KINDS: [[u8; 16]; PARTITIONS] = [ESP, SLOT, SLOT, STAGING, DATA];
pub const PARTITIONS: usize = 5;
/// The entries of the table, the fewest GPT allows: 16 KiB.
pub const ENTRIES: usize = 128;
pub const TABLE: usize = ENTRIES * ENTRY;
/// Every partition starts on a 1 MiB boundary.
pub const ALIGN: u64 = 2048;
/// The staging partition's size: 4 MiB.
pub const STAGING_BLOCKS: u64 = 8192;
const TABLE_BLOCKS: u64 = (TABLE / BLOCK) as u64;
/// The protective MBR and the primary header, before the primary table.
const HEAD_BLOCKS: u64 = 2;

/// One partition of [`KINDS`] to lay out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    pub blocks: u64,
    pub unique: [u8; 16],
    pub attributes: u64,
}

/// Fills `entries` with `parts`, in the order of [`KINDS`], each on an
/// [`ALIGN`] boundary from the first, and answers where each starts and the
/// fewest blocks a disk needs to hold them and the backup table. `None` for
/// an empty partition, a table of another size or a size that overflows.
pub fn table(
    entries: &mut [u8; TABLE],
    parts: &[Part; PARTITIONS],
) -> Option<([u64; PARTITIONS], u64)> {
    entries.fill(0);
    let mut starts = [0; PARTITIONS];
    let mut first = ALIGN;
    let places = parts.iter().zip(KINDS).zip(&mut starts).enumerate();
    for (index, ((part, kind), start)) in places {
        let last = first.checked_add(part.blocks.checked_sub(1)?)?;
        crate::entry(
            entries,
            index,
            kind,
            part.unique,
            (first, last),
            part.attributes,
        )?;
        *start = first;
        first = last.checked_add(1)?.checked_next_multiple_of(ALIGN)?;
    }
    let blocks = first.checked_add(TABLE_BLOCKS + 1)?;
    Some((starts, blocks))
}

/// Writes the protective MBR, then the primary and backup headers with
/// `entries`, for a disk named `guid`. `None` when a write fails or the disk
/// is too small for the tables.
pub fn seal(disk: &mut impl Disk, entries: &[u8; TABLE], guid: [u8; 16]) -> Option<()> {
    let last = disk.last_block();
    let backup = last.checked_sub(TABLE_BLOCKS)?;
    let first_usable = HEAD_BLOCKS + TABLE_BLOCKS;
    let last_usable = backup.checked_sub(1).filter(|&last| last >= first_usable)?;
    for (current, alternate, at) in [(1, last, HEAD_BLOCKS), (last, 1, backup)] {
        let layout = Layout {
            current,
            alternate,
            first_usable,
            last_usable,
            entries: at,
            disk: guid,
        };
        let mut header = [0; BLOCK];
        crate::seal(&layout, &mut header, entries)?;
        if !(disk.write(current, &header) && disk.write(at, entries)) {
            return None;
        }
    }
    disk.write(0, &protective_mbr(last)).then_some(())
}

/// One partition of type `0xEE` over the whole disk, as far as 32 bits
/// reach.
fn protective_mbr(last: u64) -> [u8; BLOCK] {
    let mut mbr = [0; BLOCK];
    let size = u32::try_from(last).unwrap_or(u32::MAX);
    mbr[446 + 4] = 0xee;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&size.to_le_bytes());
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    mbr
}

#[cfg(test)]
mod tests;
