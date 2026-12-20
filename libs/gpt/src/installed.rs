//! The disk of an installed machine ([installer](../../../docs/installer.md)):
//! a protective MBR, a GPT and five partitions in a fixed order, the same on
//! x86-64 and on 64-bit Arm. `cargo xtask` and the installer both write it with
//! [`table`] and [`seal`].
//!
//! Attack: pending COB-6, mutants over the crate, every survivor killed

use crate::{BLOCK, DATA, Disk, ENTRY, ESP, Layout, SLOT, STAGING, Slot, Table};

/// The partitions, in order: the ESP, base slots A and B, staging and data.
pub const KINDS: [[u8; 16]; PARTITIONS] = [ESP, SLOT, SLOT, STAGING, DATA];
/// How many partitions an installed disk has.
pub const PARTITIONS: usize = 5;
/// The entries of the table, the fewest GPT allows: 16 KiB.
pub const ENTRIES: usize = 128;
/// The bytes of the entries, as [`table`] fills and [`seal`] writes them.
pub const TABLE: usize = ENTRIES * ENTRY;
/// Every partition starts on a 1 MiB boundary.
pub const ALIGN: u64 = 2048;
/// The staging partition's size: 4 MiB.
pub const STAGING_BLOCKS: u64 = 8192;
/// The least size of a base slot on a disk the installer writes: 1 GiB.
/// A slot's size is fixed at install, so it leaves room for every release a
/// machine will run; `cargo xtask release` and the boot scenarios refuse a
/// base over half of it.
pub const SLOT_BLOCKS: u64 = 2_097_152;
const TABLE_BLOCKS: u64 = (TABLE / BLOCK) as u64;
/// The protective MBR and the primary header, before the primary table.
const HEAD_BLOCKS: u64 = 2;
/// The blocks a GPT of [`ENTRIES`] takes at each end of a disk, which an
/// installer erases first.
pub const ENDS: u64 = HEAD_BLOCKS + TABLE_BLOCKS;
/// Base slot A of a new installed disk: confirmed, so the disk boots it.
pub const CONFIRMED: Slot = Slot {
    priority: 1,
    tries: 0,
    successful: true,
    trying: false,
};

/// One partition of [`KINDS`] to lay out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    pub blocks: u64,
    /// Random for each installation.
    pub unique: [u8; 16],
    pub attributes: u64,
}

/// Fills `entries` with `parts`, the first of [`KINDS`] in their order (all
/// five on an installed disk, the ESP and base slot A on an install image),
/// each on an [`ALIGN`] boundary from the first, and answers where each
/// starts and the fewest blocks a disk needs to hold them and the backup
/// table, so that on a disk of exactly that size the last partition ends on
/// the last usable block. `None` for no parts, more than [`KINDS`], an empty
/// partition or a size that overflows.
pub fn table(entries: &mut [u8; TABLE], parts: &[Part]) -> Option<([u64; PARTITIONS], u64)> {
    if parts.is_empty() || parts.len() > PARTITIONS {
        return None;
    }
    entries.fill(0);
    let mut starts = [0; PARTITIONS];
    let mut end = ALIGN;
    let places = parts.iter().zip(KINDS).zip(&mut starts).enumerate();
    for (index, ((part, kind), start)) in places {
        let first = end.checked_next_multiple_of(ALIGN)?;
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
        end = last.checked_add(1)?;
    }
    let blocks = end.checked_add(TABLE_BLOCKS + 1)?;
    Some((starts, blocks))
}

/// The blocks left for the data partition on a disk of `disk_blocks`, after
/// the other partitions of [`KINDS`] take `sizes`: a [`table`] of those
/// needs exactly `disk_blocks`. `None` when nothing is left.
#[must_use]
pub fn rest(disk_blocks: u64, sizes: [u64; PARTITIONS - 1]) -> Option<u64> {
    let mut end = ALIGN;
    for blocks in sizes {
        end = end.checked_next_multiple_of(ALIGN)?.checked_add(blocks)?;
    }
    let data = end.checked_next_multiple_of(ALIGN)?;
    let usable = disk_blocks.checked_sub(TABLE_BLOCKS + 1)?;
    usable.checked_sub(data).filter(|&left| left > 0)
}

/// How a machine guards device memory, chosen at install and kept in bits
/// 48 to 55 of the data partition's attributes, bits 56 to 63 being zero,
/// which the loader measures ([installer](../../../docs/installer.md#modes)).
/// Each mode is one whole policy, not a set of flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Every device behind an IOMMU, as the base requires: the default.
    Strict,
    /// Without an IOMMU, for machines that have none: not secure against a
    /// device or its driver.
    NoIommu,
    /// Every device behind an IOMMU, as in `strict`, with a TPM that may be
    /// a chip of its own and cannot prove it is genuine: a device on its
    /// bus could have read the machine secret when the disk was set up.
    UnprovenTpm,
}

const MODE_SHIFT: u32 = 48;

impl Mode {
    /// Every mode, `strict` first.
    pub const ALL: [Self; 3] = [Self::Strict, Self::NoIommu, Self::UnprovenTpm];

    /// The mode `attributes` of a data partition name, `None` for a value
    /// no mode has.
    #[must_use]
    pub const fn from_attributes(attributes: u64) -> Option<Self> {
        match attributes >> MODE_SHIFT {
            0 => Some(Self::Strict),
            1 => Some(Self::NoIommu),
            2 => Some(Self::UnprovenTpm),
            _ => None,
        }
    }

    /// The data partition's attributes for this mode.
    #[must_use]
    pub const fn attributes(self) -> u64 {
        (self as u64) << MODE_SHIFT
    }

    /// The value of this mode in the boot information and in a volume's
    /// record of it; 255 is reserved.
    #[must_use]
    pub const fn value(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::NoIommu => 1,
            Self::UnprovenTpm => 2,
        }
    }

    /// The mode whose [`Self::value`] is `value`, `None` for one no mode
    /// has.
    #[must_use]
    pub const fn from_value(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Strict),
            1 => Some(Self::NoIommu),
            2 => Some(Self::UnprovenTpm),
            _ => None,
        }
    }

    /// What the loader extends PCR 13 with for this mode: nothing for
    /// `strict`, for good, and a mark of its own for every other mode.
    #[must_use]
    pub const fn mark(self) -> Option<&'static [u8]> {
        match self {
            Self::Strict => None,
            Self::NoIommu => Some(b"adkos-mode-no-iommu"),
            Self::UnprovenTpm => Some(b"adkos-mode-unproven-tpm"),
        }
    }
}

/// The data partition of `table`, its first of that type: whether the
/// disk lacks one, which makes it an install image, and the mode it names,
/// `strict` without one. `None` for a value no mode has.
#[must_use]
pub fn data(table: &Table<'_>) -> Option<Data> {
    let Some((_, partition)) = table.of_kind(DATA).next() else {
        return Some(Data {
            missing: true,
            mode: Mode::Strict,
        });
    };
    Some(Data {
        missing: false,
        mode: Mode::from_attributes(partition.attributes)?,
    })
}

/// What the loader learns from a disk's data partition: see [`data`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Data {
    pub missing: bool,
    pub mode: Mode,
}

/// The GUID that `random` makes, marked as a random one (version 4 and the
/// RFC 9562 variant) in GPT's byte order.
#[must_use]
pub const fn unique(mut random: [u8; 16]) -> [u8; 16] {
    random[7] = (random[7] & 0x0f) | 0x40;
    random[8] = (random[8] & 0x3f) | 0x80;
    random
}

/// Writes the primary and backup headers with `entries`, for a disk named
/// `guid`, then the protective MBR. `None` when a write fails or the disk is
/// smaller than [`table`] answered, so that a partition would reach past the
/// usable blocks.
pub fn seal(disk: &mut impl Disk, entries: &[u8; TABLE], guid: [u8; 16]) -> Option<()> {
    let last = disk.last_block();
    let backup = last.checked_sub(TABLE_BLOCKS)?;
    let first_usable = HEAD_BLOCKS + TABLE_BLOCKS;
    let last_usable = backup.checked_sub(1).filter(|&last| last >= first_usable)?;
    if !fits(entries, last_usable) {
        return None;
    }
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

/// Whether every partition in `entries` ends at or before `last_usable`.
fn fits(entries: &[u8; TABLE], last_usable: u64) -> bool {
    entries
        .as_chunks::<ENTRY>()
        .0
        .iter()
        .all(|entry| crate::long(entry, 40).is_some_and(|last| last <= last_usable))
}

/// One partition of type `0xEE` over the whole disk, as far as 32 bits
/// reach, with the CHS fields the UEFI specification gives it.
fn protective_mbr(last: u64) -> [u8; BLOCK] {
    let mut mbr = [0; BLOCK];
    let size = u32::try_from(last).unwrap_or(u32::MAX);
    mbr[446 + 1..446 + 4].copy_from_slice(&[0x00, 0x02, 0x00]);
    mbr[446 + 4] = 0xee;
    mbr[446 + 5..446 + 8].copy_from_slice(&[0xff, 0xff, 0xff]);
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16].copy_from_slice(&size.to_le_bytes());
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    mbr
}

#[cfg(test)]
mod tests;
