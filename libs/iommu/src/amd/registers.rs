//! The fields of the AMD-Vi registers the driver reads back, as AMD's I/O
//! Virtualization Technology (IOMMU) Specification lays them out (section
//! "MMIO Registers"), decoded over their whole range: reserved bits and
//! sizes this driver did not program never move a ring pointer off an
//! entry or outside the driver's ring.
//!
//! Attack:
//! `libs/iommu/src/amd/registers.rs::every_pointer_lands_on_an_entry_inside_the_ring`,
//! `libs/iommu/src/amd/registers.rs::every_ring_length_is_read_from_its_own_bits`
//!
//! Size: at most 18 code lines

/// The size of a command or event; the unit's ring pointers are multiples of it.
pub(super) const ENTRY: u64 = 16;
/// The bytes of the command buffer and of the event log: 256 entries.
pub(super) const RING: u64 = 256 * ENTRY;
/// `ComLen` and `EventLen` for [`RING`]: 2^8 entries.
pub(super) const RING_LENGTH: u64 = 8;

/// `Size` (bits 8:0) of the device table base register: its 4 KiB pages.
pub(super) const fn table_pages(register: u64) -> u64 {
    (register & 0x1ff).saturating_add(1)
}

/// `ComLen` or `EventLen` (bits 59:56) of a ring base register: the ring
/// holds 2^length entries.
pub(super) const fn ring_length(register: u64) -> u64 {
    register >> 56 & 0xf
}

/// The size field of a device table base register for `pages` 4 KiB pages.
pub(super) const fn with_table_pages(base: u64, pages: u64) -> u64 {
    base | (pages.saturating_sub(1) & 0x1ff)
}

/// The length field of a ring base register that holds [`RING`].
pub(super) const fn with_ring_length(base: u64) -> u64 {
    base | RING_LENGTH << 56
}

/// A head or tail pointer (bits 18:4) as a byte offset into the driver's
/// ring: reserved bits are dropped and so are the pointer bits above
/// [`RING`], which only a longer ring than the driver adopts or programs
/// could use, so the result is always a whole entry inside it.
pub(super) const fn ring_offset(pointer: u64) -> u64 {
    pointer & (RING - 1) & !(ENTRY - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_device_table_size_counts_its_pages() {
        for size in 0..0x200 {
            assert_eq!(table_pages(size | 0xffff_f000), size + 1);
        }
        assert_eq!(table_pages(u64::MAX), 512);
        assert_eq!(table_pages(with_table_pages(0x8000, 512)), 512);
        assert_eq!(with_table_pages(0x8000, 1), 0x8000);
    }

    #[test]
    fn every_ring_length_is_read_from_its_own_bits() {
        for length in 0..16 {
            assert_eq!(ring_length(length << 56 | 0xf0ff_ffff_ffff_ffff), length);
        }
        assert_eq!(ring_length(with_ring_length(0x1234_5000)), RING_LENGTH);
        assert_eq!(1 << RING_LENGTH, RING / ENTRY);
    }

    #[test]
    fn every_pointer_lands_on_an_entry_inside_the_ring() {
        for bit in 0..64 {
            let offset = ring_offset(1 << bit);
            let kept = (4..12).contains(&bit);
            assert_eq!(offset, if kept { 1 << bit } else { 0 }, "bit {bit}");
        }
        for pointer in (0..0x8_0000).step_by(3).chain([u64::MAX]) {
            let offset = ring_offset(pointer);
            assert!(
                offset < RING && offset.is_multiple_of(ENTRY),
                "{pointer:#x}"
            );
        }
    }
}
