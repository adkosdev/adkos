//! The fields of PCI configuration registers that place what the kernel
//! writes to: the capability list and the MSI-X table (PCI Local Bus).
//!
//! Attack: `fuzz pci_config`,
//! `kernel/src/pci/fields.rs::capability_offsets_are_aligned_and_ids_are_their_byte`

/// The offset of a function's first capability, from the Capabilities
/// Pointer (bits 7:2).
pub const fn first_capability(pointer: u32) -> u8 {
    (pointer & 0xfc) as u8
}

/// The ID of a capability, bits 7:0 of its header.
pub const fn capability_id(header: u32) -> u32 {
    header & 0xff
}

/// The offset of the next capability: the Next Pointer, bits 15:8 of a
/// header, without its two reserved low bits.
pub const fn next_capability(header: u32) -> u8 {
    (header >> 8 & 0xfc) as u8
}

/// The index of the BAR that holds the MSI-X table: the Table BIR, bits 2:0
/// of the Table Offset/BIR register.
pub const fn table_bir(location: u32) -> u8 {
    (location & 7) as u8
}

/// Where the MSI-X table starts in its BAR: the Table Offset, bits 31:3.
pub const fn table_offset(location: u32) -> u64 {
    (location & !7) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_offsets_are_aligned_and_ids_are_their_byte() {
        for bit in 0..32 {
            let value = 1_u32 << bit;
            let low_byte = if bit < 8 { value } else { 0 };
            let pointer = if (2..8).contains(&bit) { value } else { 0 };
            let next = if (10..16).contains(&bit) {
                value >> 8
            } else {
                0
            };
            assert_eq!(u32::from(first_capability(value)), pointer);
            assert_eq!(capability_id(value), low_byte);
            assert_eq!(u32::from(next_capability(value)), next);
        }
    }

    #[test]
    fn the_msix_table_bar_and_offset_split_their_register() {
        for bit in 0..32 {
            let value = 1_u32 << bit;
            assert_eq!(u32::from(table_bir(value)), if bit < 3 { value } else { 0 });
            assert_eq!(
                table_offset(value),
                if bit < 3 { 0 } else { u64::from(value) }
            );
        }
        assert_eq!(table_bir(u32::MAX), 7);
        assert_eq!(table_offset(u32::MAX), 0xffff_fff8);
    }
}
