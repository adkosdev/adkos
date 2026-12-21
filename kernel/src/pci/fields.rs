//! The fields of PCI configuration registers that place the ranges the
//! kernel hands out or writes to: a bridge's windows (PCI-to-PCI Bridge
//! Architecture, "I/O Base and Limit", "Memory Base and Limit",
//! "Prefetchable Memory Base and Limit"), the capability list and the
//! MSI-X table (PCI Local Bus).
//!
//! Attack: `fuzz pci_config`,
//! `kernel/src/pci/fields.rs::every_memory_window_bit_lands_on_its_address_bit`

/// The first and last port of a bridge's I/O window: I/O Base (bits 7:4
/// of `word`) and I/O Limit (bits 15:12) give ports 15:12, and `high`, the
/// upper 16 bits of each for a 32-bit window (0 otherwise), ports 31:16.
pub const fn io_window(word: u32, high: u32) -> (u64, u64) {
    let (word, high) = (word as u64, high as u64);
    (
        (high & 0xffff) << 16 | (word & 0xf0) << 8,
        (high >> 16) << 16 | (word >> 8 & 0xf0) << 8 | 0xfff,
    )
}

/// The first and last address of a bridge's memory window: Memory Base
/// (bits 15:4) and Memory Limit (bits 31:20) give address bits 31:20.
pub const fn memory_window(register: u32) -> (u64, u64) {
    let register = register as u64;
    (
        (register & 0xfff0) << 16,
        (register >> 16 & 0xfff0) << 16 | 0xf_ffff,
    )
}

/// The first and last address of a bridge's prefetchable window, its low
/// register laid out like [`memory_window`]'s, with the upper 32 bits of
/// each for a 64-bit window (0 otherwise).
pub const fn prefetch_window(register: u32, base_high: u32, limit_high: u32) -> (u64, u64) {
    let (base, limit) = memory_window(register);
    (
        (base_high as u64) << 32 | base,
        (limit_high as u64) << 32 | limit,
    )
}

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

    /// Bit `from` of `bits`, moved to bit `to`.
    fn moved(bits: u32, from: u32, to: u32) -> u64 {
        u64::from(bits >> from & 1) << to
    }

    #[test]
    fn every_io_window_bit_lands_on_its_port_bit() {
        for bit in 0..32 {
            let value = 1 << bit;
            let (first, last) = io_window(value, 0);
            assert_eq!(
                first,
                (4..8).fold(0, |port, at| port | moved(value, at, at + 8))
            );
            assert_eq!(
                last,
                (12..16).fold(0xfff, |port, at| port | moved(value, at, at))
            );
            let (first, last) = io_window(0, value);
            assert_eq!(
                first,
                (0..16).fold(0, |port, at| port | moved(value, at, at + 16))
            );
            assert_eq!(
                last,
                (16..32).fold(0xfff, |port, at| port | moved(value, at, at))
            );
        }
    }

    #[test]
    fn every_memory_window_bit_lands_on_its_address_bit() {
        for bit in 0..32 {
            let value = 1 << bit;
            let (first, last) = memory_window(value);
            assert_eq!(
                first,
                (4..16).fold(0, |address, at| address | moved(value, at, at + 16))
            );
            assert_eq!(
                last,
                (20..32).fold(0xf_ffff, |address, at| address | moved(value, at, at))
            );
            let high = u64::from(value) << 32;
            assert_eq!(
                prefetch_window(value, value, value),
                (high | first, high | last)
            );
            assert_eq!(prefetch_window(value, 0, 0), (first, last));
        }
    }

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
