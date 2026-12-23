//! The fields of PCI configuration registers that place what the kernel
//! writes to, and those that say how a bridge forwards: the base address
//! registers, the capability lists, the MSI-X table (PCI Local Bus) and the
//! port type (PCI Express Base).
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

/// The low dword of a base address register (PCI Local Bus Specification,
/// "Base Address Registers"). Bit 0 is set for an I/O BAR, whose bits 31:2
/// hold the port. A memory BAR has its type in bits 2:1 (`10` for a 64-bit
/// BAR, whose high dword is the next register) and its address in bits 31:4.
#[derive(Debug, Clone, Copy)]
pub(super) struct Bar(pub u32);

impl Bar {
    pub(super) const fn is_io(self) -> bool {
        self.0 & 1 != 0
    }

    pub(super) const fn port(self) -> u32 {
        self.0 & !0b11
    }

    pub(super) const fn is_wide(self) -> bool {
        self.0 & 0b110 == 0b100
    }

    /// The memory address, with `high` the next register's value for a
    /// 64-bit BAR.
    pub(super) const fn memory(self, high: u32) -> u64 {
        (high as u64) << 32 | (self.0 & !0xf) as u64
    }
}

/// The BAR a virtio capability's structure lies in: byte 4 of the capability.
pub const fn structure_bar(word: u32) -> u8 {
    (word & 0xff) as u8
}

/// Whether a function is a PCI-to-PCI bridge: the Header Type, bits 22:16 of
/// its dword under the multi-function bit, is 1.
pub const fn is_bridge(header_type: u32) -> bool {
    header_type >> 16 & 0x7f == 1
}

/// The Device/Port Type, bits 23:20 of a PCI Express capability's header.
pub const fn port_type(header: u32) -> u32 {
    header >> 20 & 0xf
}

/// The ID of an extended capability, bits 15:0 of its header.
pub const fn extended_id(header: u32) -> u32 {
    header & 0xffff
}

/// The offset of the next extended capability, bits 31:20 of a header,
/// without its two reserved low bits.
pub const fn next_extended(header: u32) -> u16 {
    (header >> 20 & 0xffc) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The value of the field in bits `low..high` when only `bit` is set.
    fn alone(bit: u32, low: u32, high: u32) -> u32 {
        if (low..high).contains(&bit) {
            1 << bit.saturating_sub(low)
        } else {
            0
        }
    }

    #[test]
    fn every_bit_of_a_capability_belongs_to_its_field() {
        for bit in 0..32 {
            let value = 1 << bit;
            assert_eq!(u32::from(structure_bar(value)), alone(bit, 0, 8));
            assert_eq!(port_type(value), alone(bit, 20, 24));
            assert_eq!(extended_id(value), alone(bit, 0, 16));
            let next = alone(bit, 20, 32) & !3;
            assert_eq!(u32::from(next_extended(value)), next, "bit {bit}");
        }
    }

    #[test]
    fn only_header_type_1_is_a_bridge() {
        for value in 0..=0xff {
            let others = [value << 16, value << 16 | 0xff00_ffff];
            let expected = value & 0x7f == 1;
            assert_eq!(others.map(is_bridge), [expected; 2], "{value:#x}");
        }
    }

    #[test]
    fn every_bit_of_a_bar_belongs_to_its_kind_or_its_address() {
        for bit in 0..32 {
            let bar = Bar(1 << bit);
            assert_eq!(bar.is_io(), bit == 0, "bit {bit}");
            assert_eq!(bar.is_wide(), bit == 2, "bit {bit}");
            assert_eq!(bar.port(), if bit < 2 { 0 } else { bar.0 }, "bit {bit}");
            let low = if bit < 4 { 0 } else { u64::from(bar.0) };
            assert_eq!(bar.memory(0), low, "bit {bit}");
            assert_eq!(Bar(0).memory(bar.0), u64::from(bar.0) << 32, "bit {bit}");
        }
        assert!(!Bar(0b110).is_wide(), "a reserved type");
        assert_eq!(Bar(u32::MAX).memory(u32::MAX), !0xf);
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
