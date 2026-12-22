//! The base and limit registers of a PCI-to-PCI bridge's windows
//! (PCI-to-PCI Bridge Architecture, "I/O Base and Limit", "Memory Base and
//! Limit", "Prefetchable Memory Base and Limit").
//!
//! Attack: `fuzz pci_config`,
//! `libs/pci/src/fields.rs::every_memory_window_bit_lands_on_its_address_bit`

/// The first and last port of a bridge's I/O window: I/O Base (bits 7:4
/// of `word`) and I/O Limit (bits 15:12) give ports 15:12, and `high`, the
/// upper 16 bits of each for a 32-bit window (0 otherwise), ports 31:16.
pub(crate) const fn io_window(word: u32, high: u32) -> (u64, u64) {
    let (word, high) = (word as u64, high as u64);
    (
        (high & 0xffff) << 16 | (word & 0xf0) << 8,
        (high >> 16) << 16 | (word >> 8 & 0xf0) << 8 | 0xfff,
    )
}

/// The first and last address of a bridge's memory window: Memory Base
/// (bits 15:4) and Memory Limit (bits 31:20) give address bits 31:20.
pub(crate) const fn memory_window(register: u32) -> (u64, u64) {
    let register = register as u64;
    (
        (register & 0xfff0) << 16,
        (register >> 16 & 0xfff0) << 16 | 0xf_ffff,
    )
}

/// The first and last address of a bridge's prefetchable window, its low
/// register laid out like [`memory_window`]'s, with the upper 32 bits of
/// each for a 64-bit window (0 otherwise).
pub(crate) const fn prefetch_window(register: u32, base_high: u32, limit_high: u32) -> (u64, u64) {
    let (base, limit) = memory_window(register);
    (
        (base_high as u64) << 32 | base,
        (limit_high as u64) << 32 | limit,
    )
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
}
