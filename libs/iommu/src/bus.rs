//! The bus addresses a device's domain translates: numbers the kernel picks,
//! so that a driver never learns where its memory lies.
//!
//! Attack: `mutants libs/iommu/src/bus.rs`

use core::ops::Range;

use alloc::vec::Vec;

use crate::PAGE;

/// The first MiB, where no DMA buffer ever lies.
const FIRST: u64 = 0x10_0000;
/// One past what a device that takes 32-bit addresses reaches.
const LOW_END: u64 = 1 << 32;
/// The least memory below [`LOW_END`] worth giving up what lies above: far
/// more than the drivers of the base take until reboot.
const LOW_LEAST: u64 = 64 << 20;

/// The bus addresses of every domain. Each domain counts up through the same
/// range and never gives an address twice, so what a device still writes for
/// a driver that died reaches nothing of the next one.
#[derive(Debug)]
pub struct BusAddresses {
    range: Range<u64>,
    /// Where the unused addresses of each device start, by requester ID.
    unused: Vec<(u16, u64)>,
}

impl BusAddresses {
    /// No address to give until [`Self::choose`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            range: 0..0,
            unused: Vec::new(),
        }
    }

    /// Takes the addresses of the longest range of `memory` below 4 GiB, or
    /// of the longest anywhere when less than 64 MiB lies there. A bridge never routes
    /// the address of memory to another device's registers, so DMA at these
    /// always reaches the IOMMU.
    pub fn choose(&mut self, memory: impl Iterator<Item = Range<u64>> + Clone) {
        self.range = longest(memory.clone(), LOW_END)
            .filter(|low| low.end.saturating_sub(low.start) >= LOW_LEAST)
            .or_else(|| longest(memory, u64::MAX))
            .unwrap_or_default();
    }

    /// Takes the addresses [`Self::next`] answers.
    pub fn take(&mut self, source: u16, pages: u64) -> Option<u64> {
        let start = self.next(source, pages)?;
        let end = start.checked_add(pages.checked_mul(PAGE)?)?;
        match self.unused.iter_mut().find(|(owner, _)| *owner == source) {
            Some((_, unused)) => *unused = end,
            None => self.unused.push((source, end)),
        }
        Some(start)
    }

    /// The first of the addresses for `pages` in a row that `source` never
    /// had, aligned so that they cross no multiple of their size rounded up
    /// to a power of two; `None` once the range has no room for them.
    #[must_use]
    pub fn next(&self, source: u16, pages: u64) -> Option<u64> {
        let align = pages.checked_next_power_of_two()?.checked_mul(PAGE)?;
        let known = self.unused.iter().find(|&&(owner, _)| owner == source);
        let from = known.map_or(self.range.start, |&(_, from)| from);
        let start = from.checked_next_multiple_of(align)?;
        let end = start.checked_add(pages.checked_mul(PAGE)?)?;
        (end <= self.range.end).then_some(start)
    }
}

impl Default for BusAddresses {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether a device that reaches no address past `last` reaches all of the
/// `pages` that lie in a row from `first`.
#[must_use]
pub fn reaches(first: u64, pages: u64, last: u64) -> bool {
    pages
        .checked_mul(PAGE)
        .and_then(|bytes| first.checked_add(bytes.checked_sub(1)?))
        .is_some_and(|end| end <= last)
}

/// The longest range of `memory` between the first MiB and `end`.
fn longest(memory: impl Iterator<Item = Range<u64>>, end: u64) -> Option<Range<u64>> {
    memory
        .map(|range| range.start.max(FIRST)..range.end.min(end))
        .filter(|range| !range.is_empty())
        .max_by_key(|range| range.end.saturating_sub(range.start))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    const fn once(range: Range<u64>) -> [Range<u64>; 1] {
        [range]
    }

    fn chosen(memory: &[Range<u64>]) -> BusAddresses {
        let mut addresses = BusAddresses::new();
        addresses.choose(memory.iter().cloned());
        addresses
    }

    #[test]
    fn addresses_come_from_the_longest_memory_below_4_gib() {
        let memory = [0..2 * MIB, 16 * MIB..80 * MIB, 8 * GIB..32 * GIB];
        assert_eq!(chosen(&memory).range, 16 * MIB..80 * MIB);
        let across = [MIB..GIB, 2 * GIB..8 * GIB];
        assert_eq!(chosen(&across).range, 2 * GIB..4 * GIB);
    }

    #[test]
    fn a_machine_with_little_or_no_memory_below_4_gib_uses_the_longest_it_has() {
        let little = [16 * MIB..80 * MIB - PAGE, 8 * GIB..32 * GIB];
        assert_eq!(chosen(&little).range, 8 * GIB..32 * GIB);
        let memory = [0..MIB, 8 * GIB..9 * GIB, 16 * GIB..32 * GIB];
        assert_eq!(chosen(&memory).range, 16 * GIB..32 * GIB);
    }

    #[test]
    fn the_first_mib_is_never_given() {
        assert_eq!(chosen(&once(0..2 * MIB)).take(1, 1), Some(MIB));
        assert_eq!(chosen(&once(0..MIB)).take(1, 1), None);
    }

    #[test]
    fn no_address_is_given_before_a_range_is_chosen() {
        assert_eq!(BusAddresses::default().take(1, 1), None);
    }

    #[test]
    fn a_device_never_gets_an_address_twice_and_devices_count_apart() {
        let mut addresses = chosen(&once(MIB..GIB));
        assert_eq!(addresses.take(1, 1), Some(MIB));
        assert_eq!(addresses.take(1, 1), Some(MIB + PAGE));
        assert_eq!(addresses.take(2, 1), Some(MIB));
        assert_eq!(addresses.take(1, 1), Some(MIB + 2 * PAGE));
        assert_eq!(addresses.take(2, 1), Some(MIB + PAGE));
    }

    #[test]
    fn a_device_reaches_a_buffer_only_up_to_its_last_byte() {
        let last = 4 * GIB - 1;
        assert!(reaches(4 * GIB - 2 * PAGE, 2, last));
        assert!(!reaches(4 * GIB - PAGE, 2, last));
        assert!(!reaches(4 * GIB, 1, last));
        assert!(!reaches(4 * GIB - 2 * PAGE, 2, last - 1));
        assert!(reaches(MIB, 1, u64::MAX));
        assert!(reaches(0_u64.wrapping_sub(PAGE), 1, u64::MAX));
        assert!(!reaches(0_u64.wrapping_sub(PAGE), 2, u64::MAX));
        assert!(!reaches(MIB, u64::MAX, u64::MAX));
        assert!(!reaches(MIB, 0, u64::MAX));
    }

    #[test]
    fn addresses_are_aligned_to_their_size_rounded_up() {
        let mut addresses = chosen(&once(MIB + PAGE..GIB));
        assert_eq!(addresses.take(1, 1), Some(MIB + PAGE));
        assert_eq!(addresses.take(1, 3), Some(MIB + 4 * PAGE));
        assert_eq!(addresses.take(1, 16), Some(MIB + 16 * PAGE));
    }

    #[test]
    fn a_range_is_given_to_its_last_page_and_a_refusal_takes_nothing() {
        let mut addresses = chosen(&once(MIB..MIB + 4 * PAGE));
        for pages in [5, 40, 1 << 52, u64::MAX] {
            assert_eq!(addresses.take(1, pages), None, "{pages} pages");
        }
        assert_eq!(addresses.next(1, 2), Some(MIB));
        assert_eq!(addresses.take(1, 2), Some(MIB));
        assert_eq!(addresses.next(1, 2), Some(MIB + 2 * PAGE));
        assert_eq!(addresses.take(1, 4), None);
        assert_eq!(addresses.take(1, 2), Some(MIB + 2 * PAGE));
        assert_eq!(addresses.take(1, 1), None);
        assert_eq!(addresses.take(2, 4), Some(MIB));
    }
}
