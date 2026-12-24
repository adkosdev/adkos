//! Resource descriptors, as a PCI root bridge's UEFI protocol lists them
//! (ACPI 6.5, 6.4 "Resource Data Types for ACPI").
//!
//! Attack: `fuzz acpi_tables`, `mutants libs/acpi/src/resources.rs`

use adkos_bytes::le;

/// Bytes of a `QWord` address space descriptor.
pub const DESCRIPTOR: usize = 46;
/// The most descriptors one list may hold: a root bridge has one for each
/// kind of resource, seven at most.
pub const MAX_DESCRIPTORS: usize = 16;

/// The first byte of the tag that ends a list.
pub const END_TAG: u8 = 0x79;
const QWORD_SPACE: u8 = 0x8a;
/// The bytes of a `QWord` address space descriptor after its length field.
const LENGTH: [u8; 2] = [43, 0];
const BUS_NUMBERS: u8 = 2;

/// The first bus of the only bus number range in a list of `QWord` address
/// space descriptors: a root bridge's own bus. `descriptor_at` gives the
/// descriptor at an offset, or `None` at the list's end tag. `None` for a
/// list without exactly one bus range, with a descriptor of another kind or
/// with more than [`MAX_DESCRIPTORS`].
pub fn root_bus(mut descriptor_at: impl FnMut(usize) -> Option<[u8; DESCRIPTOR]>) -> Option<u8> {
    let mut found = None;
    for index in 0..=MAX_DESCRIPTORS {
        let Some(descriptor) = descriptor_at(index.saturating_mul(DESCRIPTOR)) else {
            return found;
        };
        let [kind, low, high, resource, _, _, rest @ ..] = descriptor;
        if index == MAX_DESCRIPTORS || kind != QWORD_SPACE || [low, high] != LENGTH {
            return None;
        }
        if resource != BUS_NUMBERS {
            continue;
        }
        let (_granularity, rest) = rest.split_first_chunk::<8>()?;
        let first = le::u64(*rest.first_chunk()?);
        if found.replace(u8::try_from(first).ok()?).is_some() {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    fn space(resource: u8, first: u64) -> [u8; DESCRIPTOR] {
        let mut descriptor = [0; DESCRIPTOR];
        descriptor[..4].copy_from_slice(&[QWORD_SPACE, 43, 0, resource]);
        descriptor[14..22].copy_from_slice(&first.to_le_bytes());
        descriptor[22..30].copy_from_slice(&0xffu64.to_le_bytes());
        descriptor
    }

    fn read(list: &[[u8; DESCRIPTOR]]) -> Option<u8> {
        root_bus(|at| {
            assert_eq!(at % DESCRIPTOR, 0);
            list.get(at / DESCRIPTOR).copied()
        })
    }

    #[test]
    fn the_root_bus_starts_the_only_bus_range() {
        assert_eq!(read(&[space(0, 0x1000), space(2, 0x40)]), Some(0x40));
        assert_eq!(read(&[space(2, 0), space(1, 0xd000)]), Some(0));
        assert_eq!(read(&[space(2, 0xff)]), Some(0xff));
        assert_eq!(read(&[]), None, "an empty list");
        assert_eq!(read(&[space(0, 0x1000)]), None, "no bus range");
        assert_eq!(read(&[space(2, 0), space(2, 0x40)]), None, "two ranges");
        assert_eq!(read(&[space(2, 0x100)]), None, "past the last bus");
        assert_eq!(read(&[space(2, u64::MAX)]), None);
    }

    #[test]
    fn a_descriptor_of_another_kind_or_length_makes_the_list_unknown() {
        for (at, value) in [(0, 0x87), (0, 0x79), (1, 42), (2, 1)] {
            let mut other = space(0, 0);
            other[at] = value;
            assert_eq!(read(&[space(2, 0), other]), None, "byte {at}");
        }
    }

    #[test]
    fn a_list_of_max_descriptors_is_read_and_a_longer_one_is_not() {
        let mut list = Vec::from([space(0, 0); MAX_DESCRIPTORS]);
        list[MAX_DESCRIPTORS - 1] = space(2, 7);
        assert_eq!(read(&list), Some(7));
        list.push(space(0, 0));
        assert_eq!(read(&list), None);
        list.resize(MAX_DESCRIPTORS * 10, space(0, 0));
        assert_eq!(read(&list), None);
        let mut reads = 0;
        let endless = root_bus(|at| {
            reads += 1;
            assert!(at < usize::MAX);
            Some(space(0, 0))
        });
        assert_eq!(endless, None);
        assert_eq!(reads, MAX_DESCRIPTORS + 1);
    }
}
