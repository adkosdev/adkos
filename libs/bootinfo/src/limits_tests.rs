//! [`MAX_DIGESTS`], private, driven to the limit, ten times over it and to
//! the largest count an event log entry can claim. The entries come from
//! firmware memory, so their digest counts are whatever the firmware wrote.

extern crate std;

use core::cell::Cell;
use std::vec::Vec;

use super::{MAX_DIGESTS, digest_size, event_size};

/// SHA-512, the largest digest an entry may carry.
const SHA512: u16 = 0x000d;
/// Where an entry's digest count lies: after its PCR index and event type.
const COUNT_AT: usize = 8;
/// Where an entry's digests start: after its digest count.
const DIGESTS_AT: usize = 12;

/// An entry that claims `count` digests, holds `present` SHA-512 digests
/// and one byte of data.
fn entry(count: u32, present: usize) -> Vec<u8> {
    let digest = digest_size(SHA512).unwrap();
    let mut entry = std::vec![0; COUNT_AT];
    entry.extend_from_slice(&count.to_le_bytes());
    for _ in 0..present {
        entry.extend_from_slice(&SHA512.to_le_bytes());
        entry.extend(core::iter::repeat_n(0xaa, digest));
    }
    entry.extend_from_slice(&1_u32.to_le_bytes());
    entry.push(0x55);
    entry
}

/// The size `event_size` gives `entry`, and the furthest byte it asked for.
fn sized(entry: &[u8]) -> (Option<usize>, usize) {
    let furthest = Cell::new(0);
    let size = event_size(
        |at, len| {
            let end = at.checked_add(len)?;
            furthest.set(furthest.get().max(end));
            entry.get(at..end)
        },
        false,
    );
    (size, furthest.get())
}

#[test]
fn an_entry_with_max_digests_digests_is_sized() {
    let count = u32::try_from(MAX_DIGESTS).unwrap();
    let whole = entry(count, MAX_DIGESTS);
    assert_eq!(sized(&whole), (Some(whole.len()), whole.len()));
}

#[test]
fn entries_claiming_ten_times_max_digests_or_u32_max_are_refused_unread() {
    let ten_times = u32::try_from(MAX_DIGESTS.saturating_mul(10)).unwrap();
    let just_over = u32::try_from(MAX_DIGESTS.saturating_add(1)).unwrap();
    for claimed in [just_over, ten_times, u32::MAX] {
        let present = usize::try_from(claimed.min(ten_times)).unwrap();
        assert_eq!(sized(&entry(claimed, present)), (None, DIGESTS_AT));
    }
    let count = u32::try_from(MAX_DIGESTS).unwrap();
    let whole = entry(count, MAX_DIGESTS);
    assert_eq!(sized(&whole).0, Some(whole.len()));
}
