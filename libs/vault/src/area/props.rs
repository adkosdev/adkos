//! Property tests: header replacements against a model of the newest header,
//! each write cut by a power loss that lands any of the copy's sectors and
//! tears one of them. Miri would take too long over them and runs the unit
//! tests instead.
#![cfg(not(miri))]

extern crate std;

use std::vec::Vec;

use proptest::prelude::*;

use super::*;

/// One replacement: the new header, which of the copy's sectors land before
/// the power goes (all of them when `cut` is false) and how many bytes of the
/// first sector that does not land still do.
#[derive(Debug, Clone)]
struct Write {
    header: Vec<u8>,
    cut: bool,
    landed: u8,
    torn: usize,
}

fn write() -> impl Strategy<Value = Write> {
    (
        prop::collection::vec(any::<u8>(), 0..=MAX_HEADER),
        any::<bool>(),
        any::<u8>(),
        0..SECTOR,
    )
        .prop_map(|(header, cut, landed, torn)| Write {
            header,
            cut,
            landed,
            torn,
        })
}

/// Writes `copy` at sector `first` of `area`, as far as `write` lets it land.
fn land(area: &mut [u8], first: usize, copy: &[u8; COPY], write: &Write) {
    let mut torn_done = false;
    let place = &mut area[first.checked_mul(SECTOR).unwrap()..][..COPY];
    for (index, (sector, target)) in copy
        .as_chunks::<SECTOR>()
        .0
        .iter()
        .zip(place.as_chunks_mut::<SECTOR>().0.iter_mut())
        .enumerate()
    {
        if !write.cut || write.landed & 1 << index != 0 {
            target.copy_from_slice(sector);
        } else if !torn_done {
            target[..write.torn].copy_from_slice(&sector[..write.torn]);
            torn_done = true;
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// After any sequence of replacements, each perhaps cut, the newest
    /// header is the last whole one or the one being written, never another
    /// or none, and its generation only grows.
    #[test]
    fn a_cut_replacement_leaves_the_old_header_or_the_new_one(
        writes in prop::collection::vec(write(), 1..12),
    ) {
        let mut area = new(b"first").unwrap().to_vec();
        let mut committed = (0_u32, b"first".to_vec());
        for write in &writes {
            let before = newest(&area).unwrap();
            prop_assert_eq!((before.generation, before.header), (committed.0, &committed.1[..]));
            let (first, copy) = replace(&before, &write.header).unwrap();
            land(&mut area, first, &copy, write);
            let after = newest(&area).unwrap();
            let next = (committed.0.checked_add(1).unwrap(), write.header.clone());
            let found = (after.generation, after.header.to_vec());
            prop_assert!(
                found == committed || found == next,
                "generation {} holds {} bytes",
                found.0,
                found.1.len()
            );
            if !write.cut {
                prop_assert_eq!(&found, &next);
            }
            committed = found;
        }
    }
}
