//! Property tests: replacements of the header, each cut by a power loss
//! that lands any of the copy's sectors and tears one, against a model of
//! the newest header. Miri would take too long over them.
#![cfg(not(miri))]

extern crate std;

use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::*;

const KEY: Key = [7; 64];
const SECTOR: usize = 512;
/// What the test keeps of a copy: more than its longest header takes.
const KEPT: usize = 16 * SECTOR;

/// A slot or record this release does not know, so any body will do.
fn unknown(id: u32, body: Vec<u8>) -> Record {
    Record {
        kind: 900,
        version: 1,
        flags: 0,
        group: 0,
        threshold: 0,
        id,
        body,
    }
}

fn header(bodies: &[Vec<u8>]) -> Header {
    let mut header = Header::new(Suite::AesXts, [9; 32], 4 << 20);
    for body in bodies {
        header.records.push(unknown(header.next_slot, body.clone()));
        header.next_slot = header.next_slot.checked_add(1).unwrap();
    }
    header
}

/// Writes `bytes` and zeros after them over `copy`; when `cut`, only the
/// sectors set in `landed` and the first `torn` bytes of the first other one.
fn land(copy: &mut [u8], bytes: &[u8], cut: bool, landed: u16, torn: usize) {
    let mut whole = bytes.to_vec();
    whole.resize(KEPT, 0);
    let mut torn_done = false;
    for (index, (from, to)) in whole
        .chunks(SECTOR)
        .zip(copy.chunks_mut(SECTOR))
        .enumerate()
    {
        if !cut || landed & 1 << index != 0 {
            to.copy_from_slice(from);
        } else if !torn_done {
            to[..torn].copy_from_slice(&from[..torn]);
            torn_done = true;
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn a_cut_replacement_leaves_the_old_header_or_the_new_one(
        writes in prop::collection::vec(
            (
                prop::collection::vec(prop::collection::vec(any::<u8>(), 0..1500), 0..5),
                any::<bool>(),
                any::<u16>(),
                0..SECTOR,
            ),
            1..12,
        ),
    ) {
        let mut committed = header(&[]);
        let mut disk = [vec![0; KEPT], vec![0; KEPT]];
        for copy in &mut disk {
            land(copy, &committed.encode(&KEY).unwrap(), false, 0, 0);
        }
        for (bodies, cut, landed, torn) in writes {
            let mut next = header(&bodies);
            next.next_slot = next.next_slot.max(committed.next_slot);
            let (place, bytes) = {
                let copies = read([&disk[0], &disk[1]], u64::MAX).unwrap();
                copies.prove(&KEY).unwrap().replace(&next, &KEY).unwrap()
            };
            next.generation = committed.generation.checked_add(1).unwrap();
            land(&mut disk[place], &bytes, cut, landed, torn);
            let copies = read([&disk[0], &disk[1]], u64::MAX).unwrap();
            let found = copies.prove(&KEY).unwrap().header().clone();
            prop_assert!(found == next || (cut && found == committed));
            committed = found;
        }
    }

    /// Records of known and unknown kinds and versions, each about the slot
    /// before it or the volume, are written and read back the same.
    #[test]
    fn a_header_is_read_back_as_it_was_written(
        records in prop::collection::vec(
            (1_u16..20, 1_u16..3, prop::collection::vec(any::<u8>(), 0..20)),
            0..12,
        ),
    ) {
        let mut header = header(&[]);
        header.add_slot(Kind::TpmPassword, super::tests::tpm_slot(1)).unwrap();
        for (number, version, body) in records {
            let id = header.next_slot;
            let stored = Record {
                kind: number, version, flags: 0, group: 0, threshold: 0, id, body,
            };
            match stored.known() {
                Some(Kind::ReleaseSeen | Kind::LockoutAuth | Kind::TpmProfile) => {}
                Some(kind) if kind.is_slot() => {
                    prop_assert_eq!(header.add_slot(Kind::Phrase, vec![0; 152]), Some(id));
                }
                Some(Kind::SlotAuth) => {
                    prop_assert!(header.set_record(Kind::SlotAuth, 1, vec![1; 80]));
                }
                Some(Kind::Keyboard) => {
                    prop_assert!(header.set_record(Kind::Keyboard, 0, vec![1; 2]));
                }
                Some(kind) => prop_assert!(header.set_record(kind, 0, stored.body)),
                None => {
                    header.records.push(stored);
                    header.next_slot = id.checked_add(1).unwrap();
                }
            }
        }
        let bytes = header.encode(&KEY).unwrap();
        let copies = read([&bytes, &[]], u64::MAX).unwrap();
        prop_assert_eq!(copies.prove(&KEY).unwrap().header(), &header);
    }
}
