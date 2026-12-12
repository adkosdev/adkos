//! The limits of an encrypted volume's header at the limit, at ten times
//! it and at absurd sizes ([docs/limits.md](../../../docs/limits.md#secrets-and-users)):
//! up to the limit a header is built and read back; past it nothing is
//! built, and a forged header past it is read as no header at all.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "sizes and offsets the test sets itself"
)]

use adkos_vault::Key;
use adkos_vault::volume::{
    MAGIC, MAX_BOOT, MAX_HEADER, MAX_SLOTS, MAX_WRITER, MAX_WRITER_KEY, Sealer, authentic_mode,
    boot_slot, encode, factors, mode_slot, pack, recorded_boot, recorded_mode, unpack,
    writer_key_slot, writer_slot,
};

const KEY: Key = [7; 64];

/// Builds the slot of one record, or `None` past its limit.
type MakeSlot = fn(&[u8]) -> Option<Vec<u8>>;

#[test]
fn a_header_holds_max_slots_and_no_more() {
    let mut full = vec![boot_slot(b"boot").unwrap(); MAX_SLOTS - 1];
    full.push(mode_slot(1).unwrap());
    let header = encode(&KEY, &full).unwrap();
    assert_eq!(authentic_mode(&header, &KEY), Some(1));
    assert_eq!(recorded_boot(&header), Some(&b"boot"[..]));
    for count in [MAX_SLOTS + 1, 10 * MAX_SLOTS, 1_000_000] {
        assert_eq!(
            encode(&KEY, &vec![mode_slot(1).unwrap(); count]),
            None,
            "{count}"
        );
    }
    for count in [MAX_SLOTS + 1, 10 * MAX_SLOTS, usize::from(u8::MAX)] {
        let mut forged = header.clone();
        forged[MAGIC.len()] = u8::try_from(count).unwrap();
        assert_eq!(recorded_mode(&forged), None, "{count}");
        assert!(factors(&forged).is_empty(), "{count}");
    }
}

#[test]
fn a_volume_header_stops_at_max_header() {
    let slots = encode(&KEY, &[mode_slot(1).unwrap()]).unwrap();
    let room = MAX_HEADER - 3 - slots.len();
    let largest = pack(Sealer::Tpm2, &vec![1; room], &slots).unwrap();
    assert_eq!(largest.len(), MAX_HEADER);
    assert_eq!(unpack(&largest).map(|(_, blob, _)| blob.len()), Some(room));
    for len in [
        MAX_HEADER + 1,
        10 * MAX_HEADER,
        usize::from(u16::MAX) + 1,
        1_000_000,
    ] {
        assert_eq!(pack(Sealer::Tpm2, &vec![1; len], &slots), None, "{len}");
        let mut forged = largest.clone();
        forged.resize(len, 0);
        assert_eq!(unpack(&forged), None, "{len}");
    }
}

#[test]
fn records_stop_at_their_limits() {
    let makers: [(MakeSlot, usize); 3] = [
        (boot_slot, MAX_BOOT),
        (writer_slot, MAX_WRITER),
        (writer_key_slot, MAX_WRITER_KEY),
    ];
    for (make, limit) in makers {
        assert!(make(&vec![2; limit]).is_some(), "{limit}");
        for len in [limit + 1, 10 * limit, usize::from(u16::MAX) + 1, 1_000_000] {
            assert_eq!(make(&vec![2; len]), None, "{limit} {len}");
        }
    }
    let boot = vec![3; MAX_BOOT];
    let header = encode(&KEY, &[boot_slot(&boot).unwrap()]).unwrap();
    assert_eq!(recorded_boot(&header), Some(&boot[..]));
}
