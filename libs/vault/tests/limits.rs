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
    MAGIC, MAX_BOOT, MAX_HEADER, MAX_SLOTS, MAX_WRITER, MAX_WRITER_KEY, Sealer, authentic_boot,
    authentic_mode, boot_slot, encode, factors, mode_slot, pack, recorded_boot, recorded_mode,
    recorded_writer, recorded_writer_key, unpack, writer_key_slot, writer_slot,
};

const KEY: Key = [7; 64];
/// A million, cut to ten thousand under Miri so the run fits its time limit.
const MILLION: usize = if cfg!(miri) { 10_000 } else { 1_000_000 };
/// The length of the MAC that ends a slot header.
const TAG: usize = 32;

/// Builds the slot of one record, or `None` past its limit.
type MakeSlot = fn(&[u8]) -> Option<Vec<u8>>;
/// Reads one record from a slot header, unauthenticated.
type ReadRecord = fn(&[u8]) -> Option<&[u8]>;

/// A slot of `kind` holding `len` bytes, built by hand as a forger would,
/// without the limits the slot builders keep.
fn forged_slot(kind: u8, len: u16) -> Vec<u8> {
    [
        &[kind, 1][..],
        &len.to_le_bytes(),
        &vec![2; usize::from(len)],
    ]
    .concat()
}

/// A slot header listing `count` copies of `slot`, with a MAC no key made,
/// which the unauthenticated readers do not check.
fn forged_header(count: u8, slot: &[u8]) -> Vec<u8> {
    [MAGIC, &[count], &slot.repeat(usize::from(count)), &[0; TAG]].concat()
}

#[test]
fn a_header_holds_max_slots_and_no_more() {
    let mut full = vec![boot_slot(b"boot").unwrap(); MAX_SLOTS - 1];
    full.push(mode_slot(1).unwrap());
    let header = encode(&KEY, &full).unwrap();
    assert_eq!(authentic_mode(&header, &KEY), Some(1));
    assert_eq!(recorded_boot(&header), Some(&b"boot"[..]));
    for count in [MAX_SLOTS + 1, 10 * MAX_SLOTS, MILLION] {
        assert_eq!(
            encode(&KEY, &vec![mode_slot(1).unwrap(); count]),
            None,
            "{count}"
        );
    }
    let boot = boot_slot(b"boot").unwrap();
    let at_limit = forged_header(u8::try_from(MAX_SLOTS).unwrap(), &boot);
    assert_eq!(recorded_boot(&at_limit), Some(&b"boot"[..]));
    for count in [MAX_SLOTS + 1, 10 * MAX_SLOTS, usize::from(u8::MAX)] {
        let forged = forged_header(u8::try_from(count).unwrap(), &boot);
        assert_eq!(recorded_boot(&forged), None, "{count}");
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
    assert_eq!(pack(Sealer::Tpm2, &vec![1; room + 1], &slots), None);
    for len in [
        MAX_HEADER + 1,
        10 * MAX_HEADER,
        usize::from(u16::MAX) + 1,
        MILLION,
    ] {
        assert_eq!(pack(Sealer::Tpm2, &vec![1; len], &slots), None, "{len}");
        let mut forged = largest.clone();
        forged.resize(len, 0);
        assert_eq!(unpack(&forged), None, "{len}");
    }
}

#[test]
fn records_stop_at_their_limits() {
    let records: [(MakeSlot, ReadRecord, usize); 3] = [
        (boot_slot, recorded_boot, MAX_BOOT),
        (writer_slot, recorded_writer, MAX_WRITER),
        (writer_key_slot, recorded_writer_key, MAX_WRITER_KEY),
    ];
    for (make, read, limit) in records {
        let largest = vec![2; limit];
        let header = encode(&KEY, &[make(&largest).unwrap()]).unwrap();
        assert_eq!(read(&header), Some(&largest[..]), "{limit}");
        for len in [limit + 1, 10 * limit, usize::from(u16::MAX) + 1, MILLION] {
            assert_eq!(make(&vec![2; len]), None, "{limit} {len}");
        }
    }
    let boot = vec![3; MAX_BOOT];
    let header = encode(&KEY, &[boot_slot(&boot).unwrap()]).unwrap();
    assert_eq!(authentic_boot(&header, &KEY), Some(&boot[..]));
}

#[test]
fn a_forged_record_past_its_limit_is_no_header() {
    let records: [(MakeSlot, ReadRecord, usize); 3] = [
        (boot_slot, recorded_boot, MAX_BOOT),
        (writer_slot, recorded_writer, MAX_WRITER),
        (writer_key_slot, recorded_writer_key, MAX_WRITER_KEY),
    ];
    for (make, read, limit) in records {
        let kind = make(&[]).unwrap()[0];
        let largest = forged_slot(kind, u16::try_from(limit).unwrap());
        assert!(read(&forged_header(1, &largest)).is_some(), "{limit}");
        for len in [limit + 1, 10 * limit, usize::from(u16::MAX)] {
            let slot = forged_slot(kind, u16::try_from(len).unwrap());
            assert_eq!(read(&forged_header(1, &slot)), None, "{limit} {len}");
            assert_eq!(encode(&KEY, &[slot]), None, "{limit} {len}");
        }
    }
}
