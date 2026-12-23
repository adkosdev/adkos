//! The limits of the final volume's header at the limit, past it and at
//! absurd sizes ([docs/limits.md](../../../docs/limits.md#secrets-and-users)).

#![allow(clippy::arithmetic_side_effects, reason = "sizes the test sets itself")]

use adkos_vault::Key;
use adkos_vault::header::{Header, Kind, MAX_HEADER, MAX_TPM_SLOTS, Suite, read, stored_len};

const KEY: Key = [7; 64];
/// A header with no slots: its fixed part, MAC and checksum.
const EMPTY: usize = 128 + 64 + 48;
const HEAD: usize = 16;

fn header() -> Header {
    Header::new(Suite::AesXts, [9; 32], 4096)
}

/// Miri would take too long to hash headers of a megabyte.
#[cfg(not(miri))]
#[test]
fn a_header_stops_at_max_header() {
    let with = |len| {
        let mut header = header();
        header.add_slot(Kind::Recovery, vec![1; len]).unwrap();
        header.encode_first(&KEY)
    };
    assert_eq!(MAX_HEADER, (1 << 20) - 4096);
    let most = MAX_HEADER - EMPTY - HEAD;
    let full = with(most).unwrap();
    assert_eq!(full.len(), MAX_HEADER);
    assert!(read([&full, &[]], u64::MAX).unwrap().prove(&KEY).is_some());
    for len in [most + 1, 10 * most] {
        assert_eq!(with(len), None, "{len}");
    }
    let mut start = full[..28].to_vec();
    for len in [0, 191, u32::try_from(MAX_HEADER - 47).unwrap(), u32::MAX] {
        start[24..28].copy_from_slice(&len.to_le_bytes());
        assert_eq!(stored_len(&start), None, "{len}");
    }
}

#[test]
fn a_header_holds_max_tpm_slots_and_no_more() {
    let with = |count: usize| {
        let mut header = header();
        for at in 0..count {
            let kind = if at % 2 == 0 {
                Kind::TpmPassword
            } else {
                Kind::TpmNetwork
            };
            header.add_slot(kind, vec![]).unwrap();
        }
        header.add_slot(Kind::Recovery, vec![]).unwrap();
        header.encode_first(&KEY)
    };
    assert!(with(MAX_TPM_SLOTS).is_some());
    let absurd = if cfg!(miri) { 1_000 } else { 1_000_000 };
    for count in [MAX_TPM_SLOTS + 1, 10 * MAX_TPM_SLOTS, absurd] {
        assert_eq!(with(count), None, "{count}");
    }
}

#[test]
fn tpm_slots_of_a_later_version_count_too() {
    let mut header = header();
    for _ in 0..=MAX_TPM_SLOTS {
        header.add_slot(Kind::TpmPassword, vec![]).unwrap();
    }
    header.records[0].version = 2;
    assert_eq!(header.encode_first(&KEY), None);
    header.records.remove(0);
    assert!(header.encode_first(&KEY).is_some());
}

/// As many empty slots as a header can hold are checked in time that grows
/// with their number, not with its square.
#[cfg(not(miri))]
#[test]
fn a_header_full_of_empty_slots_is_read() {
    let mut header = header();
    for _ in 0..(MAX_HEADER - EMPTY) / HEAD {
        header.add_slot(Kind::Recovery, vec![]).unwrap();
    }
    let start = std::time::Instant::now();
    let bytes = header.encode_first(&KEY).unwrap();
    assert!(read([&bytes, &[]], u64::MAX).is_ok());
    assert!(start.elapsed().as_secs() < 10);
    header.add_slot(Kind::Recovery, vec![]).unwrap();
    assert_eq!(header.encode_first(&KEY), None);
}
