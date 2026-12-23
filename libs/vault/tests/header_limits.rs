//! The limits of the final volume's header at the limit, past it and at
//! absurd sizes ([docs/limits.md](../../../docs/limits.md#secrets-and-users)).
//! Miri would take too long over headers of a megabyte and Argon2id.
#![cfg(not(miri))]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    reason = "sizes and values the test sets itself"
)]

use std::sync::LazyLock;

use adkos_crypto::Secret;
use adkos_vault::Key;
use adkos_vault::header::{
    COST_FLOOR, Factor, Header, Kind, MAX_HEADER, MAX_TPM_SLOTS, MAX_TRIES, NewSlot, Password,
    Record, Sealed, Suite, read, stored_len,
};

const KEY: Key = [7; 64];
/// A header with no slots: its fixed part, MAC and checksum.
const EMPTY: usize = 128 + 64 + 48;
const HEAD: usize = 16;

fn header() -> Header {
    Header::new(Suite::AesXts, [9; 32], 4096)
}

#[test]
fn a_header_stops_at_max_header() {
    let with = |len| {
        let mut header = header();
        assert!(header.set_record(Kind::Boot, 0, vec![1; len]));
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

/// Stretched once, since each run takes 64 MiB.
static FACTOR: LazyLock<Factor> =
    LazyLock::new(|| Factor::password(b"a password", &[6; 32], COST_FLOOR).unwrap());

/// Adds a password slot with the TPM for the account `hint` stands for.
fn add_tpm_slot(header: &mut Header, bit: u8, hint: u16) -> Option<u32> {
    let password = Password {
        hint,
        policy: 1,
        cost: COST_FLOOR,
    };
    let new = NewSlot::TpmPassword {
        password,
        machine: &Secret::new([1; 32]),
        sealed: Sealed {
            bit,
            branches: vec![vec![2; 32]],
            object: vec![3],
        },
        auth_nonce: [4; 16],
    };
    header.wrap_slot(
        &new,
        &FACTOR,
        &KEY,
        &core::array::from_fn(|at| if at < 32 { 6 } else { 7 }),
    )
}

#[test]
fn a_header_holds_max_tpm_slots_and_no_more() {
    let with = |count: usize| {
        let mut header = header();
        for at in 0..count {
            let bit = u8::try_from(at).ok()?;
            add_tpm_slot(&mut header, bit, bit.into())?;
        }
        header.encode_first(&KEY)
    };
    assert!(with(MAX_TPM_SLOTS).is_some());
    for count in [MAX_TPM_SLOTS + 1, 10 * MAX_TPM_SLOTS, 1_000_000] {
        assert_eq!(with(count), None, "{count}");
    }
}

#[test]
fn tpm_slots_of_a_later_version_count_too() {
    let mut header = header();
    for bit in 0..u8::try_from(MAX_TPM_SLOTS).unwrap() {
        add_tpm_slot(&mut header, bit, bit.into()).unwrap();
    }
    assert!(header.encode_first(&KEY).is_some());
    header.records.push(Record {
        version: 2,
        ..header.records[0].clone()
    });
    assert_eq!(header.encode_first(&KEY), None);
}

#[test]
fn an_unlock_tries_max_tries_slots_and_no_more() {
    let mut header = header();
    for bit in 0..u8::try_from(MAX_TRIES).unwrap() {
        assert!(add_tpm_slot(&mut header, bit, u16::MAX).is_some());
    }
    assert_eq!(add_tpm_slot(&mut header, 40, u16::MAX), None);
    assert!(add_tpm_slot(&mut header, 41, 0).is_some());
    let forged = header.records[0].clone();
    for _ in 0..10 * MAX_TRIES {
        header.records.push(Record {
            id: 100,
            ..forged.clone()
        });
    }
    let tried = header.password_slots(u16::MAX);
    let ids: Vec<u32> = tried.iter().map(adkos_vault::header::Slot::id).collect();
    assert_eq!(ids, (1..=8).collect::<Vec<u32>>());
}

/// As many records as a header can hold are checked in time that grows
/// with their number, not with its square.
#[test]
fn a_header_full_of_records_is_read() {
    let mut header = header();
    header.records = vec![unknown(); (MAX_HEADER - EMPTY) / HEAD];
    let start = std::time::Instant::now();
    let bytes = header.encode_first(&KEY).unwrap();
    assert!(read([&bytes, &[]], u64::MAX).is_ok());
    assert!(start.elapsed().as_secs() < 10);
    header.records.push(unknown());
    assert_eq!(header.encode_first(&KEY), None);
}

fn unknown() -> Record {
    Record {
        kind: 900,
        version: 1,
        flags: 0,
        group: 0,
        threshold: 0,
        id: 0,
        body: Vec::new(),
    }
}
