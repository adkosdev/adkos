//! The final volume's header, as whoever can write the disk may leave it:
//! the fuzzer's bytes are read as a copy, as slots and records under a
//! genuine checksum, and as changes to a genuine header. The readers must
//! not panic, and no changed copy passes the MAC.
#![no_main]

use std::sync::LazyLock;

use adkos_crypto::sha384;
use adkos_vault::Key;
use adkos_vault::header::{Header, Kind, Suite, read, stored_len};
use libfuzzer_sys::fuzz_target;

const KEY: Key = [7; adkos_vault::KEY];
const CHECKSUM: usize = 48;
const FIXED: usize = 128;
const MAC: usize = 64;

static HEADER: LazyLock<Header> = LazyLock::new(|| {
    let mut header = Header::new(Suite::AesXts, [9; 32], 1 << 22);
    header.add_slot(Kind::TpmPassword, vec![1; 60]).unwrap();
    header.set_record(Kind::SlotAuth, 1, vec![2; 80]);
    header.set_record(Kind::ReleaseSeen, 0, vec![0; 40]);
    header
});
static GENUINE: LazyLock<Vec<u8>> = LazyLock::new(|| HEADER.encode_first(&KEY).unwrap());

/// Reads `copy` beside the genuine one, which is all that the key proves.
fn check(copy: &[u8]) {
    let Ok(copies) = read([copy, &GENUINE], u64::MAX) else {
        return;
    };
    let _ = copies.claims().records();
    let proved = copies.prove(&KEY).unwrap().header();
    assert_eq!(proved, &*HEADER, "a changed header passed its MAC");
}

/// `signed` as a copy with a genuine length and checksum but no MAC.
fn sealed(mut signed: Vec<u8>) -> Vec<u8> {
    signed.extend_from_slice(&[0; MAC]);
    let len = u32::try_from(signed.len()).unwrap();
    signed[24..28].copy_from_slice(&len.to_le_bytes());
    let checksum = sha384(&signed);
    signed.extend_from_slice(&checksum);
    signed
}

fuzz_target!(|data: &[u8]| {
    let _ = stored_len(data);
    check(data);

    let mut slots = GENUINE[..FIXED].to_vec();
    if let Some((counts, records)) = data.split_first_chunk::<8>() {
        slots[92..96].copy_from_slice(&counts[..4]);
        slots[100..104].copy_from_slice(&counts[4..]);
        slots.extend_from_slice(records);
        check(&sealed(slots));
    }

    let Some((&[low, high], changes)) = data.split_first_chunk::<2>() else {
        return;
    };
    let mut changed = GENUINE[..GENUINE.len() - CHECKSUM].to_vec();
    let at = usize::from(u16::from_le_bytes([low, high])) % changed.len();
    for (byte, change) in changed[at..].iter_mut().zip(changes) {
        *byte ^= change;
    }
    let checksum = sha384(&changed);
    changed.extend_from_slice(&checksum);
    check(&changed);
});
