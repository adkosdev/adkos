//! The final volume's header, as whoever can write the disk may leave it:
//! the fuzzer's bytes are read as a copy, as slots and records under a
//! genuine checksum, and as changes to a genuine header. The readers must
//! not panic, and no changed copy passes the MAC.
#![no_main]

use std::sync::LazyLock;

use adkos_crypto::sha384;
use adkos_vault::Key;
use adkos_vault::header::{
    COST_FLOOR, Claims, Factor, Header, Kind, MAX_TRIES, NewSlot, Password, SLOT_RANDOM, Sealed,
    Secret32, Suite, read, stored_len,
};
use libfuzzer_sys::fuzz_target;

const KEY: Key = [7; adkos_vault::KEY];
const CHECKSUM: usize = 48;
const FIXED: usize = 128;
const MAC: usize = 64;

static MACHINE: Secret32 = Secret32::new([5; 32]);

static FACTOR: LazyLock<Factor> =
    LazyLock::new(|| Factor::password(b"a password", &[4; 32], COST_FLOOR).unwrap());

static HEADER: LazyLock<Header> = LazyLock::new(|| {
    let mut header = Header::new(Suite::AesXts, [9; 32], 1 << 22);
    let new = NewSlot::TpmPassword {
        password: Password {
            hint: 1,
            policy: 1,
            cost: COST_FLOOR,
        },
        machine: &MACHINE,
        sealed: Sealed {
            bit: 1,
            branches: vec![vec![1; 32]],
            object: vec![2; 9],
        },
        auth_nonce: [3; 16],
    };
    header
        .wrap_slot(&new, &FACTOR, &KEY, &[4; SLOT_RANDOM])
        .unwrap();
    header.set_record(Kind::ReleaseSeen, 0, vec![0; 40]);
    header
});
static GENUINE: LazyLock<Vec<u8>> = LazyLock::new(|| HEADER.encode_first(&KEY).unwrap());

/// Tries the genuine secrets on every slot `claims` lists: no changed slot
/// gives another volume key than the genuine one.
fn open_slots(claims: Claims<'_>) {
    for kind in [
        Kind::TpmPassword,
        Kind::Password,
        Kind::Recovery,
        Kind::TpmNetwork,
        Kind::Escrow,
    ] {
        for slot in claims.slots(kind) {
            for machine in [None, Some(&MACHINE)] {
                if let Some(key) = slot.volume_key(&FACTOR, machine) {
                    assert_eq!(*key.expose(), KEY);
                }
            }
        }
    }
    assert!(claims.password_slots(1).len() <= MAX_TRIES);
    for slot in claims.slots(Kind::Phrase) {
        assert!(slot.machine_secret(&FACTOR).is_none());
    }
}

/// Reads `copy` beside the genuine one, which is all that the key proves.
fn check(copy: &[u8]) {
    let Ok(copies) = read([copy, &GENUINE], u64::MAX) else {
        return;
    };
    open_slots(copies.claims());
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
