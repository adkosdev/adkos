#![allow(
    clippy::arithmetic_side_effects,
    reason = "sizes and offsets the test sets itself"
)]

extern crate std;

use std::vec;

use super::super::{State, Suite};
use super::*;

const KEY: Key = [7; 64];
/// The salt and nonce of every slot, no two bytes alike.
const RANDOM: [u8; SLOT_RANDOM] = {
    let mut random = [0; SLOT_RANDOM];
    let (mut at, mut value) = (0, 0x80);
    while at < SLOT_RANDOM {
        random[at] = value;
        at += 1;
        value += 1;
    }
    random
};
const PASSWORD: Password = Password {
    hint: 0x1234,
    policy: 1,
    cost: COST_FLOOR,
};

fn machine() -> Secret32 {
    Secret::new([0x5a; 32])
}

fn salt() -> [u8; 32] {
    *RANDOM.first_chunk().unwrap()
}

fn nonce() -> [u8; 16] {
    *RANDOM.last_chunk().unwrap()
}

/// A factor for the slots without a password.
fn factor() -> Factor {
    Factor::random(b"a secret with enough random bits", &salt())
}

/// The same factor as if it were a password, without the time to stretch it.
fn stretched() -> Factor {
    Factor {
        cost: Some(COST_FLOOR),
        ..factor()
    }
}

fn wrong() -> Factor {
    Factor::random(b"another secret of the same sizes", &salt())
}

fn sealed(bit: u8) -> Sealed {
    Sealed {
        bit,
        branches: vec![vec![8; 32]],
        object: vec![1, 2, 3],
    }
}

fn empty() -> Header {
    let mut header = Header::new(Suite::AesXts, [9; 32], 4096);
    header.state = State::Ready;
    header
}

fn with(new: &NewSlot<'_>) -> Header {
    let mut header = empty();
    let factor = if new.password().is_some() {
        stretched()
    } else {
        factor()
    };
    assert_eq!(header.wrap_slot(new, &factor, &KEY, &RANDOM), Some(1));
    assert!(header.encode(&KEY).is_some());
    header
}

fn with_tpm(machine: &Secret32) -> Header {
    with(&NewSlot::TpmPassword {
        password: PASSWORD,
        machine,
        sealed: sealed(1),
        auth_nonce: [4; 16],
    })
}

fn only(header: &Header, kind: Kind) -> Slot {
    let mut slots = header.slots(kind);
    assert_eq!(slots.len(), 1);
    slots.remove(0)
}

fn gives_the_key(slot: &Slot, factor: &Factor, machine: Option<&Secret32>) -> bool {
    slot.volume_key(factor, machine)
        .is_some_and(|key| *key.expose() == KEY)
}

#[test]
fn a_tpm_slot_needs_its_factor_and_the_machine_secret() {
    let machine = machine();
    let slot = only(&with_tpm(&machine), Kind::TpmPassword);
    assert_eq!((slot.id(), slot.salt()), (1, &salt()));
    assert_eq!(slot.password(), Some(PASSWORD));
    assert_eq!(slot.sealed(), Some(&sealed(1)));
    assert!(gives_the_key(&slot, &factor(), Some(&machine)));
    assert!(slot.volume_key(&wrong(), Some(&machine)).is_none());
    let other = Secret::new([0x5b; 32]);
    assert!(slot.volume_key(&factor(), Some(&other)).is_none());
    assert!(slot.volume_key(&factor(), None).is_none());
    assert!(slot.machine_secret(&factor()).is_none());
}

#[test]
fn a_slot_without_the_tpm_needs_only_its_factor() {
    for (new, kind) in [
        (NewSlot::Password { password: PASSWORD }, Kind::Password),
        (NewSlot::Recovery, Kind::Recovery),
    ] {
        let slot = only(&with(&new), kind);
        assert!(slot.sealed().is_none());
        assert!(gives_the_key(&slot, &factor(), None));
        assert!(slot.volume_key(&wrong(), None).is_none());
        assert!(slot.volume_key(&factor(), Some(&machine())).is_none());
    }
}

#[test]
fn the_phrase_gives_the_machine_secret_and_never_the_volume_key() {
    let machine = machine();
    let slot = only(&with(&NewSlot::Phrase { machine: &machine }), Kind::Phrase);
    assert_eq!(
        slot.machine_secret(&factor()).unwrap().expose(),
        machine.expose()
    );
    assert!(slot.machine_secret(&wrong()).is_none());
    assert!(slot.volume_key(&factor(), None).is_none());

    let phrase = |code| Factor::random(phrase_secret(code, &[9; 32]).expose(), &salt());
    let mut header = empty();
    let new = NewSlot::Phrase { machine: &machine };
    header
        .wrap_slot(&new, &phrase(&[2; 32]), &KEY, &RANDOM)
        .unwrap();
    let slot = only(&header, Kind::Phrase);
    let opened = |code| slot.machine_secret(&phrase(code));
    assert_eq!(opened(&[2; 32]).unwrap().expose(), machine.expose());
    assert!(opened(&[1; 32]).is_none());
}

#[test]
fn a_phrase_slot_that_pads_with_anything_but_zeros_is_refused() {
    let mut slot = only(
        &with(&NewSlot::Phrase {
            machine: &machine(),
        }),
        Kind::Phrase,
    );
    slot.wrap(&factor(), None, Secret::new(KEY)).unwrap();
    assert!(slot.machine_secret(&factor()).is_none());
}

/// The wrap is bound to its volume, kind, id and terms, so none of them can
/// be changed or moved to another slot.
#[test]
fn a_wrap_opens_only_in_its_place() {
    let genuine = only(
        &with(&NewSlot::Password { password: PASSWORD }),
        Kind::Password,
    );
    let changes: [fn(&mut Slot); 8] = [
        |slot| slot.volume[0] ^= 1,
        |slot| slot.id = 2,
        |slot| slot.kind = Kind::Recovery,
        |slot| slot.body.password.as_mut().unwrap().hint ^= 1,
        |slot| slot.body.password.as_mut().unwrap().policy = 2,
        |slot| slot.body.password.as_mut().unwrap().cost.passes = 4,
        |slot| slot.body.wrapped[63] ^= 1,
        |slot| slot.body.nonce[0] ^= 1,
    ];
    for (at, change) in changes.iter().enumerate() {
        let mut slot = genuine.clone();
        change(&mut slot);
        assert!(slot.volume_key(&factor(), None).is_none(), "change {at}");
    }
}

/// The bytes of a slot, made again step by step as the document says.
#[test]
fn the_body_is_what_the_document_says() {
    let machine = machine();
    let header = with_tpm(&machine);
    let body = header.record(Kind::TpmPassword, 1).unwrap();
    let hkdf = |secret: &[u8], salt: &[u8], info: &[u8]| derive(secret, salt, info);
    let salt = salt();
    let f = hkdf(
        b"a secret with enough random bits",
        &salt,
        b"adkos-crypt5 factor\0",
    );
    let terms = [0x34, 0x12, 1, 3, 1, 0, 64, 0];
    let info = [
        &b"adkos-crypt5 wrap\0"[..],
        &[9; 32],
        &[1, 0, 1, 0, 1, 0, 0, 0],
        &terms,
    ]
    .concat();
    let key = hkdf(&[&f[..32], &[0x5a; 32]].concat(), &salt, &info);
    let mut wrapped = KEY;
    let tag = seal(&key, &nonce(), &mut wrapped);
    let expected = [
        &terms[..],
        &salt,
        &nonce(),
        &wrapped,
        &tag,
        &[1, 0, 3, 0, 1, 32, 0, 0],
        &[8; 32],
        &[1, 2, 3],
    ]
    .concat();
    assert_eq!(body, expected);

    let auth = hkdf(&f[..32], &salt, b"adkos-crypt5 auth\0");
    let info = [&b"adkos-crypt5 reseal\0"[..], &[9; 32], &[1, 0, 0, 0]].concat();
    let mut kept: [u8; 32] = auth[..32].try_into().unwrap();
    let tag = seal(&hkdf(&[0x5a; 32], &[], &info), &[4; 16], &mut kept);
    let expected = [&[4; 16][..], &kept, &tag].concat();
    assert_eq!(header.record(Kind::SlotAuth, 1), Some(&expected[..]));

    let mut header = empty();
    header.set_lockout_auth(&Secret::new([6; 32]), &machine, &[4; 16]);
    let info = [&b"adkos-crypt5 lockout\0"[..], &[9; 32]].concat();
    let mut kept = [6; 32];
    let tag = seal(&hkdf(&[0x5a; 32], &[], &info), &[4; 16], &mut kept);
    let expected = [&[4; 16][..], &kept, &tag].concat();
    assert_eq!(header.record(Kind::LockoutAuth, 0), Some(&expected[..]));

    let info = [&b"adkos-crypt5 phrase\0"[..], &[9; 32]].concat();
    assert_eq!(
        phrase_secret(&[2; 32], &[9; 32]).expose()[..],
        hkdf(&[2; 32], &[], &info)[..32]
    );
}

#[test]
fn a_slot_is_sealed_again_without_its_password() {
    let machine = machine();
    let mut header = with_tpm(&machine);
    let auth = header.slot_auth(1, &machine).unwrap();
    assert_eq!(auth.expose(), factor().auth().expose());
    let again = Sealed {
        bit: 2,
        branches: vec![vec![1; 48], vec![2; 48]],
        object: vec![9; 700],
    };
    assert_eq!(header.seal_again(1, again.clone()), Some(()));
    assert!(header.encode(&KEY).is_some());
    let slot = only(&header, Kind::TpmPassword);
    assert_eq!(slot.sealed(), Some(&again));
    assert!(gives_the_key(&slot, &factor(), Some(&machine)));
    assert_eq!(header.seal_again(2, again.clone()), None);
    let three = Sealed {
        branches: vec![vec![1; 32]; 3],
        ..again.clone()
    };
    assert_eq!(header.seal_again(1, three), None);
    assert_eq!(only(&header, Kind::TpmPassword).sealed(), Some(&again));
    let mut without_tpm = with(&NewSlot::Recovery);
    assert_eq!(without_tpm.seal_again(1, again), None);
}

#[test]
fn a_policy_digest_has_the_size_of_a_hash_and_both_branches_have_one() {
    let with = |sizes: &[usize]| {
        let sealed = Sealed {
            bit: 0,
            branches: sizes.iter().map(|size| vec![1; *size]).collect(),
            object: vec![2],
        };
        let bytes = sealed.encode()?;
        assert_eq!(Sealed::decode(&Fields::new(&bytes)), Some(sealed));
        Some(bytes)
    };
    for sizes in [&[32][..], &[48], &[64], &[48, 48]] {
        assert!(with(sizes).is_some(), "{sizes:?}");
    }
    for sizes in [&[][..], &[0], &[31], &[256], &[32, 48], &[32; 3]] {
        assert_eq!(with(sizes), None, "{sizes:?}");
    }
    let without_object = Sealed {
        object: vec![],
        ..sealed(1)
    };
    assert_eq!(without_object.encode(), None);
    let mut bytes = with(&[32]).unwrap();
    for size in [0, 16, 33, 48, 255] {
        bytes[5] = size;
        assert_eq!(Sealed::decode(&Fields::new(&bytes)), None, "{size}");
    }
}

#[test]
fn a_kept_value_opens_only_for_its_use_and_machine() {
    let machine = machine();
    let mut header = with_tpm(&machine);
    assert!(header.lockout_auth(&machine).is_none());
    header.set_lockout_auth(&Secret::new([6; 32]), &machine, &[4; 16]);
    assert_eq!(header.lockout_auth(&machine).unwrap().expose(), &[6; 32]);
    let other = Secret::new([0x5b; 32]);
    assert!(header.lockout_auth(&other).is_none());
    assert!(header.slot_auth(1, &other).is_none());
    assert!(header.slot_auth(2, &machine).is_none());
    let auth = header.record(Kind::SlotAuth, 1).unwrap().to_vec();
    let mut moved = header.clone();
    assert!(moved.set_record(Kind::LockoutAuth, 0, auth.clone()));
    assert!(moved.lockout_auth(&machine).is_none());
    assert!(moved.set_record(Kind::SlotAuth, 2, auth.clone()));
    assert!(moved.slot_auth(2, &machine).is_none());
    assert!(moved.set_record(Kind::SlotAuth, 1, [&auth[..], &[0]].concat()));
    assert!(moved.slot_auth(1, &machine).is_none());
    moved.volume[0] ^= 1;
    assert!(moved.set_record(Kind::SlotAuth, 1, auth));
    assert!(moved.slot_auth(1, &machine).is_none());
}

#[test]
fn a_cost_outside_the_bounds_is_never_used() {
    let cost = |memory_kib, passes, lanes| Cost {
        memory_kib,
        passes,
        lanes,
    };
    let mib = 1024;
    for (accepted, cost) in [
        (true, COST_FLOOR),
        (true, COST_CEILING),
        (true, cost(65 * mib, 4, 2)),
        (false, cost(63 * mib, 3, 1)),
        (false, cost(64 * mib, 2, 1)),
        (false, cost(64 * mib, 3, 0)),
        (false, cost(1025 * mib, 3, 1)),
        (false, cost(64 * mib, 17, 1)),
        (false, cost(64 * mib, 3, 5)),
        (false, cost(64 * mib + 1, 3, 1)),
        (false, cost(u32::MAX, u32::MAX, u32::MAX)),
    ] {
        let password = Password { cost, ..PASSWORD };
        assert_eq!(password.encode().is_some(), accepted, "{cost:?}");
        if let Some(terms) = password.encode() {
            assert_eq!(Password::decode(terms), Some(password));
        } else {
            assert_eq!(
                Factor::password(b"x", &[3; 32], cost).err(),
                Some(Refused::Wrong)
            );
        }
    }
    for terms in [
        [0; 8],
        [0, 0, 0, 3, 1, 0, 64, 0],
        [0, 0, 1, 3, 1, 1, 64, 0],
        [0, 0, 1, 3, 1, 0, 63, 0],
        [0, 0, 1, 3, 1, 0, 1, 4],
    ] {
        assert_eq!(Password::decode(terms), None, "{terms:?}");
    }
}

/// Miri would take minutes over 64 MiB.
#[cfg(not(miri))]
#[test]
fn a_password_is_stretched_at_the_cost_of_its_slot() {
    let salt = salt();
    let factor = Factor::password(b"a password", &salt, COST_FLOOR).unwrap();
    let mut expected = [0; 32];
    argon2id(b"a password", &salt, COST_FLOOR, &mut expected).unwrap();
    assert_eq!(factor.value.expose(), &expected);
    let mut header = empty();
    let new = NewSlot::Password { password: PASSWORD };
    assert_eq!(header.wrap_slot(&new, &factor, &KEY, &RANDOM), Some(1));
    let slot = only(&header, Kind::Password);
    let again = Factor::password(b"a password", slot.salt(), slot.password().unwrap().cost);
    assert!(gives_the_key(&slot, &again.unwrap(), None));
}

#[test]
fn a_factor_that_does_not_match_makes_no_slot() {
    let machine = machine();
    let password = NewSlot::Password { password: PASSWORD };
    let phrase = NewSlot::Phrase { machine: &machine };
    let costly = Factor {
        cost: Some(COST_CEILING),
        ..factor()
    };
    let other_salt = Factor {
        salt: [4; 32],
        ..factor()
    };
    for (new, factor) in [
        (&NewSlot::Recovery, &other_salt),
        (&password, &factor()),
        (&password, &costly),
        (&NewSlot::Recovery, &stretched()),
        (&phrase, &stretched()),
    ] {
        let mut header = empty();
        assert_eq!(header.wrap_slot(new, factor, &KEY, &RANDOM), None);
        assert_eq!(header, empty());
    }
}

#[test]
fn a_slot_that_breaks_the_header_leaves_it_as_it_was() {
    let machine = machine();
    let mut header = with_tpm(&machine);
    let before = header.clone();
    let again = NewSlot::TpmPassword {
        password: PASSWORD,
        machine: &machine,
        sealed: sealed(1),
        auth_nonce: [4; 16],
    };
    let added = header.wrap_slot(&again, &stretched(), &KEY, &RANDOM);
    assert_eq!(added, None);
    assert_eq!(header, before);
}

#[test]
fn the_password_slots_of_a_hint_are_found_lowest_id_first() {
    let machine = machine();
    let mut header = with_tpm(&machine);
    for hint in [1, 2, 0x1234, 1, 0] {
        let password = Password { hint, ..PASSWORD };
        header
            .wrap_slot(&NewSlot::Password { password }, &stretched(), &KEY, &RANDOM)
            .unwrap();
    }
    header.records.reverse();
    let ids = |hint| {
        let slots = header.password_slots(hint);
        slots.iter().map(Slot::id).collect::<Vec<_>>()
    };
    assert_eq!(ids(1), [2, 5]);
    assert_eq!(ids(2), [3]);
    assert_eq!(ids(0x1234), [1, 4]);
    assert_eq!(header.password_slots(0x1234)[0].kind(), Kind::TpmPassword);
    assert_eq!(ids(0), [6]);
    assert_eq!(ids(3), []);
}

/// The slots without the TPM, made again step by step as the document says.
#[test]
fn the_recovery_and_phrase_slots_are_what_the_document_says() {
    let machine = machine();
    let salt = salt();
    let f = derive(
        b"a secret with enough random bits",
        &salt,
        b"adkos-crypt5 factor\0",
    );
    let mut padded = [0; 64];
    padded[..32].copy_from_slice(&[0x5a; 32]);
    for (new, kind, number, payload) in [
        (NewSlot::Recovery, Kind::Recovery, 3, KEY),
        (
            NewSlot::Phrase { machine: &machine },
            Kind::Phrase,
            14,
            padded,
        ),
    ] {
        let info = [
            &b"adkos-crypt5 wrap\0"[..],
            &[9; 32],
            &[number, 0, 1, 0, 1, 0, 0, 0],
            &[0; 8],
        ]
        .concat();
        let mut wrapped = payload;
        let tag = seal(&derive(&f[..32], &salt, &info), &nonce(), &mut wrapped);
        let expected = [&[0; 8][..], &salt, &nonce(), &wrapped, &tag].concat();
        assert_eq!(with(&new).record(kind, 1), Some(&expected[..]));
    }
}

#[test]
fn a_network_slot_keeps_its_recipient_and_needs_the_machine_secret() {
    let machine = machine();
    let recipient: Vec<u8> = (0..=250).cycle().take(RECIPIENT).collect();
    let mut slot = only(&with_tpm(&machine), Kind::TpmPassword);
    slot.kind = Kind::TpmNetwork;
    slot.body.password = None;
    slot.body.recipient.clone_from(&recipient);
    slot.wrap(&factor(), Some(&machine), Secret::new(KEY))
        .unwrap();
    let body = slot.body.encode().unwrap();
    assert_eq!(body[152..152 + RECIPIENT], recipient);
    assert_eq!(
        Body::decode(Kind::TpmNetwork, &body),
        Some(slot.body.clone())
    );
    assert!(gives_the_key(&slot, &factor(), Some(&machine)));
    assert!(slot.volume_key(&factor(), None).is_none());
}

#[test]
fn a_hint_is_the_start_of_a_digest_of_the_name_keyed_with_the_volume() {
    let volume = core::array::from_fn(|at| u8::try_from(at).unwrap());
    assert_eq!(hint(&volume, "abc"), 0x3ad6);
    assert_ne!(hint(&volume, "abd"), 0x3ad6);
}

#[test]
fn a_new_password_takes_about_a_second_within_the_bounds() {
    for (least, passes) in [
        (0, 3),
        (1, 16),
        (187, 16),
        (188, 15),
        (500, 6),
        (750, 4),
        (751, 3),
        (1000, 3),
        (u64::MAX, 3),
    ] {
        let cost = cost_from(least);
        assert_eq!(
            cost,
            Cost {
                passes,
                ..COST_FLOOR
            },
            "{least} ms"
        );
        assert!(within_bounds(cost));
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_new_password_is_the_one_its_cost_gives() {
    let salt = [3; SALT];
    for (pace, passes) in [(0, 3), (600, 5)] {
        let now = core::cell::Cell::new(9);
        let clock = || now.replace(now.get() + pace);
        let (made, cost) = Factor::new_password(b"typed", &salt, clock).unwrap();
        assert_eq!(cost.passes, passes);
        let again = Factor::password(b"typed", &salt, cost).unwrap();
        assert_eq!(made.value.expose(), again.value.expose());
        assert_eq!(made.cost, Some(cost));
    }
}
