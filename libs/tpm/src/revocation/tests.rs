//! The expected bytes were made apart from this code, from TPM 2.0 parts 2
//! and 3.

use crate::tests::{CALLER_NONCE, WRITER, authenticated_answer, hex, response, test_session};
use crate::{NV_READ, NV_WRITE, POLICY_SECRET, policy_secret};

use super::*;

const REFERENCE: [u8; 32] = [0x55; 32];
const INDEX: Index<'_> = Index {
    handle: HANDLES[0],
    writer: &WRITER,
    reference: &REFERENCE,
};
const PUBLIC: &str = concat!(
    "0180ad02000b02020028",
    "00207ce1c8094d915b8fb699fa6d4378b29815e3168e4c5b18aac2eabb3e3503141e",
    "0008"
);
const SET_FIRST: &str = concat!(
    "80020000004b000001350180ad020180ad020000002d02000000000433333333000020",
    "e3b97c99caa92dda47b498f3bdd808f12a225f710ffae549b9109f6e750e21d9",
    "0000000000000005"
);
const SET_LATER: &str = concat!(
    "80020000004b000001350180ad020180ad020000002d02000000000433333333000020",
    "16fe4e4a2362cdc596174a6daa70273001a7e81c69e57bd892a8904ecb6afe0b",
    "0000000000000005"
);
const READ: &str = concat!(
    "8002000000470000014e400000010180ad020000002d02000000000433333333000020",
    "95aa868587506ad04c503a329358bf9b1148e58fba010759de6c6db5dacb9d13",
    "00080000"
);
const CLEAR_LAST: &str = concat!(
    "80020000003100000149400000010180ad0203000000",
    "00000009400000090000000000",
    "0008800000000000000000",
    "00000b"
);
const PROVE_WRITER: &str = concat!(
    "80020000006d0000015181000001030000000000002d02000000000433333333000020",
    "2770eb5a14e43d9a9e980a8b4a97556ad6136789b432cf6d67c87f298b539ad2",
    "000000000020",
    "5555555555555555555555555555555555555555555555555555555555555555",
    "00000000"
);

#[test]
fn an_index_is_defined_for_its_writer_and_reference_alone() {
    let define = "80020000004d0000012a40000001000000094000000900000000000000002e";
    assert_eq!(INDEX.define(), hex(&[define, PUBLIC].concat()));
    let answer = |public: &[u8]| {
        let len = u16::try_from(public.len()).unwrap().to_be_bytes();
        response(0, &[&len[..], public, &[0, 0]].concat())
    };
    let mut written = hex(PUBLIC);
    written[6] |= 0x20;
    for public in [hex(PUBLIC), written] {
        assert_eq!(INDEX.is_held(&answer(&public)), Ok(true));
        for other in [
            Index {
                handle: HANDLES[1],
                ..INDEX
            },
            Index {
                writer: &[0x77; 34],
                ..INDEX
            },
            Index {
                reference: &[0x56; 32],
                ..INDEX
            },
        ] {
            assert_eq!(other.is_held(&answer(&public)), Ok(false));
        }
    }
    assert_eq!(INDEX.is_held(&response(0x18b, &[])), Err(0x18b));
}

#[test]
fn an_index_is_found_and_deleted_by_its_handle() {
    assert_eq!(read_public(HANDLES[1]), hex("80010000000e000001690180ad03"));
    let undefined = hex("80020000001f00000122400000010180ad0300000009400000090000000000");
    assert_eq!(undefine(HANDLES[1]), Some(undefined));
    assert!(undefine(HANDLES[0]).is_some());
    for other in [crate::RELEASE, crate::COUNTER, 0x0180_ad04] {
        assert_eq!(undefine(other), None);
    }
}

#[test]
fn bits_are_set_and_read_under_the_index_name() {
    let session = test_session(Hash::Sha256);
    assert_eq!(INDEX.set(5, false, &session, &CALLER_NONCE), hex(SET_FIRST));
    assert_eq!(INDEX.set(5, true, &session, &CALLER_NONCE), hex(SET_LATER));
    assert_eq!(INDEX.read(&session, &CALLER_NONCE), hex(READ));
    let policy = (0x0300_0000, &REFERENCE[..]);
    let proved = policy_secret((0x8100_0001, &WRITER), policy, &session, &CALLER_NONCE);
    assert_eq!(proved, hex(PROVE_WRITER));
}

#[test]
fn a_seal_requires_its_bit_clear() {
    let last = BITS - 1;
    let clear = INDEX.policy_clear(0x0300_0000, last);
    assert_eq!(clear, Some(hex(CLEAR_LAST)));
    for (hash, digest) in [
        (
            Hash::Sha256,
            "8d2b8b2470315b6e12687fdc04594587dbb5b4c971d82b39b5f575c4799bc711",
        ),
        (
            Hash::Sha384,
            concat!(
                "98423f8a407a7c1d830d437bb7618f46455e2826d2358961",
                "e9a36c5f5c0e6cc13644e1624a3b11571076afbe646f9898"
            ),
        ),
    ] {
        let start = vec![0; hash.size()];
        assert_eq!(INDEX.clear_policy(hash, &start, last), Some(hex(digest)));
        assert_ne!(INDEX.clear_policy(hash, &start, 0), Some(hex(digest)));
    }
    for past in [BITS, u8::MAX] {
        assert_eq!(INDEX.policy_clear(0x0300_0000, past), None);
        assert_eq!(INDEX.clear_policy(Hash::Sha256, &[0; 32], past), None);
    }
}

#[test]
fn answers_count_only_with_the_tpm_hmac() {
    let session = test_session(Hash::Sha256);
    let own = session.key.expose();
    let read = |code, parameters: &[u8], key: &[u8]| {
        bits(
            &authenticated_answer(code, parameters, key),
            &session,
            &CALLER_NONCE,
        )
    };
    let five = hex("00080000000000000005");
    assert_eq!(read(NV_READ, &five, own), Ok(5));
    assert_eq!(read(NV_READ, &five, &[0x12; 32]), Err(MALFORMED));
    assert_eq!(read(NV_WRITE, &five, own), Err(MALFORMED));
    assert_eq!(read(NV_READ, &five[..9], own), Err(MALFORMED));
    let set = |code, parameters: &[u8], key: &[u8]| {
        is_set(
            &authenticated_answer(code, parameters, key),
            &session,
            &CALLER_NONCE,
        )
    };
    assert_eq!(set(NV_SET_BITS, &[], own), Ok(()));
    assert_eq!(set(NV_SET_BITS, &[], &[0x12; 32]), Err(MALFORMED));
    assert_eq!(set(NV_SET_BITS, &[0], own), Err(MALFORMED));
    assert_eq!(set(POLICY_SECRET, &[], own), Err(MALFORMED));
    assert_eq!(
        is_set(&response(0x14a, &[]), &session, &CALLER_NONCE),
        Err(0x14a)
    );
}
