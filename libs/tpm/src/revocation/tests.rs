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
const BEGIN: &str = concat!(
    "80020000004b000001350180ad020180ad020000002d020000000004333333330000204977e7",
    "6d8dc1f1f71262fd8d415d9974c886536bc730c4d6120ab7ddf4da7bf20000000000000000"
);
const REVOKE: &str = concat!(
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
    "8002000000ad0000015181000001030000000000002d020000000004333333330000206e3346",
    "2af6dabcd87a070e20ce5d80e49a23528c6a478ca6191b98d42a9246e0002066666666666666",
    "666666666666666666666666666666666666666666666666660020b559f5a2d5b0d15bdba3c2",
    "c8e312e2e14b4e426dd33f882d8c8d9a5970f761850020555555555555555555555555555555",
    "55555555555555555555555555555555550000003c"
);

#[test]
fn an_index_is_held_once_written_for_its_writer_and_reference_alone() {
    let define = "80020000004d0000012a40000001000000094000000900000000000000002e";
    assert_eq!(INDEX.define(), hex(&[define, PUBLIC].concat()));
    let answer = |public: &[u8]| {
        let len = u16::try_from(public.len()).unwrap().to_be_bytes();
        response(0, &[&len[..], public, &[0, 0]].concat())
    };
    let mut written = hex(PUBLIC);
    written[6] |= 0x20;
    assert_eq!(INDEX.is_held(&answer(&written)), Ok(true));
    assert_eq!(INDEX.is_held(&answer(&hex(PUBLIC))), Ok(false));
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
        assert_eq!(other.is_held(&answer(&written)), Ok(false));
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
fn the_next_index_takes_the_other_handle() {
    assert_eq!(next_handle(0), HANDLES[0]);
    assert_eq!(next_handle(HANDLES[0]), HANDLES[1]);
    assert_eq!(next_handle(HANDLES[1]), HANDLES[0]);
}

#[test]
fn a_bit_set_and_an_index_gone_revoke_a_seal() {
    assert!([0x126, 0x28b, 0x14a].into_iter().all(is_revoked));
    assert!(![0, 0x9a2, 0x121].into_iter().any(is_revoked));
}

#[test]
fn bits_are_set_and_read_under_the_index_name() {
    let session = test_session(Hash::Sha256);
    let (begin, revoke) = (INDEX.begin(), INDEX.revoke(5));
    assert_eq!(begin.command(&session, &CALLER_NONCE), hex(BEGIN));
    assert_eq!(revoke.command(&session, &CALLER_NONCE), hex(REVOKE));
    assert_eq!(INDEX.read(&session, &CALLER_NONCE), hex(READ));
    let policy = Session {
        handle: 0x0300_0000,
        nonce: vec![0x66; 32],
        ..test_session(Hash::Sha256)
    };
    let key = (0x8100_0001, &WRITER[..]);
    let proved = policy_secret(key, (&policy, &REFERENCE), &revoke, &session, &CALLER_NONCE);
    assert_eq!(proved, hex(PROVE_WRITER));
}

#[test]
fn a_seal_requires_its_bit_clear() {
    let last = BITS - 1;
    let clear = |number| {
        let handle = INDEX.handle;
        policy_clear(0x0300_0000, Bit { handle, number })
    };
    assert_eq!(clear(last), Some(hex(CLEAR_LAST)));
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
        assert_eq!(clear(past), None);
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
    let revoked = |answer: &[u8]| INDEX.revoke(5).done(answer, &session, &CALLER_NONCE);
    let answer = authenticated_answer;
    assert_eq!(revoked(&answer(NV_SET_BITS, &[], own)), Ok(()));
    for wrong in [
        answer(NV_SET_BITS, &[], &[0x12; 32]),
        answer(NV_SET_BITS, &[0], own),
        answer(POLICY_SECRET, &[], own),
    ] {
        assert_eq!(revoked(&wrong), Err(MALFORMED));
    }
    assert_eq!(revoked(&response(0x14a, &[])), Err(0x14a));
}
