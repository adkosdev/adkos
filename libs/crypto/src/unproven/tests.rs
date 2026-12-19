//! Keys and signatures made with Python's `cryptography` over the message
//! of the proven checks' vectors, one per hash.

use super::{Hash, ecdsa_p384, ecdsa_p521};

const MESSAGE: &[u8] = include_bytes!("../verify/vectors/message.bin");
const P384_POINT: &[u8; 96] = include_bytes!("vectors/p384-point.bin");
const P384_SIGNATURES: [(Hash, &[u8; 96]); 3] = [
    (Hash::Sha256, include_bytes!("vectors/p384-sha256.bin")),
    (Hash::Sha384, include_bytes!("vectors/p384-sha384.bin")),
    (Hash::Sha512, include_bytes!("vectors/p384-sha512.bin")),
];
const P521_POINT: &[u8; 132] = include_bytes!("vectors/p521-point.bin");
const P521_SIGNATURES: [(Hash, &[u8; 132]); 3] = [
    (Hash::Sha256, include_bytes!("vectors/p521-sha256.bin")),
    (Hash::Sha384, include_bytes!("vectors/p521-sha384.bin")),
    (Hash::Sha512, include_bytes!("vectors/p521-sha512.bin")),
];
const HASHES: [Hash; 3] = [Hash::Sha256, Hash::Sha384, Hash::Sha512];

fn p384(point: &[u8; 96], signed: (Hash, &[u8]), signature: &[u8; 96]) -> bool {
    let (r, s) = signature.split_at(48);
    ecdsa_p384(
        point,
        signed,
        (r.try_into().unwrap(), s.try_into().unwrap()),
    )
}

fn p521(point: &[u8; 132], signed: (Hash, &[u8]), signature: &[u8; 132]) -> bool {
    let (r, s) = signature.split_at(66);
    ecdsa_p521(
        point,
        signed,
        (r.try_into().unwrap(), s.try_into().unwrap()),
    )
}

#[test]
fn p384_signatures_check_under_their_key_and_hash_only() {
    for &(hash, signature) in under_miri(&P384_SIGNATURES) {
        for other in HASHES {
            assert_eq!(p384(P384_POINT, (other, MESSAGE), signature), other == hash);
        }
        assert!(!p384(P384_POINT, (hash, b"another message"), signature));
        let mut changed = *signature;
        changed[95] ^= 1;
        assert!(!p384(P384_POINT, (hash, MESSAGE), &changed));
        let mut moved = *P384_POINT;
        moved[95] ^= 1;
        assert!(!p384(&moved, (hash, MESSAGE), signature));
        assert!(!p384(P384_POINT, (hash, MESSAGE), &[0; 96]));
        assert!(!p384(P384_POINT, (hash, MESSAGE), &[0xff; 96]));
    }
}

#[test]
fn p521_signatures_check_under_their_key_and_hash_only() {
    for &(hash, signature) in under_miri(&P521_SIGNATURES) {
        for other in HASHES {
            assert_eq!(p521(P521_POINT, (other, MESSAGE), signature), other == hash);
        }
        assert!(!p521(P521_POINT, (hash, b"another message"), signature));
        let mut changed = *signature;
        changed[131] ^= 1;
        assert!(!p521(P521_POINT, (hash, MESSAGE), &changed));
        let mut moved = *P521_POINT;
        moved[131] ^= 1;
        assert!(!p521(&moved, (hash, MESSAGE), signature));
        assert!(!p521(P521_POINT, (hash, MESSAGE), &[0; 132]));
        assert!(!p521(P521_POINT, (hash, MESSAGE), &[0xff; 132]));
    }
}

/// All of `cases`, or under Miri, where each check takes about a minute,
/// only the first.
fn under_miri<T>(cases: &[T]) -> &[T] {
    if cfg!(miri) { &cases[..1] } else { cases }
}
