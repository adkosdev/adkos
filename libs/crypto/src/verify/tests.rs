//! Keys and signatures made with OpenSSL; the three malformed RSA
//! signatures raise a chosen padding to the private exponent, so they are
//! valid RSA but wrong PKCS #1 v1.5.

extern crate std;

use std::vec::Vec;

use super::{SignedHash, ecdsa_p256, rsa_pkcs1, usable_key};

const MESSAGE: &[u8] = include_bytes!("vectors/message.bin");
const MODULUS: &[u8; 256] = include_bytes!("vectors/rsa-modulus.bin");
const EXPONENT: &[u8] = &[0x01, 0x00, 0x01];
const RSA_SHA256: &[u8; 256] = include_bytes!("vectors/rsa-sha256.bin");
const RSA_SHA384: &[u8; 256] = include_bytes!("vectors/rsa-sha384.bin");
const POINT: &[u8; 64] = include_bytes!("vectors/ecdsa-point.bin");
const ECDSA_SHA256: &[u8; 64] = include_bytes!("vectors/ecdsa-sha256.bin");
const ECDSA_SHA384: &[u8; 64] = include_bytes!("vectors/ecdsa-sha384.bin");

fn rsa(hash: SignedHash, message: &[u8], signature: &[u8]) -> bool {
    rsa_pkcs1(hash, (MODULUS, EXPONENT), message, signature)
}

fn ecdsa(hash: SignedHash, point: &[u8; 64], message: &[u8], signature: &[u8; 64]) -> bool {
    let (r, s) = signature.split_at(32);
    ecdsa_p256(
        hash,
        point,
        message,
        (r.try_into().unwrap(), s.try_into().unwrap()),
    )
}

#[test]
fn rsa_signatures_check_with_their_own_hash_only() {
    assert!(rsa(SignedHash::Sha256, MESSAGE, RSA_SHA256));
    assert!(rsa(SignedHash::Sha384, MESSAGE, RSA_SHA384));
    assert!(!rsa(SignedHash::Sha384, MESSAGE, RSA_SHA256));
    assert!(!rsa(SignedHash::Sha256, b"another body", RSA_SHA256));
}

#[test]
fn rsa_signatures_of_a_wrong_padding_fail() {
    for padding in [
        &include_bytes!("vectors/rsa-block-type-2.bin")[..],
        include_bytes!("vectors/rsa-hash-not-last.bin"),
        include_bytes!("vectors/rsa-other-hash-oid.bin"),
    ] {
        assert!(!rsa(SignedHash::Sha256, MESSAGE, padding));
    }
}

#[test]
fn rsa_signatures_changed_or_out_of_range_fail() {
    let mut flipped = *RSA_SHA256;
    flipped[100] ^= 1;
    assert!(!rsa(SignedHash::Sha256, MESSAGE, &flipped));
    assert!(!rsa(SignedHash::Sha256, MESSAGE, MODULUS));
    assert!(!rsa(SignedHash::Sha256, MESSAGE, &[0xff; 256]));
    assert!(!rsa(SignedHash::Sha256, MESSAGE, &RSA_SHA256[1..]));
    let longer: Vec<u8> = [&[0][..], RSA_SHA256].concat();
    assert!(!rsa(SignedHash::Sha256, MESSAGE, &longer));
    assert!(!rsa(SignedHash::Sha256, MESSAGE, &[]));
}

#[test]
fn rsa_keys_outside_the_limits_fail() {
    let signed = |modulus: &[u8], exponent: &[u8]| {
        rsa_pkcs1(SignedHash::Sha256, (modulus, exponent), MESSAGE, RSA_SHA256)
    };
    let with_zeros: Vec<u8> = [&[0, 0][..], MODULUS].concat();
    assert!(signed(&with_zeros, &[0, 1, 0, 1]));
    let mut even = *MODULUS;
    even[255] &= 0xfe;
    assert!(!signed(&even, EXPONENT));
    assert_eq!(usable_key(&even, EXPONENT), None);
    assert_eq!(usable_key(MODULUS, EXPONENT), Some(2048));
    assert_eq!(usable_key(MODULUS, &[3]), Some(2048));
    assert_eq!(usable_key(MODULUS, &[1, 0, 0]), None);
    assert!(!signed(&MODULUS[1..], EXPONENT));
    assert!(!signed(&[0xff; 513], EXPONENT));
    assert!(!signed(&[], EXPONENT));
    for exponent in [
        &[][..],
        &[0],
        &[1],
        &[0, 1],
        &[2],
        &[1, 0, 0, 0, 0, 0, 0, 0, 1],
    ] {
        assert!(!signed(MODULUS, exponent), "{exponent:?}");
    }
}

#[test]
fn ecdsa_signatures_check_with_their_own_hash_and_key_only() {
    assert!(ecdsa(SignedHash::Sha256, POINT, MESSAGE, ECDSA_SHA256));
    assert!(ecdsa(SignedHash::Sha384, POINT, MESSAGE, ECDSA_SHA384));
}

#[test]
fn an_ecdsa_signature_under_another_hash_body_or_key_fails() {
    assert!(!ecdsa(SignedHash::Sha384, POINT, MESSAGE, ECDSA_SHA256));
    assert!(!ecdsa(
        SignedHash::Sha256,
        POINT,
        b"another body",
        ECDSA_SHA256
    ));
    let mut moved = *POINT;
    moved[63] ^= 1;
    assert!(!ecdsa(SignedHash::Sha256, &moved, MESSAGE, ECDSA_SHA256));
    assert!(!ecdsa(SignedHash::Sha256, POINT, MESSAGE, &[0; 64]));
}
