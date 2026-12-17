//! Keys and signatures made with Python's `cryptography` over the message
//! of the proven checks' vectors.

use super::{ecdsa_p384, ecdsa_p521};

const MESSAGE: &[u8] = include_bytes!("../verify/vectors/message.bin");
const P384_POINT: &[u8; 96] = include_bytes!("vectors/p384-point.bin");
const P384_SIGNATURE: &[u8; 96] = include_bytes!("vectors/p384-signature.bin");
const P521_POINT: &[u8; 132] = include_bytes!("vectors/p521-point.bin");
const P521_SIGNATURE: &[u8; 132] = include_bytes!("vectors/p521-signature.bin");

fn p384(point: &[u8; 96], message: &[u8], signature: &[u8; 96]) -> bool {
    let (r, s) = signature.split_at(48);
    ecdsa_p384(
        point,
        message,
        (r.try_into().unwrap(), s.try_into().unwrap()),
    )
}

fn p521(point: &[u8; 132], message: &[u8], signature: &[u8; 132]) -> bool {
    let (r, s) = signature.split_at(66);
    ecdsa_p521(
        point,
        message,
        (r.try_into().unwrap(), s.try_into().unwrap()),
    )
}

#[test]
fn p384_signatures_check_under_their_key_only() {
    assert!(p384(P384_POINT, MESSAGE, P384_SIGNATURE));
    assert!(!p384(P384_POINT, b"another message", P384_SIGNATURE));
    let mut changed = *P384_SIGNATURE;
    changed[95] ^= 1;
    assert!(!p384(P384_POINT, MESSAGE, &changed));
    let mut moved = *P384_POINT;
    moved[95] ^= 1;
    assert!(!p384(&moved, MESSAGE, P384_SIGNATURE));
    assert!(!p384(P384_POINT, MESSAGE, &[0; 96]));
    assert!(!p384(P384_POINT, MESSAGE, &[0xff; 96]));
}

#[test]
fn p521_signatures_check_under_their_key_only() {
    assert!(p521(P521_POINT, MESSAGE, P521_SIGNATURE));
    assert!(!p521(P521_POINT, b"another message", P521_SIGNATURE));
    let mut changed = *P521_SIGNATURE;
    changed[131] ^= 1;
    assert!(!p521(P521_POINT, MESSAGE, &changed));
    let mut moved = *P521_POINT;
    moved[131] ^= 1;
    assert!(!p521(&moved, MESSAGE, P521_SIGNATURE));
    assert!(!p521(P521_POINT, MESSAGE, &[0; 132]));
    assert!(!p521(P521_POINT, MESSAGE, &[0xff; 132]));
}
