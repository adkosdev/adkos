//! NIST's ACVP vectors for SLH-DSA-SHAKE-192s (FIPS 205), external interface,
//! pure, from `gen-val/json-files/SLH-DSA-*-FIPS205/internalProjection.json`
//! of `usnistgov/ACVP-Server`: every key generation case, every signature
//! check, valid or not, and every deterministic signature. The `.bin` files
//! hold each case's fields in order, each as a little-endian `u32` length and
//! its bytes; a seed is `SK.seed || SK.prf || PK.seed`.

extern crate std;

use std::vec::Vec;

use super::{PUBLIC_KEY, SEED, SIGNATURE, public_key, sign, verify};

const KEY_GENERATION: &[u8] = include_bytes!("../vectors/slhdsa_acvp_keygen.bin");
const SIGNATURE_CHECKS: &[u8] = include_bytes!("../vectors/slhdsa_acvp_sigver.bin");
const SIGNATURES: &[u8] = include_bytes!("../vectors/slhdsa_acvp_siggen.bin");

/// The cases of `vectors`, each split into `FIELDS` fields, the first its
/// ACVP case number.
fn cases<const FIELDS: usize>(mut vectors: &[u8]) -> Vec<(u32, [&[u8]; FIELDS])> {
    let mut cases = Vec::new();
    while !vectors.is_empty() {
        let mut fields = [&[][..]; FIELDS];
        for field in &mut fields {
            let (length, rest) = vectors.split_at(4);
            let length = u32::from_le_bytes(length.try_into().unwrap()) as usize;
            (*field, vectors) = rest.split_at(length);
        }
        let number = u32::from_le_bytes(fields[0].try_into().unwrap());
        cases.push((number, fields));
    }
    cases
}

fn seed(bytes: &[u8]) -> &[u8; SEED] {
    bytes.try_into().unwrap()
}

#[test]
#[cfg_attr(
    miri,
    ignore = "SLH-DSA key generation hashes too much for Miri's time limit"
)]
fn public_keys_match_nist_acvp() {
    let cases = cases::<3>(KEY_GENERATION);
    assert_eq!(cases.len(), 10);
    for (number, [_, seed_bytes, public]) in cases {
        assert_eq!(public_key(seed(seed_bytes)), public, "ACVP case {number}");
    }
}

/// Four cases give a signature of the wrong length, which its fixed-size
/// type refuses before `verify` runs.
#[test]
#[cfg_attr(
    miri,
    ignore = "SLH-DSA verification hashes too much for Miri's time limit"
)]
fn signature_checks_match_nist_acvp() {
    let cases = cases::<6>(SIGNATURE_CHECKS);
    assert_eq!(cases.len(), 14);
    assert!(cases.iter().any(|(_, [.., valid])| *valid == [1]));
    for (number, [_, public, context, message, signature, valid]) in cases {
        let public: &[u8; PUBLIC_KEY] = public.try_into().unwrap();
        let accepted = <&[u8; SIGNATURE]>::try_from(signature)
            .is_ok_and(|signature| verify(public, context, message, signature));
        assert_eq!(accepted, valid == [1], "ACVP case {number}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "an SLH-DSA signature takes hours under Miri")]
fn signatures_match_nist_acvp() {
    let cases = cases::<5>(SIGNATURES);
    assert_eq!(cases.len(), 7);
    for (number, [_, seed_bytes, context, message, expected]) in cases {
        assert_eq!(
            sign(seed(seed_bytes), context, message).unwrap(),
            expected,
            "ACVP case {number}"
        );
    }
}
