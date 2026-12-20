//! A test manufacturer made with Python's `cryptography`: an RSA root, a
//! P-256 CA it signs with SHA-384 and that expires on 1 June 2026, and EK
//! certificates as the TCG profile lays them out (empty subject, critical
//! `subjectAltName` of TPM attributes, `keyAgreement`, the TCG policy and
//! `tcg-kp-EKCertificate`), issued on 4 March 2019 and valid to 9999.
//! One is dated 1 January 1970, before its CA was valid. The
//! variants change one thing each, as their names say; the other root has
//! the same name as the real one and signs the same CA key. Two name no
//! TPM maker: one names only a model, one is a device's, with a subject
//! and no `subjectAltName`. A root named in `PrintableString` signs a CA
//! that names it in `UTF8String`, which signs an EK. An Ed25519 CA signs
//! one more. P-384 and P-521
//! CAs sign an EK each (the P-521 one twice, over SHA-512 and SHA-384), and a
//! P-256 CA that expired in 2015 bears the P-384 CA's name.

extern crate std;

use std::vec::Vec;

use rustls_pki_types::SignatureVerificationAlgorithm;

use super::{ALL, Cas, Checks, MAX_INTERMEDIATES, PROVEN, Proof, Refusal, scalars, sequence};

/// [`super::check`] with `roots` as the only anchors and the CAs the TPM
/// offers.
fn check(
    certificate: &[u8],
    point: &[u8; 64],
    (roots, offered): (&[&[u8]], &[&[u8]]),
    checks: Checks,
) -> Result<Proof, Refusal> {
    let cas = Cas {
        anchors: roots,
        intermediates: &[],
    };
    super::check(certificate, point, cas, offered, checks)
}

const ROOT: &[u8] = include_bytes!("vectors/root.bin");
const CA: &[u8] = include_bytes!("vectors/intermediate.bin");
const POINT: &[u8; 64] = include_bytes!("vectors/ek-point.bin");

/// [`check`] in both modes, which must agree on a chain of P-256 and RSA
/// signatures. Under Miri, where each check takes minutes, only with proved
/// code: the host run compares the modes.
fn checked(certificate: &[u8], intermediates: &[&[u8]]) -> Result<(), Refusal> {
    let strict = proven(certificate, POINT, &[ROOT], intermediates);
    if !cfg!(miri) {
        let both = check(
            certificate,
            POINT,
            (&[ROOT], intermediates),
            Checks::AlsoUnproven,
        );
        assert_eq!(both.map(|_| ()), strict);
    }
    strict
}

/// [`check`] with proved code only, which must say so when it accepts.
fn proven(
    certificate: &[u8],
    point: &[u8; 64],
    roots: &[&[u8]],
    intermediates: &[&[u8]],
) -> Result<(), Refusal> {
    check(certificate, point, (roots, intermediates), Checks::Proven).map(|proof| {
        assert_eq!(proof, Proof::Proven);
    })
}

#[test]
fn a_manufacturers_ek_certificate_proves_its_key() {
    let ek = include_bytes!("vectors/ek.bin");
    assert_eq!(checked(ek, &[CA]), Ok(()));
}

#[test]
fn an_ek_certificate_signed_over_sha384_proves_its_key() {
    let sha384 = include_bytes!("vectors/ek-sha384.bin");
    assert_eq!(checked(sha384, &[CA]), Ok(()));
}

#[test]
fn an_ek_certificate_without_the_ek_extended_key_usage_proves_its_key() {
    let no_uses = include_bytes!("vectors/ek-no-uses.bin");
    assert_eq!(checked(no_uses, &[CA]), Ok(()));
}

#[test]
fn the_chain_is_checked_as_it_stood_when_the_ek_was_certified() {
    let later = include_bytes!("vectors/ek-after-its-ca.bin");
    assert_eq!(checked(later, &[CA]), Err(Refusal::Untrusted));
    let before_its_ca = include_bytes!("vectors/ek-from-1970.bin");
    assert_eq!(checked(before_its_ca, &[CA]), Err(Refusal::Untrusted));
}

#[test]
fn another_key_or_use_is_refused() {
    let other_key = include_bytes!("vectors/ek-of-other-key.bin");
    assert_eq!(checked(other_key, &[CA]), Err(Refusal::OtherKey));
    let mut moved = *POINT;
    moved[0] ^= 1;
    let ek = include_bytes!("vectors/ek.bin");
    assert_eq!(proven(ek, &moved, &[ROOT], &[CA]), Err(Refusal::OtherKey));
    let no_maker = include_bytes!("vectors/ek-of-no-tpm-maker.bin");
    assert_eq!(checked(no_maker, &[CA]), Err(Refusal::NotForAnEk));
    let device = include_bytes!("vectors/ek-of-a-device.bin");
    assert_eq!(checked(device, &[CA]), Err(Refusal::NotForAnEk));
    let other_use = include_bytes!("vectors/ek-other-use.bin");
    assert_eq!(checked(other_use, &[CA]), Err(Refusal::NotForAnEk));
}

#[test]
fn a_chain_to_another_root_or_none_is_refused() {
    let ek = include_bytes!("vectors/ek.bin");
    assert_eq!(checked(ek, &[]), Err(Refusal::Untrusted));
    let other = include_bytes!("vectors/intermediate-of-other-root.bin");
    assert_eq!(checked(ek, &[other]), Err(Refusal::Untrusted));
    let other_root = include_bytes!("vectors/other-root.bin");
    assert_eq!(
        proven(ek, POINT, &[other_root], &[CA]),
        Err(Refusal::Untrusted)
    );
    assert_eq!(proven(ek, POINT, &[], &[CA]), Err(Refusal::Untrusted));
}

#[test]
fn too_many_offered_cas_or_a_cut_root_are_refused() {
    let ek = include_bytes!("vectors/ek.bin");
    let too_many = [CA; MAX_INTERMEDIATES + 1];
    assert_eq!(checked(ek, &too_many), Err(Refusal::Untrusted));
    assert_eq!(checked(ek, &too_many[1..]), Ok(()));
    assert_eq!(
        proven(ek, POINT, &[&ROOT[1..]], &[CA]),
        Err(Refusal::Untrusted)
    );
}

#[test]
fn a_p384_or_p521_ca_is_checked_only_with_unproven_code() {
    let unproven = |ek: &[u8], ca: &[u8]| check(ek, POINT, (&[ROOT], &[ca]), Checks::AlsoUnproven);
    let chains = [
        (
            &include_bytes!("vectors/ek-by-p384.bin")[..],
            &include_bytes!("vectors/intermediate-p384.bin")[..],
        ),
        (
            include_bytes!("vectors/ek-by-p521.bin"),
            include_bytes!("vectors/intermediate-p521.bin"),
        ),
        (
            include_bytes!("vectors/ek-by-p521-sha384.bin"),
            include_bytes!("vectors/intermediate-p521.bin"),
        ),
    ];
    let checked = if cfg!(miri) {
        &chains[..1]
    } else {
        &chains[..]
    };
    for &(ek, ca) in checked {
        let strict = proven(ek, POINT, &[ROOT], &[ca]);
        assert!(matches!(
            strict,
            Err(Refusal::Untrusted | Refusal::Unsupported)
        ));
        assert_eq!(unproven(ek, ca), Ok(Proof::Unproven));
        if !cfg!(miri) {
            let mut changed = ek.to_vec();
            let last = changed.len() - 1;
            changed[last] ^= 1;
            assert_eq!(unproven(&changed, ca), Err(Refusal::Untrusted));
        }
    }
}

#[test]
fn unproven_code_still_calls_a_p256_chain_proven_and_refuses_a_wrong_ca() {
    let unproven = |ek: &[u8], ca: &[u8]| check(ek, POINT, (&[ROOT], &[ca]), Checks::AlsoUnproven);
    let ek = include_bytes!("vectors/ek.bin");
    assert_eq!(unproven(ek, CA), Ok(Proof::Proven));
    let p384 = include_bytes!("vectors/ek-by-p384.bin");
    assert_eq!(unproven(p384, CA), Err(Refusal::Untrusted));
}

#[test]
fn an_expired_ca_of_the_same_name_hides_no_p384_chain() {
    let ek = include_bytes!("vectors/ek-by-p384.bin");
    let ca = include_bytes!("vectors/intermediate-p384.bin");
    let expired = include_bytes!("vectors/expired-namesake-of-p384.bin");
    let orders = [[&ca[..], expired], [expired, ca]];
    let checked = if cfg!(miri) {
        &orders[..1]
    } else {
        &orders[..]
    };
    for intermediates in checked {
        let chain = (&[ROOT][..], &intermediates[..]);
        assert_eq!(
            check(ek, POINT, chain, Checks::Proven),
            Err(Refusal::Untrusted)
        );
        assert_eq!(
            check(ek, POINT, chain, Checks::AlsoUnproven),
            Ok(Proof::Unproven)
        );
    }
}

#[test]
fn unproven_code_checks_all_that_proved_code_does() {
    let ids = |algorithm: &&dyn SignatureVerificationAlgorithm| {
        (algorithm.public_key_alg_id(), algorithm.signature_alg_id())
    };
    let all: Vec<_> = ALL.iter().map(ids).collect();
    assert!(PROVEN.iter().map(ids).all(|pair| all.contains(&pair)));
}

#[test]
fn a_changed_or_cut_certificate_is_refused() {
    let ek = include_bytes!("vectors/ek.bin");
    assert_eq!(checked(&ek[..ek.len() - 1], &[CA]), Err(Refusal::Malformed));
    assert_eq!(checked(&[], &[CA]), Err(Refusal::Malformed));
    let mut changed = *ek;
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_eq!(checked(&changed, &[CA]), Err(Refusal::Untrusted));
}

#[test]
fn signature_integers_must_be_positive_and_shortest() {
    assert_eq!(
        sequence(&[0x30, 6, 2, 1, 5, 2, 1, 7]).unwrap(),
        [&[5][..], &[7]]
    );
    let high = [0x30, 7, 2, 2, 0, 0x80, 2, 1, 7];
    assert_eq!(sequence(&high).unwrap(), [&[0x80][..], &[7]]);
    for der in [
        &[0x30, 6, 2, 1, 0x80, 2, 1, 7][..],
        &[0x30, 6, 2, 1, 0, 2, 1, 7],
        &[0x30, 7, 2, 2, 0, 5, 2, 1, 7],
        &[0x30, 5, 2, 0, 2, 1, 7],
        &[0x30, 6, 2, 1, 5, 2, 1, 7, 0],
        &[0x30, 9, 2, 1, 5, 2, 1, 7, 2, 1, 1],
        &[0x30, 0x81, 6, 2, 1, 5, 2, 1, 7],
        &[0x31, 6, 2, 1, 5, 2, 1, 7],
        &[0x30, 6, 2, 1, 5, 2, 1],
        &[],
    ] {
        assert!(sequence(der).is_err(), "{der:x?}");
    }
    let first = [&[2, 0x81, 0x80][..], &[1; 0x80]].concat();
    let second = [&[2, 0x7b][..], &[3; 0x7b]].concat();
    let longest = [&[0x30, 0x82, 1, 0][..], &first, &second].concat();
    assert_eq!(sequence(&longest).unwrap(), [&[1; 0x80][..], &[3; 0x7b]]);
    let short_in_long_form = [
        &[0x30, 0x82, 0, 0x80, 2, 0x3f][..],
        &[1; 0x3f],
        &[2, 0x3d],
        &[3; 0x3d],
    ]
    .concat();
    assert!(sequence(&short_in_long_form).is_err());
    let byte_in_long_form = [
        &[0x30, 0x81, 0x7f, 2, 0x3e][..],
        &[1; 0x3e],
        &[2, 0x3d],
        &[3; 0x3d],
    ]
    .concat();
    assert!(sequence(&byte_in_long_form).is_err());
    let long = [&[0x30, 0x24, 2, 0x21][..], &[1; 33], &[2, 1, 7]].concat();
    assert!(scalars::<32>(&long).is_err());
}

#[test]
fn short_scalars_are_padded_and_long_ones_refused() {
    let short = [0x30, 6, 2, 1, 5, 2, 1, 7];
    let [r, s] = scalars::<48>(&short).unwrap();
    assert_eq!((r[47], s[47]), (5, 7));
    assert!(r[..47].iter().chain(&s[..47]).all(|&byte| byte == 0));
    assert_eq!(scalars::<66>(&short).unwrap()[1][65], 7);
    let p384 = [&[0x30, 0x35, 2, 0x31][..], &[1; 49], &[2, 1, 7]].concat();
    assert!(scalars::<48>(&p384).is_err());
    let p521 = [&[0x30, 0x48, 2, 0x43][..], &[1; 67], &[2, 1, 7]].concat();
    assert!(scalars::<66>(&p521).is_err());
}

#[test]
fn known_cas_need_not_be_offered_and_do_not_count_as_offered() {
    let ek = include_bytes!("vectors/ek.bin");
    let known = [CA; MAX_INTERMEDIATES + 1];
    let cas = Cas {
        anchors: &[ROOT],
        intermediates: &known,
    };
    assert_eq!(
        super::check(ek, POINT, cas, &[], Checks::Proven),
        Ok(Proof::Proven)
    );
    let too_many = [CA; MAX_INTERMEDIATES + 1];
    assert_eq!(
        super::check(ek, POINT, cas, &too_many, Checks::Proven),
        Err(Refusal::Untrusted)
    );
}

#[test]
fn a_root_named_in_printable_strings_reaches_a_ca_that_names_it_in_utf8() {
    let root = include_bytes!("vectors/printable-root.bin");
    let ca = include_bytes!("vectors/intermediate-of-printable-root.bin");
    let ek = include_bytes!("vectors/ek-by-printable-chain.bin");
    assert_eq!(proven(ek, POINT, &[root], &[ca]), Ok(()));
    assert_eq!(proven(ek, POINT, &[ROOT], &[ca]), Err(Refusal::Untrusted));
}

#[test]
fn a_signature_neither_mode_checks_is_unsupported() {
    let ek = include_bytes!("vectors/ek-by-ed25519.bin");
    let ca = include_bytes!("vectors/intermediate-ed25519.bin");
    assert_eq!(checked(ek, &[ca]), Err(Refusal::Unsupported));
}

#[test]
fn a_certificate_tells_its_point_and_its_issuer() {
    let ek = include_bytes!("vectors/ek.bin");
    assert_eq!(super::certified_point(ek).as_ref(), Ok(POINT));
    assert_eq!(super::issuer_name(ek), Some("Test Maker TPM ECC CA 01"));
    let p384 = include_bytes!("vectors/ek-by-p384.bin");
    assert_eq!(super::issuer_name(p384), Some("Test Maker TPM ECC384 CA"));
    assert_eq!(super::certified_point(ROOT), Err(Refusal::OtherKey));
    assert_eq!(super::certified_point(&ek[1..]), Err(Refusal::Malformed));
    assert_eq!(super::issuer_name(&[]), None);
}
