//! A forged endorsement key certificate, or a forged CA certificate in its
//! chain, from a device on the TPM's bus: the fuzzer's bytes go to the chain
//! check as the EK certificate and as the CA, and to the RSA, P-384 and
//! P-521 checks as keys and signatures. Nothing may panic, no certificate
//! but the test manufacturer's own may prove its EK, and none may prove an
//! EK against the real manufacturers' CAs.
#![no_main]

use adkos_crypto::unproven::{self, Hash};
use adkos_crypto::verify::{SignedHash, rsa_pkcs1};
use adkos_tpm::genuine::{Cas, Checks, check};
use adkos_tpm::manufacturers;
use libfuzzer_sys::fuzz_target;

const ROOT: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/root.bin");
const CA: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/intermediate.bin");
const EK: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek.bin");
const EK_SHA384: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-sha384.bin");
const EK_NO_USES: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-no-uses.bin");
const EK_BY_P384: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-by-p384.bin");
const EK_BY_P521: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-by-p521.bin");
const EK_BY_P521_SHA384: &[u8] =
    include_bytes!("../../libs/tpm/src/genuine/vectors/ek-by-p521-sha384.bin");
const CA_P384: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/intermediate-p384.bin");
const CA_P521: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/intermediate-p521.bin");
const POINT: &[u8; 64] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-point.bin");

/// The test manufacturer's root and CAs.
const TEST: Cas<'static> = Cas {
    anchors: &[ROOT],
    intermediates: &[CA, CA_P384, CA_P521],
};

fuzz_target!(|data: &[u8]| {
    for checks in [Checks::Proven, Checks::AlsoUnproven] {
        let unproven_ek = [EK_BY_P384, EK_BY_P521, EK_BY_P521_SHA384].contains(&data);
        let genuine = [EK, EK_SHA384, EK_NO_USES].contains(&data)
            || (checks == Checks::AlsoUnproven && unproven_ek);
        if !genuine {
            assert!(check(data, POINT, TEST, &[], checks).is_err());
        }
        let root_only = Cas {
            anchors: &[ROOT],
            intermediates: &[],
        };
        if data != CA {
            assert!(check(EK, POINT, root_only, &[data], checks).is_err());
        }
    }
    let real = manufacturers::CAS;
    assert!(check(data, POINT, real, &[], Checks::AlsoUnproven).is_err());
    assert!(check(EK, POINT, real, &[data], Checks::AlsoUnproven).is_err());
    let half = data.len().saturating_sub(4) / 2;
    let (signature, key) = data.split_at(half);
    let (modulus, exponent) = key.split_at(half);
    let _ = rsa_pkcs1(SignedHash::Sha256, (modulus, exponent), b"body", signature);
    if let (Some(point), Some(r), Some(s)) =
        (data.get(..132), data.get(132..198), data.get(198..264))
    {
        let hash = [Hash::Sha256, Hash::Sha384, Hash::Sha512][usize::from(data[0] % 3)];
        let _ = unproven::ecdsa_p521(
            point.try_into().unwrap(),
            (hash, b"body"),
            (r.try_into().unwrap(), s.try_into().unwrap()),
        );
        let (point, r, s) = (&point[..96], &r[..48], &s[..48]);
        let _ = unproven::ecdsa_p384(
            point.try_into().unwrap(),
            (hash, b"body"),
            (r.try_into().unwrap(), s.try_into().unwrap()),
        );
    }
});
