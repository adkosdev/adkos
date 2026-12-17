//! A forged endorsement key certificate, or a forged CA certificate in its
//! chain, from a device on the TPM's bus: the fuzzer's bytes go to the chain
//! check as the EK certificate and as the CA, and to the RSA check as a key
//! and signature. Nothing may panic, and no certificate but the test
//! manufacturer's own may prove its EK.
#![no_main]

use adkos_crypto::verify::{SignedHash, rsa_pkcs1};
use adkos_tpm::genuine::check;
use libfuzzer_sys::fuzz_target;

const ROOT: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/root.bin");
const CA: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/intermediate.bin");
const EK: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek.bin");
const EK_SHA384: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-sha384.bin");
const EK_NO_USES: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-no-uses.bin");
const POINT: &[u8; 64] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-point.bin");

fuzz_target!(|data: &[u8]| {
    if ![EK, EK_SHA384, EK_NO_USES].contains(&data) {
        assert!(check(data, POINT, &[ROOT], &[CA]).is_err());
    }
    if data != CA {
        assert!(check(EK, POINT, &[ROOT], &[data]).is_err());
    }
    let half = data.len().saturating_sub(4) / 2;
    let (signature, key) = data.split_at(half);
    let (modulus, exponent) = key.split_at(half);
    let _ = rsa_pkcs1(SignedHash::Sha256, (modulus, exponent), b"body", signature);
});
