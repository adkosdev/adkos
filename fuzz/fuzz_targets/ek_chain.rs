//! A forged endorsement key certificate, or a forged CA certificate in its
//! chain, from a device on the TPM's bus: the fuzzer's bytes go to the chain
//! check as the EK certificate and as the CA, and to the RSA check as a key
//! and signature. Nothing may panic, and no forged certificate may prove the
//! test manufacturer's EK.
#![no_main]

use adkos_crypto::verify::{SignedHash, rsa_pkcs1};
use adkos_tpm::genuine::check;
use libfuzzer_sys::fuzz_target;

const ROOT: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/root.bin");
const CA: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/intermediate.bin");
const EK: &[u8] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek.bin");
const POINT: &[u8; 64] = include_bytes!("../../libs/tpm/src/genuine/vectors/ek-point.bin");

fuzz_target!(|data: &[u8]| {
    if data != EK {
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
