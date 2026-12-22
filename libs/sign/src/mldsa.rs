//! ML-DSA-65 (FIPS 204) through `libcrux-ml-dsa`, whose arithmetic, NTT and
//! encoding are proved with hax and F\*. Signing is deterministic: the
//! signer's randomness is all zeros, as FIPS 204 allows.
//!
//! Crypto: wraps libcrux-ml-dsa
//!
//! Attack: pending COB-6, mutants over the crate, every survivor killed

use libcrux_ml_dsa::ml_dsa_65::{MLDSA65Signature, MLDSA65VerificationKey, portable};

pub const PUBLIC_KEY: usize = 1952;
pub const SIGNATURE: usize = 3309;

#[must_use]
pub fn public_key(seed: &[u8; 32]) -> [u8; PUBLIC_KEY] {
    *portable::generate_key_pair(*seed).verification_key.as_ref()
}

/// `None` when the context is over 255 bytes, or in the rare case that FIPS
/// 204's rejection sampling gives up.
#[must_use]
pub fn sign(seed: &[u8; 32], context: &[u8], message: &[u8]) -> Option<[u8; SIGNATURE]> {
    let keys = portable::generate_key_pair(*seed);
    portable::sign(&keys.signing_key, message, context, [0; 32])
        .ok()
        .map(|signature| *signature.as_ref())
}

#[must_use]
pub fn verify(
    public: &[u8; PUBLIC_KEY],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE],
) -> bool {
    portable::verify(
        &MLDSA65VerificationKey::new(*public),
        message,
        context,
        &MLDSA65Signature::new(*signature),
    )
    .is_ok()
}
