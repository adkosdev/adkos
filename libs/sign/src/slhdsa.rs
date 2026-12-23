//! SLH-DSA-SHAKE-192s (FIPS 205), the stateless hash-based signature that
//! guards the root of trust: its security rests on SHAKE256 alone. Through
//! `RustCrypto`'s `slh-dsa`, with the external, pure interface: the context
//! is at most 255 bytes, and signing is deterministic, as FIPS 205 allows.
//!
//! Crypto: wraps slh-dsa
//!
//! Attack: pending COB-6, mutants over the crate, every survivor killed

use slh_dsa::{Shake192s, Signature, SigningKey, VerifyingKey};

#[cfg(test)]
mod tests;

const N: usize = 24;
/// `SK.seed`, `SK.prf` and `PK.seed`, in that order.
pub const SEED: usize = 3 * N;
pub const PUBLIC_KEY: usize = 2 * N;
pub const SIGNATURE: usize = 16_224;

fn signing_key(seed: &[u8; SEED]) -> SigningKey<Shake192s> {
    let (secret_seed, rest) = seed.split_at(N);
    let (message_seed, public_seed) = rest.split_at(N);
    SigningKey::slh_keygen_internal(secret_seed, message_seed, public_seed)
}

#[must_use]
pub fn public_key(seed: &[u8; SEED]) -> [u8; PUBLIC_KEY] {
    signing_key(seed).as_ref().to_bytes().into()
}

/// `None` for a context longer than 255 bytes.
#[must_use]
pub fn sign(seed: &[u8; SEED], context: &[u8], message: &[u8]) -> Option<[u8; SIGNATURE]> {
    let signature = signing_key(seed)
        .try_sign_with_context(message, context, None)
        .ok()?;
    Some(signature.to_bytes().into())
}

#[must_use]
pub fn verify(
    public: &[u8; PUBLIC_KEY],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE],
) -> bool {
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::<Shake192s>::try_from(&public[..]),
        Signature::<Shake192s>::try_from(&signature[..]),
    ) else {
        return false;
    };
    key.try_verify_with_context(message, context, &signature)
        .is_ok()
}
