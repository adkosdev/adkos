//! Ed25519 (RFC 8032) through `ed25519-dalek`, built here on its portable
//! `serial` backend. Verification is strict: it also refuses small-order
//! keys, a non-canonical commitment and a non-canonical key.
//!
//! Crypto: wraps ed25519-dalek
//!
//! Attack: pending COB-6, mutants over the crate, every survivor killed

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub const PUBLIC_KEY: usize = 32;
pub const SIGNATURE: usize = 64;

#[must_use]
pub fn public_key(seed: &[u8; 32]) -> [u8; PUBLIC_KEY] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

#[must_use]
pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; SIGNATURE] {
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

#[must_use]
pub fn verify(public: &[u8; PUBLIC_KEY], message: &[u8], signature: &[u8; SIGNATURE]) -> bool {
    VerifyingKey::from_bytes(public).is_ok_and(|key| {
        key.to_edwards().compress().to_bytes() == *public
            && key
                .verify_strict(message, &Signature::from_bytes(signature))
                .is_ok()
    })
}
