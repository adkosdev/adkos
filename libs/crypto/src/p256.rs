//! Elliptic-curve Diffie–Hellman on NIST P-256 from `libcrux-p256`: the
//! generated HACL\* code, proved correct, memory safe and free of
//! secret-dependent timing. A secret outside `1..n` or a point off the
//! curve, or with a coordinate not below the prime, is refused.
//!
//! Crypto: wraps libcrux-p256
//!
//! Attack: pending AUD-1, replaced by audited libraries

use libcrux_p256::P256;
use libcrux_p256::ecdh_api::EcdhArrayref;

use crate::Secret;

/// `secret * G` as `x || y`, big-endian, or `None` when the secret is out of
/// range.
#[must_use]
pub fn p256_public(secret: &[u8; 32]) -> Option<[u8; 64]> {
    let mut public = [0; 64];
    P256::secret_to_public(&mut public, secret).ok()?;
    Some(public)
}

/// The x coordinate of `secret * peer`, or `None` when the secret is out of
/// range or `peer` (`x || y`, big-endian) is not a point on the curve.
#[must_use]
pub fn p256_shared(secret: &[u8; 32], peer: &[u8; 64]) -> Option<[u8; 32]> {
    let mut point = Secret::new([0; 64]);
    P256::derive_ecdh(point.expose_mut(), peer, secret).ok()?;
    point.expose().first_chunk().copied()
}

#[cfg(test)]
mod tests;
