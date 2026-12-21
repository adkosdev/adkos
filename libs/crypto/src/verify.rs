//! Checking signatures made by hardware that only knows classical
//! public-key cryptography: the certificates a TPM's manufacturer signs.
//! They never protect a secret alone (see FOUNDATIONS, cryptography), and
//! nothing here is secret, so none of it needs constant time.
//!
//! ECDSA on P-256 is `libcrux-p256`'s, the generated HACL\* code. RSA with
//! PKCS #1 v1.5 padding (RFC 8017, section 8.2.2) raises the signature to
//! the public exponent with HACL\*'s proved bignum code from
//! `libcrux-hacl-rs`, then compares the result with the padding it must
//! equal, built here: the one part written for adkos, as no audited crate
//! checks this padding (see docs/dependencies.md).
//!
//! Crypto: wraps libcrux-p256; wraps libcrux-hacl-rs; ours: PKCS #1 v1.5 padding
//!
//! Attack: `fuzz ek_chain`

use alloc::vec;
use alloc::vec::Vec;

use libcrux_hacl_rs::bignum::base::{
    bn_mod_exp_vartime_precomp_u64, bn_precomp_r2_mod_n_u64, mod_inv_uint64,
};
use libcrux_hacl_rs::bignum::bignum_base::{bn_from_bytes_be_uint64, bn_to_bytes_be_uint64};

use crate::{sha256, sha384};

/// The hash a signature is made over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedHash {
    Sha256,
    Sha384,
}

/// The smallest and largest RSA moduli checked, in bits. Manufacturers'
/// CAs use 2048 to 4096; a smaller key is refused as too weak, a larger
/// one as more work than any real certificate needs.
pub const RSA_BITS: (u32, u32) = (2048, 4096);
/// The largest public exponent checked, in bytes; real ones are 65537.
const EXPONENT_BYTES: usize = 8;

/// The DER `DigestInfo` prefix of each hash (RFC 8017, section 9.2).
const SHA256_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const SHA384_INFO: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];

/// Whether `r || s` signs `message` under the P-256 key `point` (`x || y`,
/// big-endian). A point off the curve, or `r` or `s` outside `1..n`, fails.
#[must_use]
pub fn ecdsa_p256(
    hash: SignedHash,
    point: &[u8; 64],
    message: &[u8],
    (r, s): (&[u8; 32], &[u8; 32]),
) -> bool {
    let Ok(len) = u32::try_from(message.len()) else {
        return false;
    };
    match hash {
        SignedHash::Sha256 => libcrux_p256::ecdsa_verif_p256_sha2(len, message, point, r, s),
        SignedHash::Sha384 => libcrux_p256::ecdsa_verif_p256_sha384(len, message, point, r, s),
    }
}

/// Whether `signature` signs `message` with PKCS #1 v1.5 padding under the
/// RSA key of `modulus` and `exponent` (big-endian, leading zeros allowed).
/// A modulus outside [`RSA_BITS`] or even, an exponent that is even, one or
/// longer than eight bytes, or a signature not exactly as long as the
/// modulus or not below it, fails.
#[must_use]
pub fn rsa_pkcs1(
    hash: SignedHash,
    (modulus, exponent): (&[u8], &[u8]),
    message: &[u8],
    signature: &[u8],
) -> bool {
    let modulus = without_leading_zeros(modulus);
    let exponent = without_leading_zeros(exponent);
    let Some(bits) = usable_key(modulus, exponent) else {
        return false;
    };
    if signature.len() != modulus.len() || signature >= modulus {
        return false;
    }
    raise(signature, (modulus, exponent), bits)
        .is_some_and(|raised| raised == padded(hash, message, modulus.len()))
}

fn without_leading_zeros(number: &[u8]) -> &[u8] {
    let start = number
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(number.len());
    &number[start..]
}

/// The modulus's length in bits, when the key may be checked.
fn usable_key(modulus: &[u8], exponent: &[u8]) -> Option<u32> {
    let (&first, &last) = (modulus.first()?, modulus.last()?);
    let bits = u32::try_from(modulus.len())
        .ok()?
        .checked_mul(8)?
        .checked_sub(first.leading_zeros())?;
    let odd_modulus = last & 1 == 1;
    let odd_exponent = exponent.last().is_some_and(|&byte| byte & 1 == 1);
    let exponent_fits = exponent.len() <= EXPONENT_BYTES && exponent != [1];
    (RSA_BITS.0 <= bits && bits <= RSA_BITS.1 && odd_modulus && odd_exponent && exponent_fits)
        .then_some(bits)
}

/// `signature ^ exponent mod modulus`, as many bytes as the modulus, or
/// `None` for a length past `u32`, which never happens within [`RSA_BITS`]. The
/// caller has checked what HACL\* asks: an odd modulus of `bits` bits, and a
/// signature below it, both at most [`RSA_BITS`] long, and an exponent of
/// at most [`EXPONENT_BYTES`].
fn raise(signature: &[u8], (modulus, exponent): (&[u8], &[u8]), bits: u32) -> Option<Vec<u8>> {
    let bytes = modulus.len();
    let limbs = bytes.div_ceil(8);
    let byte_count = u32::try_from(bytes).ok()?;
    let limb_count = u32::try_from(limbs).ok()?;
    let exponent_bytes = u32::try_from(exponent.len()).ok()?;
    let mut n = vec![0; limbs];
    bn_from_bytes_be_uint64(byte_count, modulus, &mut n);
    let mut s = vec![0; limbs];
    bn_from_bytes_be_uint64(byte_count, signature, &mut s);
    let mut e = vec![0; EXPONENT_BYTES.div_ceil(8)];
    bn_from_bytes_be_uint64(exponent_bytes, exponent, &mut e);
    let mut r2 = vec![0; limbs];
    bn_precomp_r2_mod_n_u64(limb_count, bits - 1, &n, &mut r2);
    let mu = mod_inv_uint64(n[0]);
    let mut raised = vec![0; limbs];
    let exponent_bits = exponent_bytes.checked_mul(8)?;
    bn_mod_exp_vartime_precomp_u64(limb_count, &n, mu, &r2, &s, exponent_bits, &e, &mut raised);
    let mut out = vec![0; bytes];
    bn_to_bytes_be_uint64(byte_count, &raised, &mut out);
    Some(out)
}

/// `00 01 ff .. ff 00 || DigestInfo || hash`, `len` bytes long.
fn padded(hash: SignedHash, message: &[u8], len: usize) -> Vec<u8> {
    let (info, digest): (&[u8], Vec<u8>) = match hash {
        SignedHash::Sha256 => (&SHA256_INFO, sha256(message).to_vec()),
        SignedHash::Sha384 => (&SHA384_INFO, sha384(message).to_vec()),
    };
    let fill = len - 3 - info.len() - digest.len();
    [&[0, 1][..], &vec![0xff; fill], &[0], info, &digest].concat()
}

#[cfg(test)]
mod tests;
