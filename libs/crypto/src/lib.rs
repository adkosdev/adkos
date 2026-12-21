//! Crypto: wraps libcrux-hmac; wraps subtle; ours: Sealing and HKDF
//!
//! Attack: pending AUD-1, replaced by audited libraries

#![allow(clippy::disallowed_methods, reason = "moving to adkos-bytes")]
#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "cryptographic code on fixed-size blocks and limbs reads as its specification; known-answer tests and debug overflow checks guard it"
)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "the algorithms split 32- and 64-bit words into bytes and index tables with them"
)]
#![expect(
    clippy::many_single_char_names,
    reason = "the names and loop counters follow the published specifications"
)]

extern crate alloc;

use libcrux_secrets::Zeroize;
use subtle::ConstantTimeEq;

mod aes;
mod argon2;
mod blake2b;
mod p256;
mod secret;
mod sha256;
#[cfg(feature = "unproven")]
pub mod unproven;
pub mod verify;

pub use adkos_sign::sha384;
pub use aes::{Aes128, Aes256, Xts};
pub use argon2::{Cost, Refused as Argon2Refused, argon2id};
pub use blake2b::blake2b;
pub use p256::{p256_public, p256_shared};
pub use secret::Secret;
pub use sha256::{Sha256, sha256};

pub const KEY: usize = 32;
pub const TAG: usize = 32;

/// HMAC-SHA512 (RFC 2104) of the joined `parts`, from the proved HACL\*
/// code of `libcrux-hmac`.
#[must_use]
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut tag = [0; 64];
    with_joined(parts, |data| {
        libcrux_hmac::hmac_sha2_512(&mut tag, key, data);
    });
    tag
}

/// HMAC-SHA384 of the joined `parts`, as [`hmac`].
#[must_use]
pub fn hmac_sha384(key: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    let mut tag = [0; 48];
    with_joined(parts, |data| {
        libcrux_hmac::hmac_sha2_384(&mut tag, key, data);
    });
    tag
}

/// HMAC-SHA256 of the joined `parts`, as [`hmac`].
#[must_use]
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut tag = [0; 32];
    with_joined(parts, |data| {
        libcrux_hmac::hmac_sha2_256(&mut tag, key, data);
    });
    tag
}

/// Runs `use_data` on `parts` joined, then wipes the copy, which may hold a
/// secret.
fn with_joined(parts: &[&[u8]], use_data: impl FnOnce(&[u8])) {
    let mut joined = parts.concat();
    use_data(&joined);
    joined.as_mut_slice().zeroize();
}

/// HKDF-SHA512 (RFC 5869) of `secret` under `salt` and `info`, 64 bytes
/// long: one block of expansion, on the HMAC above.
#[must_use]
pub fn derive(secret: &[u8], salt: &[u8], info: &[u8]) -> [u8; 64] {
    let key = Secret::new(hmac(salt, &[secret]));
    hmac(key.expose(), &[info, &[1]])
}

fn counter(key: &[u8; KEY], nonce: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes256::new(key);
    let mut block = *nonce;
    for chunk in data.chunks_mut(16) {
        let stream = cipher.encrypt(&block);
        for (byte, mask) in chunk.iter_mut().zip(stream) {
            *byte ^= mask;
        }
        for byte in block.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }
}

fn keys(key: &[u8; 64]) -> ([u8; KEY], [u8; KEY]) {
    let (mut cipher, mut mac) = ([0; KEY], [0; KEY]);
    cipher.copy_from_slice(&key[..KEY]);
    mac.copy_from_slice(&key[KEY..]);
    (cipher, mac)
}

pub fn seal(key: &[u8; 64], nonce: &[u8; 16], data: &mut [u8]) -> [u8; TAG] {
    let (cipher, mac) = keys(key);
    counter(&cipher, nonce, data);
    let mut tag = [0; TAG];
    tag.copy_from_slice(&hmac(&mac, &[nonce, data])[..TAG]);
    tag
}

/// Whether `one` and `other` hold the same bytes, in time that depends on
/// their lengths but not on where they differ (`subtle`).
#[must_use]
pub fn same_bytes(one: &[u8], other: &[u8]) -> bool {
    one.ct_eq(other).into()
}

/// Whether `computed` and `stored` are the same tag, as [`same_bytes`].
#[must_use]
pub fn tags_match(computed: &[u8], stored: &[u8; TAG]) -> bool {
    same_bytes(computed, stored)
}

#[must_use]
pub fn open(key: &[u8; 64], nonce: &[u8; 16], data: &mut [u8], tag: &[u8; TAG]) -> bool {
    let (cipher, mac) = keys(key);
    let expected = hmac(&mac, &[nonce, data]);
    if !tags_match(&expected[..TAG], tag) {
        return false;
    }
    counter(&cipher, nonce, data);
    true
}

#[cfg(test)]
mod tests;
