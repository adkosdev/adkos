//! Crypto: wraps libcrux-hmac; wraps subtle; ours: Sealing and HKDF
//!
//! Attack: pending AUD-1, replaced by audited libraries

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

#[macro_use]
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
pub use aes::{Aes256, Xts, aes128_cfb_encrypt};
pub use argon2::{Cost, Refused as Argon2Refused, argon2id};
pub use blake2b::blake2b_keyed;
pub use p256::{p256_public, p256_shared};
pub use secret::{Secret, then_wiped};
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

fn keys(key: &[u8; 64]) -> (Secret<[u8; KEY]>, Secret<[u8; KEY]>) {
    let (mut cipher, mut mac) = (Secret::unfilled(), Secret::unfilled());
    cipher.expose_mut().copy_from_slice(&key[..KEY]);
    mac.expose_mut().copy_from_slice(&key[KEY..]);
    (cipher, mac)
}

pub fn seal(key: &[u8; 64], nonce: &[u8; 16], data: &mut [u8]) -> [u8; TAG] {
    let (cipher, mac) = keys(key);
    counter(cipher.expose(), nonce, data);
    let mut tag = [0; TAG];
    tag.copy_from_slice(&hmac(mac.expose(), &[nonce, data])[..TAG]);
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
    let expected = hmac(mac.expose(), &[nonce, data]);
    if !tags_match(&expected[..TAG], tag) {
        return false;
    }
    counter(cipher.expose(), nonce, data);
    true
}

/// Encrypts `data` in place so that the same bytes under the same key always
/// give the same result, and answers its seal: the first 32 bytes of
/// HMAC-SHA512 over `data` in clear, whose first 16 are the counter's first
/// block. Built as SIV (RFC 5297) is, from the cipher and the MAC of [`seal`].
#[must_use]
pub fn seal_alike(key: &[u8; 64], data: &mut [u8]) -> [u8; TAG] {
    let (cipher, mac) = keys(key);
    let tag = synthetic(&mac, data);
    counter(cipher.expose(), &first_block(&tag), data);
    tag
}

/// Decrypts in place what [`seal_alike`] encrypted, and says whether it is
/// genuine. When it is not, `data` is zeros.
#[must_use]
pub fn open_alike(key: &[u8; 64], data: &mut [u8], tag: &[u8; TAG]) -> bool {
    let (cipher, mac) = keys(key);
    counter(cipher.expose(), &first_block(tag), data);
    let genuine = tags_match(&synthetic(&mac, data), tag);
    if !genuine {
        data.zeroize();
    }
    genuine
}

fn synthetic(mac: &Secret<[u8; KEY]>, data: &[u8]) -> [u8; TAG] {
    let full = hmac(mac.expose(), &[data]);
    core::array::from_fn(|index| full[index])
}

fn first_block(tag: &[u8; TAG]) -> [u8; 16] {
    core::array::from_fn(|index| tag[index])
}

#[cfg(test)]
mod tests;
