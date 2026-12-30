//! AES-256 through `RustCrypto`'s `aes`, the XTS mode (IEEE 1619) over it,
//! and AES-128 in CFB mode through `cfb-mode`. The images build `aes` with
//! `--cfg aes_force_soft`, so they run its portable bit-sliced code, which
//! indexes no table and takes no branch on key or data. The key schedules
//! are wiped when dropped.
//!
//! Crypto: wraps aes; wraps cfb-mode; ours: XTS mode
//!
//! Attack: `mutants libs/crypto/src/aes.rs`

#[cfg(all(any(target_os = "none", target_os = "uefi"), not(aes_force_soft)))]
compile_error!("the images save no vector state: build with --cfg aes_force_soft");

use alloc::boxed::Box;

use aes::cipher::{AsyncStreamCipher, BlockDecrypt, BlockEncrypt, KeyInit, KeyIvInit};

/// The key schedule lives on the heap: at 960 bytes, four times our former
/// one, its copies by value overflowed the stack of a service in a debug
/// build.
pub struct Aes256(Box<aes::Aes256>);

impl Aes256 {
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        Self(Box::new(aes::Aes256::new(key.into())))
    }

    #[must_use]
    pub fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut block = (*block).into();
        self.0.encrypt_block(&mut block);
        block.into()
    }

    #[must_use]
    pub fn decrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut block = (*block).into();
        self.0.decrypt_block(&mut block);
        block.into()
    }
}

/// Encrypts `data` in place with AES-128 in CFB mode (NIST SP 800-38A, 128-bit
/// segments) and a zero IV, as the TPM wraps a key it imports (TPM 2.0 part 1,
/// 11.4.6). A last block shorter than 16 bytes is encrypted as far as it
/// goes.
pub fn aes128_cfb_encrypt(key: &[u8; 16], data: &mut [u8]) {
    cfb_mode::Encryptor::<aes::Aes128Enc>::new(key.into(), &[0; 16].into()).encrypt(data);
}

impl core::fmt::Debug for Aes256 {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Aes256").finish_non_exhaustive()
    }
}

impl core::fmt::Debug for Xts {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Xts").finish_non_exhaustive()
    }
}

fn add(state: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    core::array::from_fn(|index| state[index] ^ key[index])
}

pub struct Xts {
    data: Aes256,
    tweak: Aes256,
}

impl Xts {
    #[must_use]
    pub fn new(key: &[u8; 64]) -> Self {
        let (data, tweak) = key.split_at(32);
        Self {
            data: Aes256(Box::new(aes::Aes256::new(data.into()))),
            tweak: Aes256(Box::new(aes::Aes256::new(tweak.into()))),
        }
    }

    pub fn encrypt(&self, unit: u64, data: &mut [u8]) {
        self.apply(unit, data, true);
    }

    pub fn decrypt(&self, unit: u64, data: &mut [u8]) {
        self.apply(unit, data, false);
    }

    fn apply(&self, unit: u64, data: &mut [u8], forward: bool) {
        let mut number = [0; 16];
        number[..8].copy_from_slice(&unit.to_le_bytes());
        let mut tweak = self.tweak.encrypt(&number);
        for chunk in data.as_chunks_mut::<16>().0 {
            let input = add(chunk, &tweak);
            let output = if forward {
                self.data.encrypt(&input)
            } else {
                self.data.decrypt(&input)
            };
            chunk.copy_from_slice(&add(&output, &tweak));
            let carry = tweak[15] >> 7;
            for index in (1..16).rev() {
                tweak[index] = (tweak[index] << 1) | (tweak[index - 1] >> 7);
            }
            tweak[0] = (tweak[0] << 1) ^ (0x87 * carry);
        }
    }
}

#[cfg(test)]
mod tests;
