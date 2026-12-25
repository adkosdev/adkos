//! Test mode's proof that this machine computes the base's cryptography
//! right: known answers for each algorithm, then an encrypted, sealed
//! `adkfs` volume in memory, under keys written here, that must give back
//! what was written and never anything else once a bit of it changes. No
//! disk, account or key of the machine is touched. The signatures of the
//! base are not covered: making one takes more stack than a program has, and
//! the loader checks the kernel's with the same code at every boot.
//!
//! Attack: none, runs fixed inputs written here

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::{Aes256, Cost, Xts, argon2id, blake2b_keyed, hmac, sha256, sha384};
use adkos_fs::{BLOCK, Device, Error, Fs, SEAL_KEY};

/// The blocks of the volume in memory.
const BLOCKS: u64 = 1024;
const FILE: &str = "secret";
/// What the file holds; its first bytes must not show in the stored volume.
const TEXT: &[u8] = b"adkos test mode writes this line, and no other, in its volume";

/// How the cryptography did, as the report's `crypto` proof: `failed:`
/// names the first algorithm or property that did not hold.
#[must_use]
pub fn proof() -> String {
    match checks().into_iter().find(|(_, passed)| !passed) {
        Some((name, _)) => format!("failed: {name}"),
        None => String::from(
            "computed: known answers right; a sealed volume in memory never gave altered data",
        ),
    }
}

/// Each algorithm or property with whether it held.
fn checks() -> [(&'static str, bool); 8] {
    let key = counting();
    let block = core::array::from_fn(|index| (index as u8).wrapping_mul(0x11));
    let mut keyed = [0; 32];
    blake2b_keyed(&mut keyed, &key, &[b"abc"]);
    [
        ("AES-256", is(&Aes256::new(&key).encrypt(&block), AES)),
        ("AES-256-XTS", xts_holds()),
        ("SHA-256", is(&sha256(b"abc"), SHA256)),
        ("SHA-384", is(&sha384(b"abc"), SHA384)),
        ("HMAC-SHA-512", is(&hmac(b"key", &[FOX]), HMAC)),
        ("BLAKE2b", is(&keyed, BLAKE2B)),
        ("Argon2id", argon2id_holds()),
        ("sealed volume", volume_holds() == Ok(true)),
    ]
}

/// FIPS-197, appendix C.3.
const AES: &str = "8ea2b7ca516745bfeafc49904b496089";
/// From OpenSSL, over the bytes `0..=255` twice as sector 5: the first
/// block, then the SHA-256 of all of it.
const XTS: [&str; 2] = [
    "f87ca2f29b117c1b024a6ec8e8c5994e",
    "e42dfc0cdfba4b2167b76646959738ed3a9ed53847269fd15a7c578c7ca222cb",
];
/// FIPS 180-4's example, `abc`.
const SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
/// FIPS 180-4's example, `abc`.
const SHA384: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
const FOX: &[u8] = b"The quick brown fox jumps over the lazy dog";
/// From Python's `hmac`, of [`FOX`] under `key`.
const HMAC: &str = "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a";
/// From Python's `hashlib`, 32 bytes of `abc` under the key `0..=31`.
const BLAKE2B: &str = "d63a32d3e44738d7907f964316c241adaba0abfeabc32349677578a15a203f7f";
/// From the reference implementation.
const ARGON2ID: &str = "bf7ad7469cd5eefee7cae06c8166c1fd805dd32295d5f4e7fc3cee83cb41ee82";

fn counting<const N: usize>() -> [u8; N] {
    core::array::from_fn(|index| index as u8)
}

/// Whether `bytes` are those `hex` writes.
fn is(bytes: &[u8], hex: &str) -> bool {
    let written: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    written == hex
}

fn xts_holds() -> bool {
    let xts = Xts::new(&counting());
    let plain = counting::<512>();
    let mut data = plain;
    xts.encrypt(5, &mut data);
    let encrypted = data.get(..16).is_some_and(|first| is(first, XTS[0]));
    let whole = is(&sha256(&data), XTS[1]);
    xts.decrypt(5, &mut data);
    encrypted && whole && data == plain
}

fn argon2id_holds() -> bool {
    let cost = Cost {
        memory_kib: 64,
        passes: 3,
        lanes: 1,
    };
    let mut out = [0; 32];
    argon2id(b"password", b"saltsaltsalt", cost, &mut out).is_ok() && is(&out, ARGON2ID)
}

/// A disk in memory that keeps each block encrypted as `files` does.
struct Memory<'a> {
    blocks: &'a mut [[u8; BLOCK]],
    cipher: &'a Xts,
}

impl Device for Memory<'_> {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let at = usize::try_from(block).unwrap_or(usize::MAX);
        let Some(stored) = self.blocks.get(at) else {
            return false;
        };
        *data = *stored;
        self.cipher.decrypt(block, data);
        true
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let at = usize::try_from(block).unwrap_or(usize::MAX);
        let Some(stored) = self.blocks.get_mut(at) else {
            return false;
        };
        *stored = *data;
        self.cipher.encrypt(block, stored);
        true
    }

    fn flush(&mut self) -> bool {
        true
    }
}

/// Whether a sealed volume in memory gives back the file written to it,
/// stores none of its text in the clear and, with one bit changed in any
/// block it wrote, never gives back another text, and refuses at least one change.
fn volume_holds() -> Result<bool, Error> {
    let cipher = Xts::new(&counting());
    let mut blocks = alloc::vec![[0; BLOCK]; BLOCKS as usize];
    let mut volume = Fs::format_sealed(
        Memory {
            blocks: &mut blocks,
            cipher: &cipher,
        },
        BLOCKS,
        counting(),
        counting::<SEAL_KEY>(),
    )?;
    volume.create_file(FILE, TEXT)?;
    drop(volume);
    let hidden = !blocks
        .iter()
        .any(|block| block.windows(16).any(|part| TEXT.starts_with(part)));
    let whole = read_back(&mut blocks, &cipher)? == TEXT;
    let mut refused = 0_u32;
    for at in 0..blocks.len() {
        if blocks.get(at) == Some(&[0; BLOCK]) {
            continue;
        }
        let mut changed = blocks.clone();
        if let Some(byte) = changed.get_mut(at).and_then(|block| block.first_mut()) {
            *byte ^= 1;
        }
        match read_back(&mut changed, &cipher) {
            Ok(text) if text == TEXT => {}
            Ok(_) => return Ok(false),
            Err(_) => refused = refused.saturating_add(1),
        }
    }
    Ok(hidden && whole && refused > 0)
}

/// The file of the volume in `blocks`, mounted anew.
fn read_back(blocks: &mut [[u8; BLOCK]], cipher: &Xts) -> Result<Vec<u8>, Error> {
    let mut volume = Fs::mount_sealed(Memory { blocks, cipher }, counting::<SEAL_KEY>())?;
    let (file, _, _) = volume.lookup(FILE)?;
    let mut text = [0; 2 * TEXT.len()];
    let read = volume.read(file, 0, &mut text)?;
    Ok(Vec::from(text.get(..read).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_answer_and_the_sealed_volume_hold() {
        let failed: Vec<_> = checks().into_iter().filter(|(_, held)| !held).collect();
        assert_eq!(failed, []);
        assert!(proof().starts_with("computed: "));
        assert!(proof().len() <= adkos_report::MAX_VALUE);
    }
}
