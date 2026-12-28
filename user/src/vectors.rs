//! Test mode's proof that this machine computes the cryptography of a
//! disk's data and keys right: the known answers of the algorithms it uses,
//! then an encrypted, sealed `adkfs` volume in memory, under keys written
//! here, that must not open under another superblock key, give back what was written and
//! never anything else once a block of it changes. No disk, account or key
//! of the machine is touched. The signatures and the algorithms only the TPM
//! needs are not covered.
//!
//! Crypto: wraps adkos-crypto
//!
//! Attack: `fuzz fs_v7_files`

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::{Aes256, Cost, Secret, Xts, argon2id, blake2b_keyed, hmac, sha256, sha384};
use adkos_fs::v7::KEY;
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::{Error, Identity, New, Volume};

/// The blocks of the volume in memory.
const BLOCKS: u64 = 1024;
const FILE: &str = "secret";
/// What the file holds before [`TEXT`].
const OLD: &[u8] = b"an older line of the same file, which must not come back";
/// What the file holds; its first bytes must not show in the stored volume.
const TEXT: &[u8] = b"adkos test mode writes this line, and no other, in its volume";

/// How the cryptography did, as the report's `crypto` proof: `failed:`
/// names the first algorithm or property that did not hold.
#[must_use]
pub fn proof() -> String {
    let volume = volume_holds() == Ok(true);
    let checks = known_answers()
        .into_iter()
        .chain([("sealed volume", volume)]);
    match checks.into_iter().find(|(_, held)| !held) {
        Some((name, _)) => format!("failed: {name}"),
        None => String::from(
            "computed: known answers right; a sealed volume in memory never gave altered data",
        ),
    }
}

/// Each algorithm with whether it gave its known answer.
fn known_answers() -> [(&'static str, bool); 7] {
    let key = counting();
    let block = counting::<16>().map(|byte| byte.wrapping_mul(0x11));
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
    ]
}

/// FIPS-197, appendix C.3.
const AES: &str = "8ea2b7ca516745bfeafc49904b496089";
/// From OpenSSL, over the bytes `0..=255` twice as sector 5: the first
/// block.
const XTS_FIRST: &str = "f87ca2f29b117c1b024a6ec8e8c5994e";
/// The SHA-256 of all of it.
const XTS_WHOLE: &str = "e42dfc0cdfba4b2167b76646959738ed3a9ed53847269fd15a7c578c7ca222cb";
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

/// The bytes 0, 1, 2 and so on, starting again after 255.
fn counting<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    for (byte, value) in bytes.iter_mut().zip((0..=u8::MAX).cycle()) {
        *byte = value;
    }
    bytes
}

/// Whether `bytes` are those `hex` writes.
fn is(bytes: &[u8], hex: &str) -> bool {
    let pairs = hex.as_bytes().as_chunks::<2>().0;
    bytes.len() == pairs.len()
        && bytes
            .iter()
            .zip(pairs)
            .all(|(byte, pair)| format!("{byte:02x}").as_bytes() == pair)
}

fn xts_holds() -> bool {
    let xts = Xts::new(&counting());
    let plain = counting::<512>();
    let mut data = plain;
    xts.encrypt(5, &mut data);
    let encrypted = data.get(..16).is_some_and(|first| is(first, XTS_FIRST));
    let whole = is(&sha256(&data), XTS_WHOLE);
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

/// The keys and the identity of the volume, which opens under one `superblock`
/// key only.
fn described(superblock: [u8; KEY]) -> (Keys, Identity) {
    let keys = Keys {
        data: Xts::new(&counting()),
        tag: Secret::new([2; KEY]),
        superblock: Secret::new(superblock),
        digest: Secret::new([3; KEY]),
        log: Secret::new([4; KEY]),
    };
    let identity = Identity {
        suite: 1,
        volume: counting(),
        available: BLOCKS,
    };
    (keys, identity)
}

/// Whether a volume in memory gives back the file written to it, stores none
/// of its first bytes in the clear, does not open under another superblock key
/// and, with a bit changed in any one block it wrote or that block as it was
/// before the last write, never gives back another text and refuses at
/// least one change of each kind.
fn volume_holds() -> Result<bool, Error> {
    let mut disk = Memory::new(BLOCKS);
    let new = New {
        name_key: counting(),
        epoch: 0,
        header_generation: 1,
        created: 0,
    };
    let (keys, identity) = described(counting());
    let mut files = Files::mount(Volume::create(&mut disk, keys, identity, &new)?)?;
    files.create_with(FILE, OLD, 0)?;
    drop(files);
    let before = disk.clone();
    let mut files = mounted(&mut disk, counting())?;
    let (file, _) = files.lookup(FILE)?;
    files.replace(file, TEXT, 0)?;
    drop(files);
    let hidden = !disk
        .blocks
        .values()
        .any(|block| block.windows(16).any(|part| TEXT.starts_with(part)));
    let whole = read_back(&mut disk)? == TEXT;
    let locked = mounted(&mut disk, [1; KEY]).is_err();
    let (mut flips, mut replays) = (0_u32, 0_u32);
    let mut altered = disk.clone();
    for (at, now) in &disk.blocks {
        let mut flipped = now.clone();
        if let Some(byte) = flipped.first_mut() {
            *byte ^= 1;
        }
        let old = before.blocks.get(at);
        for (other, refused) in [(Some(&flipped), &mut flips), (old, &mut replays)] {
            let Some(other) = other.filter(|other| *other != now) else {
                continue;
            };
            altered.blocks.insert(*at, other.clone());
            match read_back(&mut altered) {
                Ok(text) if text == TEXT => {}
                Ok(_) => return Ok(false),
                Err(_) => *refused = refused.saturating_add(1),
            }
            altered.blocks.clone_from(&disk.blocks);
        }
    }
    Ok(hidden && whole && locked && flips > 0 && replays > 0)
}

/// The files of the volume in `disk`, opened with the key `superblock`.
fn mounted(disk: &mut Memory, superblock: [u8; KEY]) -> Result<Files<&mut Memory>, Error> {
    let (keys, identity) = described(superblock);
    Files::mount(Volume::mount(disk, keys, identity)?)
}

/// The file of the volume in `disk`, mounted anew.
fn read_back(disk: &mut Memory) -> Result<Vec<u8>, Error> {
    let mut files = mounted(disk, counting())?;
    let (file, _) = files.lookup(FILE)?;
    let mut text = [0; 2 * TEXT.len()];
    let read = files.read(file, 0, &mut text)?;
    Ok(Vec::from(text.get(..read).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "Argon2id and a sealed volume take too long")]
    fn every_known_answer_and_the_sealed_volume_hold() {
        let failed: Vec<_> = known_answers()
            .into_iter()
            .filter(|(_, held)| !held)
            .collect();
        assert_eq!(failed, []);
        let proof = proof();
        assert!(proof.starts_with("computed: "), "{proof}");
        assert!(proof.len() <= adkos_report::MAX_VALUE);
    }

    #[test]
    fn a_wrong_answer_is_not_taken_for_a_known_one() {
        assert!(is(&[0x0a, 0xff], "0aff"));
        assert!(!is(&[0x0a, 0xfe], "0aff"));
        assert!(!is(&[0x0a], "0aff") && !is(&[0x0a, 0xff], "0a"));
    }
}
