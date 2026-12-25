//! What the firmware and the staging partition give the tests of Secure Boot.

use alloc::vec::Vec;

use crate::block;

/// Each byte of the hash of the driver the firmware ran from a card, which
/// only `db` allows.
pub const CARD_ROM: u8 = 6;

/// Where `sector` starts in the staging partition.
pub fn at(sector: u64) -> usize {
    usize::try_from(sector)
        .unwrap()
        .saturating_mul(block::SECTOR)
}

/// The smallest PE32+ image a certificate table can go into.
pub fn loader() -> Vec<u8> {
    const OPTIONAL: usize = 0x58;
    let mut image = alloc::vec![0; 0x200];
    let mut put = |at: usize, bytes: &[u8]| image[at..][..bytes.len()].copy_from_slice(bytes);
    put(0, b"MZ");
    put(0x3c, &[0x40]);
    put(0x40, b"PE\0\0");
    put(0x46, &[1]);
    put(0x54, &[240]);
    put(OPTIONAL, &[0x0b, 2]);
    put(OPTIONAL + 60, &[0, 2]);
    put(OPTIONAL + 108, &[16]);
    put(OPTIONAL + 240 + 16, &[0x40]);
    put(OPTIONAL + 240 + 20, &[0, 2]);
    image.extend([0x55; 0x40]);
    image
}

/// An event log where the firmware ran a driver from a card and then the
/// image with this `hash`.
pub fn log_of(hash: &[u8; 32]) -> Vec<u8> {
    const DRIVER: [u32; 2] = [2, 0x8000_0004];
    const APPLICATION: [u32; 2] = [4, 0x8000_0003];
    let mut log = alloc::vec![0; 28];
    log.extend([2, 0, 0, 0, 7, 7]);
    let mut path = alloc::vec![0; 24];
    path.extend(16_u64.to_le_bytes());
    path.extend([1, 1, 6, 0, 0, 0, 4, 8, 6, 0, 0, 0, 0x7f, 0xff, 4, 0]);
    for (event, hash, data) in [
        (DRIVER, &[CARD_ROM; 32], &path[..]),
        (APPLICATION, hash, &[]),
    ] {
        for number in event.into_iter().chain([1]) {
            log.extend(number.to_le_bytes());
        }
        log.extend([0x0b, 0]);
        log.extend(hash);
        log.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
        log.extend(data);
    }
    log
}
