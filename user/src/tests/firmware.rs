//! What the firmware and the staging partition give the tests of Secure Boot.

use alloc::vec::Vec;

use adkos_secure_boot::Variable;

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

/// The PCR of an event and its type.
type Event = [u32; 2];

/// An event log where the firmware ran a driver from a card and then the
/// image with this `hash`.
pub fn log_of(hash: &[u8; 32]) -> Vec<u8> {
    const DRIVER: Event = [2, 0x8000_0004];
    const APPLICATION: Event = [4, 0x8000_0003];
    let mut path = alloc::vec![0; 24];
    path.extend(16_u64.to_le_bytes());
    path.extend([1, 1, 6, 0, 0, 0, 4, 8, 6, 0, 0, 0, 0x7f, 0xff, 4, 0]);
    log([
        (DRIVER, [CARD_ROM; 32], path),
        (APPLICATION, *hash, Vec::new()),
    ])
}

/// What the firmware measures into PCR 7 with Secure Boot on: each variable,
/// with `keys` in all of its lists, and the separator.
pub fn secure_boot_variables(keys: &[u8]) -> Vec<Vec<u8>> {
    let (platform_key, global) = Variable::PlatformKey.name_and_vendor();
    let variable = |name: &str, vendor: [u8; 16], value: &[u8]| {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let lengths = [name.len() / 2, value.len()];
        let lengths = lengths.map(|length| u64::try_from(length).unwrap().to_le_bytes());
        [&vendor, &lengths.concat()[..], &name, value].concat()
    };
    let lists = [Variable::KeyExchangeKey, Variable::Database].map(|list| {
        let (name, vendor) = list.name_and_vendor();
        variable(name, vendor, keys)
    });
    let state = [
        variable("SecureBoot", global, &[1]),
        variable(platform_key, global, keys),
    ];
    let separator = alloc::vec![0; 4];
    state.into_iter().chain(lists).chain([separator]).collect()
}

/// The event log of what [`secure_boot_variables`] gives.
pub fn log_of_variables(measured: &[Vec<u8>]) -> Vec<u8> {
    const VARIABLE: Event = [7, 0x8000_0001];
    const SEPARATOR: Event = [7, 4];
    log(measured.iter().map(|data| {
        let event = if data.len() == 4 { SEPARATOR } else { VARIABLE };
        (event, adkos_crypto::sha256(data), data.clone())
    }))
}

/// A crypto-agile event log of `events`, each with its SHA-256 digest and
/// its data.
fn log(events: impl IntoIterator<Item = (Event, [u8; 32], Vec<u8>)>) -> Vec<u8> {
    let mut log = alloc::vec![0; 28];
    log.extend([2, 0, 0, 0, 7, 7]);
    for (event, hash, data) in events {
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
