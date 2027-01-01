//! Attack: `fuzz ahci_answers`
//!
//! ATA `IDENTIFY DEVICE` data (ACS-4, "IDENTIFY DEVICE data"), as an AHCI
//! port's disk returns it: 256 little-endian words.

use adkos_bytes::Fields;

/// The bytes of `IDENTIFY DEVICE` data.
pub const IDENTIFY: usize = 512;
/// The most sectors words 100 to 103 may give (ACS-4: at most
/// `0000_FFFF_FFFF_FFFFh`), so every sector number fits the 48 bits a command
/// carries.
pub const MAX_SECTORS: u64 = (1 << 48) - 1;
/// The only sector size the driver uses.
const SECTOR_BYTES: u64 = 512;
/// Words 83, 87 and 106: bits 15:14 are 01 when the word is valid.
const VALID: u16 = 0x4000;
const VALIDITY: u16 = 0xc000;
/// Word 83 bit 10: the disk takes 48-bit addresses.
const WIDE: u16 = 1 << 10;
/// Word 106 bit 12: words 117 and 118 give the logical sector size.
const SIZED_SECTORS: u16 = 1 << 12;
/// Word 85 bit 5: the disk writes to a volatile cache first.
const WRITE_CACHE: u16 = 1 << 5;

/// Whether a port's link is up, from its `PxSSTS`: `DET`, bits 3:0, is 3 once
/// a device is there and communication with it is established.
#[must_use]
pub const fn link_up(status: u32) -> bool {
    status & 0xf == 3
}

/// Word `index` of `identify`, 0 past its end.
fn word(identify: &[u8], index: usize) -> u16 {
    Fields::new(identify)
        .u16_le(index.saturating_mul(2))
        .unwrap_or(0)
}

/// The sectors a disk addresses, from words 100 to 103, which ATA keeps as
/// one little-endian 64-bit number. `None` unless a
/// valid word 83 says the disk takes 48-bit addresses, as the driver sends
/// only 48-bit commands; and `None` when the disk reports no sectors, more
/// than ATA allows, or a logical sector size other than 512 bytes.
#[must_use]
pub fn sectors(identify: &[u8]) -> Option<u64> {
    let features = word(identify, 83);
    if features & VALIDITY != VALID || features & WIDE == 0 {
        return None;
    }
    let sectors = Fields::new(identify).u64_le(2 * 100)?;
    let valid = (1..=MAX_SECTORS).contains(&sectors);
    (valid && sector_bytes(identify) == SECTOR_BYTES).then_some(sectors)
}

/// Whether what the disk says is written can still be lost with the power,
/// until its cache is emptied. `None` unless a valid word 87 says that it
/// tells.
#[must_use]
pub fn cached(identify: &[u8]) -> Option<bool> {
    let tells = word(identify, 87) & VALIDITY == VALID;
    tells.then(|| word(identify, 85) & WRITE_CACHE != 0)
}

/// The logical sector size in bytes: words 117 and 118, one little-endian
/// 32-bit number, count it in 16-bit words when word 106 says they are set, 512 otherwise.
fn sector_bytes(identify: &[u8]) -> u64 {
    let layout = word(identify, 106);
    if layout & VALIDITY != VALID || layout & SIZED_SECTORS == 0 {
        return SECTOR_BYTES;
    }
    let words = Fields::new(identify).u32_le(2 * 117).unwrap_or(0);
    u64::from(words).saturating_mul(2)
}

/// An ATA string in reading order: ATA stores two characters in each
/// little-endian word, the first in the high byte.
#[must_use]
pub fn ata_string<const N: usize>(mut bytes: [u8; N]) -> [u8; N] {
    for pair in bytes.as_chunks_mut::<2>().0 {
        pair.swap(0, 1);
    }
    bytes
}

#[cfg(test)]
mod tests;
