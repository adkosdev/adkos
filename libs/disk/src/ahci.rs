//! ATA `IDENTIFY DEVICE` data (ACS-4, "IDENTIFY DEVICE data"), as an AHCI
//! port's disk returns it: 256 little-endian words.

/// The bytes of `IDENTIFY DEVICE` data.
pub const IDENTIFY: usize = 512;
/// The most sectors words 100 to 103 may give (ACS-4: at most
/// `0000_FFFF_FFFF_FFFFh`), so every sector number fits the 48 bits a command
/// carries.
pub const MAX_SECTORS: u64 = (1 << 48) - 1;
/// The most sectors words 60 and 61 may give (ACS-4: at most `0FFF_FFFFh`).
const MAX_NARROW_SECTORS: u64 = 0x0fff_ffff;
/// The only sector size the driver uses.
const SECTOR_BYTES: u64 = 512;
/// Word 83 bit 10: the disk takes 48-bit addresses.
const WIDE: u16 = 1 << 10;
/// Word 106: bits 15:14 are 01 when the word is valid, and bit 12 says
/// words 117 and 118 give the logical sector size.
const VALID_LAYOUT: u16 = 0x4000;
const SIZED_SECTORS: u16 = 1 << 12;

/// Word `index` of `identify`, 0 past its end.
fn word(identify: &[u8], index: usize) -> u16 {
    identify
        .get(index.saturating_mul(2)..)
        .and_then(<[u8]>::first_chunk)
        .map_or(0, |bytes| u16::from_le_bytes(*bytes))
}

/// The sectors a disk addresses: with 48-bit addresses, words 100 to 103,
/// otherwise words 60 and 61. `None` when the disk reports none, more than
/// ATA allows in those words, or a logical sector size other than 512
/// bytes.
#[must_use]
pub fn sectors(identify: &[u8]) -> Option<u64> {
    let (sectors, most) = if word(identify, 83) & WIDE != 0 {
        let wide = (100..104).rev().fold(0, |total, index| {
            total << 16 | u64::from(word(identify, index))
        });
        (wide, MAX_SECTORS)
    } else {
        let narrow = u64::from(word(identify, 61)) << 16 | u64::from(word(identify, 60));
        (narrow, MAX_NARROW_SECTORS)
    };
    let valid = (1..=most).contains(&sectors);
    (valid && sector_bytes(identify) == SECTOR_BYTES).then_some(sectors)
}

/// The logical sector size in bytes: words 117 and 118 count it in 16-bit
/// words when word 106 says they are set, 512 otherwise.
fn sector_bytes(identify: &[u8]) -> u64 {
    let layout = word(identify, 106);
    if layout & 0xc000 != VALID_LAYOUT || layout & SIZED_SECTORS == 0 {
        return SECTOR_BYTES;
    }
    let words = u64::from(word(identify, 118)) << 16 | u64::from(word(identify, 117));
    words.saturating_mul(2)
}

/// An ATA string in reading order: ATA stores two characters in each
/// little-endian word, the first in the high byte.
#[must_use]
pub fn ata_string<const N: usize>(mut bytes: [u8; N]) -> [u8; N] {
    for pair in bytes.chunks_exact_mut(2) {
        pair.swap(0, 1);
    }
    bytes
}

#[cfg(test)]
mod tests;
