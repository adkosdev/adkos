//! The fields of the ATA `IDENTIFY DEVICE` data a disk returns (ACS-3),
//! read through `word`, which answers word `index` of the 256, or 0 past
//! them.

/// Bits 15:14 of words 83 and 106 at `01`: the word is valid.
const VALIDITY: u16 = 0xc000;
const VALID: u16 = 0x4000;
/// Word 83 bit 10: the 48-bit Address feature set is supported.
const ADDRESS_48: u16 = 1 << 10;
/// Word 106 bit 12: the logical sector is longer than 256 words, and words
/// 117 and 118 give its size.
const LONG_SECTOR: u16 = 1 << 12;
/// The logical sector of a disk that does not give its size.
const DEFAULT_SECTOR: u64 = 512;
/// The most sectors words 100 to 103 may give, all that 48-bit addresses
/// reach.
pub const MAX_SECTORS: u64 = 0xffff_ffff_ffff;

/// The disk's addressable logical sectors, words 100 to 103; `None` unless
/// word 83 says it supports the 48-bit addresses every command of the
/// driver uses, or when the count is 0 or past what 48 bits reach.
#[must_use]
pub fn sectors(word: impl Fn(usize) -> u16) -> Option<u64> {
    let support = word(83);
    if support & VALIDITY != VALID || support & ADDRESS_48 == 0 {
        return None;
    }
    let sectors = (100..104)
        .rev()
        .fold(0, |total, index| total << 16 | u64::from(word(index)));
    (1..=MAX_SECTORS).contains(&sectors).then_some(sectors)
}

/// The bytes of a logical sector: words 117 and 118, a count of 16-bit
/// words, when word 106 says they are set, else 512.
#[must_use]
pub fn sector_bytes(word: impl Fn(usize) -> u16) -> u64 {
    let layout = word(106);
    if layout & VALIDITY != VALID || layout & LONG_SECTOR == 0 {
        return DEFAULT_SECTOR;
    }
    u64::from(word(118)) << 17 | u64::from(word(117)) << 1
}
