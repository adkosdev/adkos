//! What a hostile SATA disk answers the `ahci` driver's `IDENTIFY DEVICE`:
//! reading it must not panic, and a disk is taken only with 1 to 2^48
//! sectors, all a 48-bit command can address, and 512-byte logical sectors,
//! whatever words 60, 61, 83, 100 to 103, 106, 117 and 118 say.
#![no_main]

use adkos_disk::ahci::{MAX_SECTORS, ata_string, sectors};
use libfuzzer_sys::fuzz_target;

/// Word `index`, 0 past the end, as the reader takes it.
fn word(data: &[u8], index: usize) -> u64 {
    data.get(2 * index..2 * index + 2).map_or(0, |bytes| {
        u64::from(u16::from_le_bytes([bytes[0], bytes[1]]))
    })
}

fuzz_target!(|data: &[u8]| {
    if let Some(sectors) = sectors(data) {
        assert!((1..=MAX_SECTORS).contains(&sectors));
        let layout = word(data, 106);
        if layout & 0xc000 == 0x4000 && layout & 1 << 12 != 0 {
            assert_eq!(word(data, 118) << 16 | word(data, 117), 256);
        }
    }
    if let Some(bytes) = data.first_chunk::<40>() {
        let swapped = ata_string(*bytes);
        assert_eq!(ata_string(swapped), *bytes);
    }
});
