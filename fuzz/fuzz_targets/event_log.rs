//! A hostile TPM event log, as the firmware hands it to the loader and the
//! loader copies it for the kernel, and a hostile loader image. Every reader
//! of the log (`last_application`, `option_roms`, `check`, `enrolled_key`
//! and `replay`) and the Authenticode hash of the image must not panic or
//! hang. Beyond that:
//! - `option_roms` lists each digest once;
//! - `check` passes only for an image whose hash is the last application
//!   the log measured;
//! - `enrolled_key` gives a key only when PCR 7, replayed from the log, is
//!   the value the TPM gave, so a log the TPM does not vouch for gives none.
//!
//! The input is a mode byte, the log's length (2 bytes), the log, then,
//! unless the mode's low bit asks for the PCR 7 the log replays to, the 32
//! bytes the TPM gives as PCR 7. The rest is the loader image, and is also
//! split after its first 2 bytes, at the offset they give, for the staged
//! `db` and `KEK`.
#![no_main]

use adkos_secure_boot::authenticode_sha256;
use adkos_secure_boot::measured::{StagedKeys, check, enrolled_key, last_application, option_roms};
use adkos_secure_boot::replay::replay;
use libfuzzer_sys::fuzz_target;

/// Splits `len` bytes off the front of `data`, or all it has.
fn take<'a>(data: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (front, rest) = data.split_at(len.min(data.len()));
    *data = rest;
    front
}

fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let mode = take(&mut data, 1).first().copied().unwrap_or(0);
    let length = take(&mut data, 2);
    let length = usize::from(u16::from_le_bytes([
        length.first().copied().unwrap_or(0),
        length.get(1).copied().unwrap_or(0),
    ]));
    let log = take(&mut data, length);
    let replayed = replay(log);
    let pcr7 = match (&replayed, mode & 1) {
        (Some(replayed), 1) => replayed.pcrs[7],
        _ => take(&mut data, 32).try_into().unwrap_or([0; 32]),
    };
    let image = data;
    let (split, keys) = match image {
        [low, high, keys @ ..] => (usize::from(u16::from_le_bytes([*low, *high])), keys),
        _ => (0, image),
    };
    let (database, exchange_key) = keys.split_at(split.min(keys.len()));

    let roms = option_roms(log);
    for (index, rom) in roms.iter().enumerate() {
        assert!(!roms[..index].contains(rom), "a ROM listed twice");
    }
    let hash = authenticode_sha256(image);
    if check(log, image).is_ok() {
        assert_eq!(hash, last_application(log));
        assert!(hash.is_some());
    }
    let staged = StagedKeys {
        database,
        exchange_key,
    };
    if enrolled_key(log, &pcr7, &staged).is_some()
        && let Some(replayed) = &replayed
    {
        assert_eq!(
            replayed.pcrs[7], pcr7,
            "a key from a log the TPM does not vouch for"
        );
    }
});
