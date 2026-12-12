//! A hostile TPM event log, as the loader copies it from firmware: anyone
//! who can write the disk or run code before the loader can change it. The
//! fuzzer's bytes go to every reader of the log, with the `db`, `KEK` and
//! loader they are checked against. The readers must not panic, a loader
//! passes only once the log names a last application, option ROMs are each
//! listed once, and a key is taken from the log only under the exact PCR 7
//! the TPM holds.
#![no_main]

use adkos_secure_boot::{measured, replay};
use libfuzzer_sys::fuzz_target;

/// The fuzzer's input: the PCR 7 the TPM holds, the staged `db` and `KEK`,
/// a loader image, then the log.
struct Input<'a> {
    pcr7: [u8; 32],
    database: &'a [u8],
    exchange_key: &'a [u8],
    loader: &'a [u8],
    log: &'a [u8],
}

/// Splits `bytes`: a choice byte, three little-endian `u16` lengths, a
/// PCR 7, the three fields the lengths give, then the log. When the low bit
/// of the choice is set, PCR 7 is the value the log replays to, so the
/// fuzzer reaches the checks that follow the PCR 7 match.
fn input(bytes: &[u8]) -> Option<Input<'_>> {
    let (&choice, rest) = bytes.split_first()?;
    let (lengths, rest) = rest.split_at_checked(6)?;
    let (pcr7, rest) = rest.split_at_checked(32)?;
    let length = |at: usize| usize::from(u16::from_le_bytes([lengths[at], lengths[at + 1]]));
    let (database, rest) = rest.split_at_checked(length(0))?;
    let (exchange_key, rest) = rest.split_at_checked(length(2))?;
    let (loader, log) = rest.split_at_checked(length(4))?;
    let pcr7 = match replay::replay(log) {
        Some(replayed) if choice & 1 == 1 => replayed.pcrs[7],
        _ => pcr7.try_into().ok()?,
    };
    Some(Input {
        pcr7,
        database,
        exchange_key,
        loader,
        log,
    })
}

fuzz_target!(|bytes: &[u8]| {
    let Some(input) = input(bytes) else {
        return;
    };
    let log = input.log;

    if measured::check(log, input.loader).is_ok() {
        assert!(measured::last_application(log).is_some());
    }

    let roms = measured::option_roms(log);
    for (at, rom) in roms.iter().enumerate() {
        assert!(!roms[..at].contains(rom), "option ROM listed twice");
    }

    let staged = measured::StagedKeys {
        database: input.database,
        exchange_key: input.exchange_key,
    };
    if measured::enrolled_key(log, &input.pcr7, &staged).is_some() {
        for bit in 0..256 {
            let mut other = input.pcr7;
            other[bit / 8] ^= 1 << (bit % 8);
            assert!(
                measured::enrolled_key(log, &other, &staged).is_none(),
                "a key taken under a PCR 7 the TPM does not hold"
            );
        }
        assert!(measured::enrolled_key(log, &input.pcr7[..31], &staged).is_none());
    }

    if let Some(replayed) = replay::replay(log) {
        assert!(replayed.differing(&replayed.pcrs).is_empty());
    }
});
