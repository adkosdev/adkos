//! Coverage: at least 687 code edges
//!
//! A hostile TPM event log, as the loader copies it from firmware: anyone
//! who can write the disk or run code before the loader can change it. The
//! fuzzer's bytes go to every reader of the log, with the `db`, `KEK` and
//! loader they are checked against. The readers must not panic, a loader
//! passes only when its own hash is the one measured, option ROMs are each
//! listed once, a key taken from the log is refused under any PCR 7 one bit
//! away or any other staged `db` or `KEK`, and a replay tells every changed
//! PCR apart.
#![no_main]

use adkos_secure_boot::replay::{BOOT_PCRS, Replay};
use adkos_secure_boot::{authenticode_sha256, measured, replay};
use libfuzzer_sys::fuzz_target;

/// The fuzzer's input: the PCR 7 the TPM holds, the staged `db` and `KEK`,
/// a loader image, then the log and what it replays to.
struct Input<'a> {
    pcr7: [u8; 32],
    database: &'a [u8],
    exchange_key: &'a [u8],
    loader: &'a [u8],
    log: &'a [u8],
    replayed: Option<Replay>,
}

/// Splits `bytes`: a choice byte, three little-endian `u16` lengths, a
/// PCR 7, the three fields the lengths give, then the log. When the low bit
/// of the choice is set, PCR 7 is the value the log replays to, so the
/// fuzzer reaches the checks that follow the PCR 7 match.
fn input(bytes: &[u8]) -> Option<Input<'_>> {
    let (&choice, rest) = bytes.split_first()?;
    let (database_len, rest) = length(rest)?;
    let (exchange_key_len, rest) = length(rest)?;
    let (loader_len, rest) = length(rest)?;
    let (pcr7, rest) = rest.split_first_chunk::<32>()?;
    let (database, rest) = rest.split_at_checked(database_len)?;
    let (exchange_key, rest) = rest.split_at_checked(exchange_key_len)?;
    let (loader, log) = rest.split_at_checked(loader_len)?;
    let replayed = replay::replay(log);
    let pcr7 = match &replayed {
        Some(replayed) if choice & 1 == 1 => replayed.pcrs[7],
        _ => *pcr7,
    };
    Some(Input {
        pcr7,
        database,
        exchange_key,
        loader,
        log,
        replayed,
    })
}

/// The little-endian `u16` length that starts `bytes`, and what follows.
fn length(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    Some((usize::from(u16::from_le_bytes(*length)), rest))
}

/// A loader passes only when its Authenticode hash is the last
/// application the log measured.
fn check_loader(input: &Input<'_>) {
    if measured::check(input.log, input.loader).is_ok() {
        assert_eq!(
            measured::last_application(input.log),
            authenticode_sha256(input.loader)
        );
    }
}

fn check_option_roms(log: &[u8]) {
    let roms = measured::option_roms(log);
    for (at, rom) in roms.iter().enumerate() {
        assert!(!roms[..at].contains(rom), "option ROM listed twice");
    }
}

/// A key the log gives is tied to the exact PCR 7 and the exact staged
/// `db` and `KEK`.
fn check_enrolled_key(input: &Input<'_>) {
    let staged = measured::StagedKeys {
        database: input.database,
        exchange_key: input.exchange_key,
    };
    if measured::enrolled_key(input.log, &input.pcr7, &staged).is_none() {
        return;
    }
    for bit in 0..256 {
        let mut other = input.pcr7;
        other[bit / 8] ^= 1 << (bit % 8);
        assert!(
            measured::enrolled_key(input.log, &other, &staged).is_none(),
            "a key taken under a PCR 7 the TPM does not hold"
        );
    }
    assert!(measured::enrolled_key(input.log, &input.pcr7[..31], &staged).is_none());
    let longer_database = [input.database, &[0]].concat();
    let longer_exchange_key = [input.exchange_key, &[0]].concat();
    for staged in [
        measured::StagedKeys {
            database: &longer_database,
            ..staged
        },
        measured::StagedKeys {
            exchange_key: &longer_exchange_key,
            ..staged
        },
    ] {
        assert!(
            measured::enrolled_key(input.log, &input.pcr7, &staged).is_none(),
            "a key taken under keys enrolment did not stage"
        );
    }
}

/// A replay names exactly the one PCR whose value read back differs.
fn check_replay(replayed: &Replay) {
    assert!(replayed.differing(&replayed.pcrs).is_empty());
    for pcr in 0..BOOT_PCRS {
        let mut read = replayed.pcrs;
        read[pcr][0] ^= 1;
        assert_eq!(replayed.differing(&read), [pcr]);
    }
}

fuzz_target!(|bytes: &[u8]| {
    let Some(input) = input(bytes) else {
        return;
    };
    check_loader(&input);
    check_option_roms(input.log);
    check_enrolled_key(&input);
    if let Some(replayed) = &input.replayed {
        check_replay(replayed);
    }
});
