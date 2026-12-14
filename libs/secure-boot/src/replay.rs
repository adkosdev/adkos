//! The values PCRs 0 to 7 end with when every SHA-256 digest of the TPM
//! event log is extended into them in turn, so a report can say whether the
//! log the firmware handed over accounts for what the TPM holds.
//!
//! Attack: pending LF-11, mutants over the crate, every survivor killed

use alloc::vec::Vec;

use adkos_crypto::sha256;

use crate::measured::{Event, NO_ACTION, each_event};

/// How many PCRs the firmware measures the boot into, from 0.
pub const BOOT_PCRS: usize = 8;
/// The register the firmware measures `ExitBootServices` into.
const EXIT_PCR: usize = 5;
/// The `EV_EFI_ACTION` strings the firmware measures into PCR 5 when the
/// loader calls `ExitBootServices`, after the loader copied the log (TCG
/// PC Client Platform Firmware Profile, 10.4.4).
const EXIT_ACTIONS: [&[u8]; 2] = [
    b"Exit Boot Services Invocation",
    b"Exit Boot Services Returned with Success",
];
/// The signature of the `EV_NO_ACTION` entry that gives the locality the
/// TPM was started from, which PCR 0 starts with in its last byte.
const STARTUP_LOCALITY: &[u8; 16] = b"StartupLocality\0";

/// What replaying an event log gives.
#[derive(Debug, PartialEq, Eq)]
pub struct Replay {
    /// The entries that extend a register, of every PCR.
    pub events: usize,
    /// The value each of PCRs 0 to 7 ends with.
    pub pcrs: [[u8; 32]; BOOT_PCRS],
}

/// Replays `log`, a TCG2 crypto-agile event log; `None` when an entry
/// cannot be read or one of PCRs 0 to 7 has an entry without a SHA-256
/// digest.
#[must_use]
pub fn replay(log: &[u8]) -> Option<Replay> {
    let mut replay = Replay {
        events: 0,
        pcrs: [[0; 32]; BOOT_PCRS],
    };
    let mut complete = true;
    each_event(log, |event| complete &= replay.add(&event))?;
    complete.then_some(replay)
}

impl Replay {
    /// Adds `event`; false when it extends one of PCRs 0 to 7 without a
    /// SHA-256 digest.
    fn add(&mut self, event: &Event<'_>) -> bool {
        let pcr = usize::try_from(event.pcr)
            .ok()
            .and_then(|pcr| self.pcrs.get_mut(pcr));
        if event.kind == NO_ACTION {
            if let (Some(pcr), Some(locality)) = (pcr, startup_locality(event)) {
                *pcr = core::array::from_fn(|at| if at == 31 { locality } else { 0 });
            }
            return true;
        }
        self.events = self.events.saturating_add(1);
        match (pcr, event.sha256) {
            (Some(pcr), Some(digest)) => *pcr = extended(pcr, &digest),
            (Some(_), None) => return false,
            (None, _) => {}
        }
        true
    }

    /// The PCRs among 0 to 7 whose value in `read` differs from the
    /// replay. PCR 5 also matches once the `ExitBootServices` actions are
    /// extended after the log, as the firmware does after handing it over.
    #[must_use]
    pub fn differing(&self, read: &[[u8; 32]; BOOT_PCRS]) -> Vec<usize> {
        (0..BOOT_PCRS)
            .zip(self.pcrs.iter().zip(read))
            .filter(|(pcr, (replayed, read))| {
                replayed != read && !(*pcr == EXIT_PCR && exited(replayed) == **read)
            })
            .map(|(pcr, _)| pcr)
            .collect()
    }
}

/// The locality an `EV_NO_ACTION` entry for PCR 0 gives, when it is a
/// `StartupLocality` one.
fn startup_locality(event: &Event<'_>) -> Option<u8> {
    match event.data.strip_prefix(STARTUP_LOCALITY)? {
        &[locality] if event.pcr == 0 => Some(locality),
        _ => None,
    }
}

fn extended(value: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    sha256(&[&value[..], &digest[..]].concat())
}

/// `value` after the [`EXIT_ACTIONS`] are extended into it.
fn exited(value: &[u8; 32]) -> [u8; 32] {
    EXIT_ACTIONS
        .iter()
        .fold(*value, |value, action| extended(&value, &sha256(action)))
}
