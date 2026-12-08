//! The loader the firmware measured, from the TPM event log in the TCG2
//! crypto-agile format (TCG PC Client Platform Firmware Profile, 10.2).

use adkos_bootinfo::{digest_size, event_size};

/// The register the firmware measures every UEFI application into.
const APPLICATION_PCR: u32 = 4;
/// `EV_EFI_BOOT_SERVICES_APPLICATION`.
const APPLICATION: u32 = 0x8000_0003;
/// `TPM_ALG_SHA256`.
const SHA256: u16 = 0x000b;
/// Where an entry's digests start: after its register, type and count.
const DIGESTS_AT: usize = 12;

/// Checks that `loader` is the application the firmware last measured into
/// PCR 4 in `log`, by its Authenticode hash; the error says why not.
pub fn check(log: &[u8], loader: &[u8]) -> Result<(), &'static str> {
    if log.is_empty() || loader.is_empty() {
        return Err("none");
    }
    let measured = last_application(log).ok_or("no event")?;
    let hash = crate::authenticode_sha256(loader).ok_or("not an image")?;
    if hash == measured {
        Ok(())
    } else {
        Err("not the one measured")
    }
}

/// The SHA-256 digest of the last UEFI application the firmware measured
/// into PCR 4 in `log`: the loader that copied the log, since it starts no
/// other. `None` when there is none, it has no SHA-256 digest, or an entry
/// cannot be read.
#[must_use]
pub fn last_application(log: &[u8]) -> Option<[u8; 32]> {
    let mut at = event_size(reader(log, 0), true)?;
    let mut last = None;
    while at < log.len() {
        let size = event_size(reader(log, at), false)?;
        let event = log.get(at..at.checked_add(size)?)?;
        if word(event, 0)? == APPLICATION_PCR && word(event, 4)? == APPLICATION {
            last = Some(sha256_digest(event)?);
        }
        at = at.checked_add(size)?;
    }
    last
}

/// Reads `len` bytes at `offset` from the entry at `start` of `log`.
fn reader<'a>(log: &'a [u8], start: usize) -> impl Fn(usize, usize) -> Option<&'a [u8]> {
    move |offset, len| {
        let from = start.checked_add(offset)?;
        log.get(from..from.checked_add(len)?)
    }
}

/// The SHA-256 digest among those of `event`, a `TCG_PCR_EVENT2` whose
/// size `event_size` already checked.
fn sha256_digest(event: &[u8]) -> Option<[u8; 32]> {
    let count = word(event, 8)?;
    let mut at = DIGESTS_AT;
    for _ in 0..count {
        let id = u16::from_le_bytes(event.get(at..at.checked_add(2)?)?.try_into().ok()?);
        let digest = at.checked_add(2)?;
        let end = digest.checked_add(digest_size(id)?)?;
        if id == SHA256 {
            return event.get(digest..end)?.try_into().ok();
        }
        at = end;
    }
    None
}

/// The little-endian `u32` at `offset` in `bytes`.
fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    let bytes = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}
