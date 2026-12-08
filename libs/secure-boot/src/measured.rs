//! The loader the firmware measured, from the TPM event log in the TCG2
//! crypto-agile format (TCG PC Client Platform Firmware Profile, 10.2).

use alloc::vec::Vec;

use adkos_bootinfo::{digest_size, event_size};

/// The register the firmware measures every UEFI application into.
const APPLICATION_PCR: u32 = 4;
/// `EV_EFI_BOOT_SERVICES_APPLICATION`.
const APPLICATION: u32 = 0x8000_0003;
/// The register the firmware measures option ROMs into.
const OPTION_ROM_PCR: u32 = 2;
/// `EV_EFI_BOOT_SERVICES_DRIVER` and `EV_EFI_RUNTIME_SERVICES_DRIVER`.
const DRIVERS: [u32; 2] = [0x8000_0004, 0x8000_0005];
/// Where a `UEFI_IMAGE_LOAD_EVENT` gives the length of its device path,
/// after the image's address, length and link address, and where the path
/// starts.
const PATH_LENGTH_AT: usize = 24;
const PATH_AT: usize = 32;
/// Device path nodes, by type and subtype: a PCI device, a relative offset
/// range (an image inside a card's ROM), a file path, and the end.
const PCI_NODE: [u8; 2] = [1, 1];
const ROM_OFFSET_NODE: [u8; 2] = [4, 8];
const FILE_PATH_NODE: [u8; 2] = [4, 4];
const END_NODE: [u8; 2] = [0x7f, 0xff];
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
    let mut last = None;
    each_event(log, |event| {
        if (event.pcr, event.kind) == (APPLICATION_PCR, APPLICATION) {
            last = Some(event.sha256);
        }
    })?;
    last.flatten()
}

/// The SHA-256 digests, each once, of the drivers the firmware loaded from
/// a PCI card's ROM and measured into PCR 2 in `log`: the option ROMs of
/// cards such as a graphics card, which `db` must hold for them to run. A
/// driver loaded from a file is left out, so it never gets into `db`.
/// Empty when an entry cannot be read.
#[must_use]
pub fn option_roms(log: &[u8]) -> Vec<[u8; 32]> {
    let mut roms = Vec::new();
    let read = each_event(log, |event| {
        let driver = event.pcr == OPTION_ROM_PCR && DRIVERS.contains(&event.kind);
        if let (true, Some(digest)) = (driver && from_option_rom(event.data), event.sha256)
            && !roms.contains(&digest)
        {
            roms.push(digest);
        }
    });
    if read.is_none() {
        roms.clear();
    }
    roms
}

/// What a `TCG_PCR_EVENT2` says, as far as this module reads it.
struct Event<'a> {
    pcr: u32,
    kind: u32,
    sha256: Option<[u8; 32]>,
    data: &'a [u8],
}

/// Calls `found` with each `TCG_PCR_EVENT2` in `log`; `None` when an entry
/// cannot be read.
fn each_event(log: &[u8], mut found: impl FnMut(Event<'_>)) -> Option<()> {
    let mut at = event_size(reader(log, 0), true)?;
    while at < log.len() {
        let size = event_size(reader(log, at), false)?;
        let event = log.get(at..at.checked_add(size)?)?;
        let (sha256, data) = digest_and_data(event)?;
        found(Event {
            pcr: word(event, 0)?,
            kind: word(event, 4)?,
            sha256,
            data,
        });
        at = at.checked_add(size)?;
    }
    Some(())
}

/// Reads `len` bytes at `offset` from the entry at `start` of `log`.
fn reader<'a>(log: &'a [u8], start: usize) -> impl Fn(usize, usize) -> Option<&'a [u8]> {
    move |offset, len| {
        let from = start.checked_add(offset)?;
        log.get(from..from.checked_add(len)?)
    }
}

/// The SHA-256 digest among those of `event`, a `TCG_PCR_EVENT2` whose
/// size `event_size` already checked, and its event data.
fn digest_and_data(event: &[u8]) -> Option<(Option<[u8; 32]>, &[u8])> {
    let mut sha256 = None;
    let mut at = DIGESTS_AT;
    for _ in 0..word(event, 8)? {
        let id = u16::from_le_bytes(event.get(at..at.checked_add(2)?)?.try_into().ok()?);
        let digest = at.checked_add(2)?;
        let end = digest.checked_add(digest_size(id)?)?;
        if id == SHA256 {
            sha256 = event.get(digest..end)?.try_into().ok();
        }
        at = end;
    }
    let len = usize::try_from(word(event, at)?).ok()?;
    let start = at.checked_add(4)?;
    Some((sha256, event.get(start..start.checked_add(len)?)?))
}

/// Whether `data`, a `UEFI_IMAGE_LOAD_EVENT`, loaded its image from a PCI
/// card's ROM: its device path has a PCI node and a relative offset range,
/// as firmware gives an option ROM's image, and no file path.
fn from_option_rom(data: &[u8]) -> bool {
    let Some(path) = device_path(data) else {
        return false;
    };
    let mut nodes = (false, false);
    let mut at = 0usize;
    while let Some(&[kind, subtype, low, high]) = path.get(at..at.saturating_add(4)) {
        let len = usize::from(u16::from_le_bytes([low, high]));
        match [kind, subtype] {
            END_NODE => return nodes == (true, true),
            PCI_NODE => nodes.0 = true,
            ROM_OFFSET_NODE => nodes.1 = true,
            FILE_PATH_NODE => return false,
            _ => {}
        }
        if len < 4 {
            return false;
        }
        at = at.saturating_add(len);
    }
    false
}

/// The device path in `data`, a `UEFI_IMAGE_LOAD_EVENT`.
fn device_path(data: &[u8]) -> Option<&[u8]> {
    let len = data.get(PATH_LENGTH_AT..PATH_AT)?;
    let len = usize::try_from(u64::from_le_bytes(len.try_into().ok()?)).ok()?;
    data.get(PATH_AT..PATH_AT.checked_add(len)?)
}

/// The little-endian `u32` at `offset` in `bytes`.
fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    let bytes = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}
