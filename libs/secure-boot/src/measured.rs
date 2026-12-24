//! The loader the firmware measured, and the Secure Boot key it enforces,
//! from the TPM event log in the TCG2 crypto-agile format (TCG PC Client
//! Platform Firmware Profile, 10.2).
//!
//! Attack: `mutants libs/secure-boot/src/*.rs`

use alloc::vec::Vec;

use adkos_bootinfo::{digest_size, event_size};
use adkos_crypto::sha256;

use crate::variable::{GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE, listed_certificate};
use crate::{SecureBootKey, Variable};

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
/// The register the firmware measures the Secure Boot state into.
const SECURE_BOOT_PCR: u32 = 7;
/// `EV_NO_ACTION`: an entry that extends no register.
pub(crate) const NO_ACTION: u32 = 3;
/// `EV_EFI_VARIABLE_DRIVER_CONFIG`: a variable of the Secure Boot state.
const VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
/// The vendors of the variables firmware measures before the separator.
const VARIABLE_VENDORS: [[u8; 16]; 2] = [GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE];
/// The data of `EV_SEPARATOR`, which ends the Secure Boot configuration
/// in PCR 7: the measurements that follow name only where an image's
/// certificate came from (TCG PC Client Platform Firmware Profile, PCR 7).
const SEPARATOR_DATA: [u8; 4] = [0; 4];
/// Where a `UEFI_VARIABLE_DATA` gives the length of the variable's name,
/// in UTF-16 units, and of its value, after the vendor GUID, and where the
/// name starts.
const NAME_LENGTH_AT: usize = 16;
const VALUE_LENGTH_AT: usize = 24;
const NAME_AT: usize = 32;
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

/// The values of `db` and `KEK` that `users` staged for enrolment, each
/// what the staged authenticated write sets.
#[derive(Debug, Clone, Copy)]
pub struct StagedKeys<'a> {
    pub database: &'a [u8],
    pub exchange_key: &'a [u8],
}

impl StagedKeys<'_> {
    /// The key whose certificate `KEK` lists alone, as enrolment stages it.
    #[must_use]
    pub fn key(&self) -> Option<SecureBootKey> {
        SecureBootKey::from_certificate(listed_certificate(self.exchange_key)?)
    }
}

/// Why [`enrolled_key`] gives no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotEnrolled {
    /// The log does not show a boot with Secure Boot on that the TPM vouches
    /// for, so nothing is known of its keys.
    Unproven,
    /// The firmware measured Secure Boot on under other keys.
    OtherKeys,
}

/// The key whose certificate is `PK`, when `log` shows the firmware
/// measured Secure Boot on under exactly the keys enrolment set: `PK` and
/// `KEK` each the signature list that holds that certificate alone, `KEK`
/// and `db` the values `staged` holds. `dbx` is not read: with `db` ours,
/// it can only refuse more.
///
/// The log is only the loader's copy, so it counts only as far as the TPM
/// vouches for it: its PCR 7 entries, extended in order from zero in the
/// SHA-256 bank, must give `pcr7`, the TPM's SHA-256 PCR 7, and each of
/// them must hold the data its digest covers, whatever type it claims, as
/// the type is not measured. Then every variable the firmware measured is
/// read whatever its type, so a program the firmware ran later can add
/// entries but never hide one: `SecureBoot`, `PK`, `KEK` and `db` must each
/// be measured once before the separator, and only `db`, which names where
/// an image's certificate came from, may follow it. Before the separator,
/// an entry that claims to be a variable, by its type or by the vendor its
/// data starts with, must parse as one, so a layout this module does not
/// read refuses rather than hides.
///
/// # Errors
///
/// [`NotEnrolled`] says whether the keys are others or unknown.
pub fn enrolled_key(
    log: &[u8],
    pcr7: &[u8],
    staged: &StagedKeys<'_>,
) -> Result<SecureBootKey, NotEnrolled> {
    let state = secure_boot_state(log, pcr7).ok_or(NotEnrolled::Unproven)?;
    let (Some([1]), Some(platform_key), Some(exchange_key), Some(database)) = (
        state.secure_boot,
        state.platform_key,
        state.exchange_key,
        state.database,
    ) else {
        return Err(NotEnrolled::Unproven);
    };
    let enrolled = platform_key == staged.exchange_key
        && exchange_key == staged.exchange_key
        && database == staged.database;
    enrolled
        .then(|| staged.key())
        .flatten()
        .ok_or(NotEnrolled::OtherKeys)
}

/// The variables of the Secure Boot state that [`enrolled_key`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Noted {
    SecureBoot,
    PlatformKey,
    ExchangeKey,
    Database,
}

/// The values of the variables the firmware measured into PCR 7 before
/// its separator, and whether the separator came.
#[derive(Default)]
struct SecureBootState<'a> {
    secure_boot: Option<&'a [u8]>,
    platform_key: Option<&'a [u8]>,
    exchange_key: Option<&'a [u8]>,
    database: Option<&'a [u8]>,
    separated: bool,
}

impl<'a> SecureBootState<'a> {
    /// Notes `data`, the data of an entry of type `kind` that extends
    /// PCR 7: the separator, or the value of a variable in [`Noted`].
    /// False when the variable was noted already, follows the separator
    /// and is not `db`, or comes before it as a variable (see
    /// [`claims_variable`]) whose data does not parse as one.
    fn note(&mut self, kind: u32, data: &'a [u8]) -> bool {
        if data == SEPARATOR_DATA {
            self.separated = true;
            return true;
        }
        let Some(parsed) = variable_data(data) else {
            return self.separated || !claims_variable(kind, data);
        };
        let Some((variable, value)) = noted_value(&parsed) else {
            return true;
        };
        if self.separated {
            return variable == Noted::Database;
        }
        self.slot(variable).replace(value).is_none()
    }

    fn slot(&mut self, variable: Noted) -> &mut Option<&'a [u8]> {
        match variable {
            Noted::SecureBoot => &mut self.secure_boot,
            Noted::PlatformKey => &mut self.platform_key,
            Noted::ExchangeKey => &mut self.exchange_key,
            Noted::Database => &mut self.database,
        }
    }
}

/// The Secure Boot state in `log`, once its PCR 7 entries replay to
/// `pcr7` in the SHA-256 bank and each holds the data its digest covers
/// (see [`enrolled_key`]).
fn secure_boot_state<'a>(log: &'a [u8], pcr7: &[u8]) -> Option<SecureBootState<'a>> {
    let mut replayed = [0; 32];
    let mut state = SecureBootState::default();
    let mut trusted = true;
    each_event(log, |event| {
        if event.pcr != SECURE_BOOT_PCR || event.kind == NO_ACTION {
            return;
        }
        let Some(digest) = event.sha256 else {
            trusted = false;
            return;
        };
        replayed = sha256(&[replayed, digest].concat());
        trusted &= sha256(event.data) == digest && state.note(event.kind, event.data);
    })?;
    (trusted && state.separated && replayed[..] == *pcr7).then_some(state)
}

/// Whether an entry of type `kind` holding `data` is a variable: an
/// `EV_EFI_VARIABLE_DRIVER_CONFIG`, or, as the type is not measured, data
/// that starts with the vendor of a Secure Boot variable.
fn claims_variable(kind: u32, data: &[u8]) -> bool {
    kind == VARIABLE_DRIVER_CONFIG
        || VARIABLE_VENDORS
            .iter()
            .any(|vendor| data.starts_with(vendor))
}

/// A `UEFI_VARIABLE_DATA`: the variable's vendor, its name in UTF-16LE
/// and its value.
struct VariableData<'a> {
    vendor: &'a [u8],
    name: &'a [u8],
    value: &'a [u8],
}

/// `data` as a `UEFI_VARIABLE_DATA`, when its lengths account for every
/// byte of it and its name holds no NUL, which the name length never
/// counts.
fn variable_data(data: &[u8]) -> Option<VariableData<'_>> {
    let name_len = length(data, NAME_LENGTH_AT)?.checked_mul(2)?;
    let value_at = NAME_AT.checked_add(name_len)?;
    let value_end = value_at.checked_add(length(data, VALUE_LENGTH_AT)?)?;
    let name = data.get(NAME_AT..value_at)?;
    let unterminated = !name.as_chunks::<2>().0.contains(&[0, 0]);
    if !unterminated || value_end != data.len() {
        return None;
    }
    Some(VariableData {
        vendor: data.get(..16)?,
        name,
        value: data.get(value_at..)?,
    })
}

/// The variable in [`Noted`] that `variable` is, and its value.
fn noted_value<'a>(variable: &VariableData<'a>) -> Option<(Noted, &'a [u8])> {
    [
        (Noted::SecureBoot, ("SecureBoot", GLOBAL_VARIABLE)),
        (Noted::PlatformKey, Variable::PlatformKey.name_and_vendor()),
        (
            Noted::ExchangeKey,
            Variable::KeyExchangeKey.name_and_vendor(),
        ),
        (Noted::Database, Variable::Database.name_and_vendor()),
    ]
    .into_iter()
    .find(|(_, (name, vendor))| {
        let encoded: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        variable.vendor == vendor && variable.name == encoded
    })
    .map(|(noted, _)| (noted, variable.value))
}

/// The little-endian `u64` length at `offset` in `data`.
fn length(data: &[u8], offset: usize) -> Option<usize> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    usize::try_from(u64::from_le_bytes(bytes.try_into().ok()?)).ok()
}

/// What a `TCG_PCR_EVENT2` says, as far as this module reads it.
pub(crate) struct Event<'a> {
    pub(crate) pcr: u32,
    pub(crate) kind: u32,
    pub(crate) sha256: Option<[u8; 32]>,
    pub(crate) data: &'a [u8],
}

/// Calls `found` with each `TCG_PCR_EVENT2` in `log`; `None` when an entry
/// cannot be read.
pub(crate) fn each_event<'a>(log: &'a [u8], mut found: impl FnMut(Event<'a>)) -> Option<()> {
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
