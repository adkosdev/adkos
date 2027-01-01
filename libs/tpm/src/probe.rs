//! What a test mode report reads from a TPM: a fixed list of
//! `GetCapability` questions, one `PCR_Read`, an `NV_ReadPublic` of each
//! index where a manufacturer may store an endorsement key certificate,
//! and the reads of the ECC P-256 one ([`crate::certificate`]), which read
//! and change nothing in it, and what their answers say. The boot counter of
//! an installed adkos is read too, only to time it. Nothing that
//! identifies one TPM (its endorsement key, its certificate or serial) is
//! reported: the certificate is read only to check its chain against the
//! manufacturers' CAs, and the values of PCRs 0 to 7 only to compare them
//! with the event log.
//!
//! Attack: pending COB-6, mutants over the crate, every survivor killed

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_bytes::be;

use super::{
    CAP_PCRS, CAP_PROPERTIES, Command, GET_CAPABILITY, Hash, INITIALIZE, NO_SESSIONS,
    NV_READ_PUBLIC, PCR_READ, Reader, body, pcr_banks, selection_of,
};

/// The PCRs the firmware measures the boot into, 0 to 7.
pub const BOOT_PCRS: [u32; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

/// `TPM_PT_MANUFACTURER`.
const MANUFACTURER: u32 = 0x105;
/// `TPM_PT_FIRMWARE_VERSION_1`, then `_2`.
const FIRMWARE_VERSION: u32 = 0x10b;
/// `TPM_PT_LOCKOUT_COUNTER`, then `TPM_PT_MAX_AUTH_FAIL`,
/// `TPM_PT_LOCKOUT_INTERVAL` and `TPM_PT_LOCKOUT_RECOVERY`.
const LOCKOUT_COUNTER: u32 = 0x20e;
/// The PCR banks a report names, by algorithm id.
const BANKS: &[(u16, &str)] = &[
    (0x0004, "sha1"),
    (0x000b, "sha256"),
    (0x000c, "sha384"),
    (0x000d, "sha512"),
    (0x0012, "sm3"),
];

/// How many endorsement key certificate kinds the profile defines.
pub const EK_CERTIFICATE_KINDS: usize = 3;
/// The NV indices where the TCG's EK credential profile has a manufacturer
/// store the endorsement key certificate (RSA 2048, ECC P-256, ECC P-384),
/// with the report key that says whether each holds one.
pub const CERTIFICATES: [(u32, &str); EK_CERTIFICATE_KINDS] = [
    (0x01c0_0002, "ek-cert-rsa"),
    (0x01c0_000a, "ek-cert-p256"),
    (0x01c0_0016, "ek-cert-p384"),
];
/// A certificate's size is reported rounded down to this many bytes, so
/// that it tells the TPM's model rather than the one chip.
pub const SIZE_STEP: u16 = 64;
const SIZE_MASK: u16 = SIZE_STEP - 1;
const _: () = assert!(SIZE_STEP.is_power_of_two());
/// `TPM_RC_HANDLE` on the first handle: the answer to an `NV_ReadPublic`
/// of an index that does not exist.
pub(crate) const NO_SUCH_INDEX: u32 = 0x18b;

/// The questions a report asks, in the order [`describe`] reads their
/// answers: the manufacturer, the firmware version, the lockout counter
/// and its limits, and the PCR banks.
#[must_use]
pub fn questions() -> [Vec<u8>; 4] {
    [
        properties(MANUFACTURER, 1),
        properties(FIRMWARE_VERSION, 2),
        properties(LOCKOUT_COUNTER, 4),
        pcr_banks(),
    ]
}

/// `NV_ReadPublic` of each of [`CERTIFICATES`], in their order, which
/// [`describe_certificates`] reads.
#[must_use]
pub fn certificate_questions() -> [Vec<u8>; EK_CERTIFICATE_KINDS] {
    CERTIFICATES.map(|(index, _)| Command::new(false, NV_READ_PUBLIC).u32(index).finish())
}

/// Whether `command` only reads: a `GetCapability`, a `PCR_Read` or an
/// `NV_ReadPublic` of one of [`CERTIFICATES`] without sessions, or a read
/// of the ECC P-256 EK certificate or of adkos's boot counter, the commands a
/// test mode report may send.
#[must_use]
pub fn reads_only(command: &[u8]) -> bool {
    let mut reader = Reader(command);
    let tag = reader.u16();
    let len = reader.u32().and_then(|len| usize::try_from(len).ok());
    let code = reader.u32();
    let certificate = code == Some(NV_READ_PUBLIC)
        && command.len() == 14
        && reader
            .u32()
            .is_some_and(|index| CERTIFICATES.iter().any(|&(known, _)| known == index));
    let plain = tag == Some(NO_SESSIONS)
        && len == Some(command.len())
        && (code == Some(GET_CAPABILITY) || code == Some(PCR_READ) || certificate);
    plain || reads_the_certificate(command) || reads_the_counter(command)
}

/// Whether `command` is exactly a [`crate::certificate::read_piece`], a
/// read of the ECC P-256 EK certificate with the owner's empty password.
fn reads_the_certificate(command: &[u8]) -> bool {
    let [.., len_high, len_low, offset_high, offset_low] = *command else {
        return false;
    };
    let len = be::u16([len_high, len_low]);
    let offset = be::u16([offset_high, offset_low]);
    command == crate::certificate::read_piece(offset, len).as_slice()
}

/// Whether `command` is exactly the read of the boot counter that is timed, or
/// the question whether the TPM holds that counter.
fn reads_the_counter(command: &[u8]) -> bool {
    command == crate::read_counter_public() || command == crate::read_counter_unproven()
}

/// What the answers to [`certificate_questions`] say, as report fields:
/// for each of [`CERTIFICATES`], `no` when the index does not exist, or
/// the size of what it holds rounded down to [`SIZE_STEP`] bytes, each left
/// out when its answer is missing or malformed.
#[must_use]
pub fn describe_certificates(
    answers: &[Option<Vec<u8>>; EK_CERTIFICATE_KINDS],
) -> Vec<(&'static str, String)> {
    CERTIFICATES
        .iter()
        .zip(answers)
        .filter_map(|(&(index, key), answer)| {
            let value = match body(answer.as_deref()?) {
                Err(NO_SUCH_INDEX) => String::from("no"),
                Err(_) => return None,
                Ok(mut reader) => {
                    let size = stored_size(&mut reader, index)?;
                    format!("{}", size & !SIZE_MASK)
                }
            };
            Some((key, value))
        })
        .collect()
}

/// The data size in the `TPMS_NV_PUBLIC` of an `NV_ReadPublic` answer, if
/// it describes `index`.
fn stored_size(reader: &mut Reader<'_>, index: u32) -> Option<u16> {
    let mut public = Reader(reader.sized()?);
    if public.u32()? != index {
        return None;
    }
    public.u16()?;
    public.u32()?;
    public.sized()?;
    public.u16()
}

/// Reads [`BOOT_PCRS`] in the SHA-256 bank, which [`boot_pcr_values`]
/// decodes.
#[must_use]
pub fn read_boot_pcrs() -> Vec<u8> {
    Command::new(false, PCR_READ)
        .bytes(&selection_of(Hash::Sha256, &BOOT_PCRS))
        .finish()
}

/// The values of [`BOOT_PCRS`] in the answer to [`read_boot_pcrs`], once
/// it holds all of them: a TPM leaves out the PCRs it does not return.
#[must_use]
pub fn boot_pcr_values(response: &[u8]) -> Option<[[u8; 32]; 8]> {
    let mut reader = body(response).ok()?;
    reader.u32()?;
    let selected = selection_of(Hash::Sha256, &BOOT_PCRS);
    if reader.take(selected.len())? != selected || reader.u32()? != 8 {
        return None;
    }
    let mut values = [[0; 32]; 8];
    for value in &mut values {
        *value = reader.sized()?.try_into().ok()?;
    }
    Some(values)
}

pub(crate) fn properties(first: u32, count: u32) -> Vec<u8> {
    Command::new(false, GET_CAPABILITY)
        .u32(CAP_PROPERTIES)
        .u32(first)
        .u32(count)
        .finish()
}

/// What the answers to [`questions`] say, as report fields: `started`, `no`
/// when the firmware did not start the TPM, then `vendor`, `firmware`,
/// `lockout` (failures counted, then the most allowed), `lockout-interval-s`,
/// `lockout-recovery-s` and `banks`, each left out when its answer is
/// missing or malformed. `None` stands for a question that got no answer.
#[must_use]
pub fn describe(answers: &[Option<Vec<u8>>; 4]) -> Vec<(&'static str, String)> {
    let [manufacturer, version, lockout, banks] = answers.each_ref().map(Option::as_deref);
    let mut fields = Vec::new();
    match manufacturer.map(body) {
        Some(Err(INITIALIZE)) => return Vec::from([("started", String::from("no"))]),
        Some(Ok(_)) => fields.push(("started", String::from("yes"))),
        _ => {}
    }
    if let Some(&[vendor]) = manufacturer
        .and_then(|answer| property_values(answer, MANUFACTURER))
        .as_deref()
    {
        fields.push(("vendor", vendor_name(vendor)));
    }
    if let Some(&[first, second]) = version
        .and_then(|answer| property_values(answer, FIRMWARE_VERSION))
        .as_deref()
    {
        let version = [first >> 16, first & 0xffff, second >> 16, second & 0xffff];
        let [major, minor, build, patch] = version;
        fields.push(("firmware", format!("{major}.{minor} build {build}.{patch}")));
    }
    if let Some(&[counter, max, interval, recovery]) = lockout
        .and_then(|answer| property_values(answer, LOCKOUT_COUNTER))
        .as_deref()
    {
        fields.push(("lockout", format!("{counter}/{max}")));
        fields.push(("lockout-interval-s", format!("{interval}")));
        fields.push(("lockout-recovery-s", format!("{recovery}")));
    }
    if let Some(names) = banks.and_then(bank_names) {
        fields.push(("banks", names));
    }
    fields
}

/// The values of a `GetCapability` answer about properties, if they are
/// those of `first` and the properties right after it, in order: a TPM
/// skips the ones it lacks.
pub(crate) fn property_values(response: &[u8], first: u32) -> Option<Vec<u32>> {
    let mut reader = body(response).ok()?;
    reader.u8()?;
    if reader.u32()? != CAP_PROPERTIES {
        return None;
    }
    let count = reader.u32()?;
    (0..count)
        .map(|index| {
            let property = reader.u32()?;
            let value = reader.u32()?;
            (Some(property) == first.checked_add(index)).then_some(value)
        })
        .collect()
}

/// The manufacturer's four ASCII letters, as `AMD` or `IFX`, without the
/// padding; any other byte as `?`.
fn vendor_name(vendor: u32) -> String {
    vendor
        .to_be_bytes()
        .iter()
        .filter(|&&byte| byte != 0 && byte != b' ')
        .map(|&byte| {
            if byte.is_ascii_alphanumeric() {
                char::from(byte)
            } else {
                '?'
            }
        })
        .collect()
}

/// The names of the banks with at least one PCR, joined by commas, from
/// the answer to [`pcr_banks`]; an unknown algorithm by its id.
fn bank_names(response: &[u8]) -> Option<String> {
    let mut reader = body(response).ok()?;
    reader.u8()?;
    if reader.u32()? != CAP_PCRS {
        return None;
    }
    let count = reader.u32()?;
    let mut names = Vec::new();
    for _ in 0..count {
        let id = reader.u16()?;
        let size = reader.u8()?;
        let select = reader.take(usize::from(size))?;
        if select.iter().any(|&byte| byte != 0) {
            let known = BANKS.iter().find(|(known, _)| *known == id);
            names.push(known.map_or_else(|| format!("{id:#06x}"), |(_, name)| String::from(*name)));
        }
    }
    Some(if names.is_empty() {
        String::from("none")
    } else {
        names.join(",")
    })
}
