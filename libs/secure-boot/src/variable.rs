//! Authenticated writes of the Secure Boot variables `PK`, `KEK` and `db`
//! (UEFI 2.10, 8.2.2 and 32.4): the new value as signature lists, after an
//! `EFI_VARIABLE_AUTHENTICATION_2` header whose PKCS #7 `SignedData` covers
//! the variable's name, vendor GUID, attributes, time stamp and value.
//!
//! As with an image, the TPM signs: [`Update::digest`] is the SHA-256 digest
//! it signs, and [`SecureBootKey::authenticated_update`] builds the bytes to
//! pass to `SetVariable`.
//!
//! Attack: `mutants libs/secure-boot/src/*.rs`

use alloc::vec::Vec;

use adkos_crypto::sha256;

use crate::SecureBootKey;
use crate::der::{object, octets, sequence, set_of, small};
use crate::sign::{RSA_ENCRYPTION, RSA_SIZE, SHA256, algorithm};

/// The variable is kept across resets, seen in boot services and at run
/// time, and written only with a time-based authentication header.
pub const ATTRIBUTES: u32 = 0x01 | 0x02 | 0x04 | 0x20;

const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];

/// `EFI_GLOBAL_VARIABLE`, the vendor of `PK`, `KEK` and `SecureBoot`.
pub(crate) const GLOBAL_VARIABLE: [u8; 16] = guid(
    0x8be4_df61,
    0x93ca,
    0x11d2,
    [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);
/// `EFI_IMAGE_SECURITY_DATABASE_GUID`, the vendor of `db` and `dbx`.
pub(crate) const IMAGE_SECURITY_DATABASE: [u8; 16] = guid(
    0xd719_b2cb,
    0x3d3a,
    0x4596,
    [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f],
);
const CERT_X509: [u8; 16] = guid(
    0xa5c0_59a1,
    0x94e4,
    0x4aa7,
    [0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72],
);
const CERT_SHA256: [u8; 16] = guid(
    0xc1c4_1626,
    0x504c,
    0x4092,
    [0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28],
);
const CERT_TYPE_PKCS7: [u8; 16] = guid(
    0x4aaf_d29d,
    0x68df,
    0x49ee,
    [0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7],
);
/// The owner adkos gives every signature it adds to a list.
const OWNER: [u8; 16] = guid(
    0x05b6_06b7,
    0xb6dd,
    0x4e07,
    [0x89, 0x7a, 0xb6, 0x3a, 0xac, 0x8d, 0x36, 0x35],
);

/// `WIN_CERTIFICATE_UEFI_GUID`: its header and GUID, revision 2.0 and type
/// `WIN_CERT_TYPE_EFI_GUID`.
const WIN_CERTIFICATE_GUID_SIZE: usize = 24;
const REVISION: u16 = 0x0200;
const EFI_GUID: u16 = 0x0ef1;
/// `EFI_SIGNATURE_LIST`: its header, and one `EFI_SIGNATURE_DATA` owner.
const LIST_HEADER_SIZE: usize = 28;
const OWNER_SIZE: usize = 16;

/// A Secure Boot variable that holds signature lists. In setup mode, write
/// `db` and `KEK` before `PK`: setting `PK` ends setup mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variable {
    /// `PK`, the platform key: who may change `KEK`.
    PlatformKey,
    /// `KEK`: who may change `db` and `dbx`.
    KeyExchangeKey,
    /// `db`: the certificates and image hashes the firmware runs.
    Database,
}

impl Variable {
    /// The name, to encode in UTF-16 without its terminating zero, and the
    /// vendor GUID in its byte order.
    #[must_use]
    pub const fn name_and_vendor(self) -> (&'static str, [u8; 16]) {
        match self {
            Self::PlatformKey => ("PK", GLOBAL_VARIABLE),
            Self::KeyExchangeKey => ("KEK", GLOBAL_VARIABLE),
            Self::Database => ("db", IMAGE_SECURITY_DATABASE),
        }
    }
}

/// The earliest time stamp of an enrolment write, 2026-01-01 00:00:00, for a
/// machine whose clock is unknown or was reset.
const EARLIEST_ENROLMENT: Time = Time {
    year: 2026,
    month: 1,
    day: 1,
    hour: 0,
    minute: 0,
    second: 0,
};

/// The fields of an `EFI_TIME` that an authenticated write may set; its time
/// zone stays zero, so a firmware clock on local time gives a stamp that is
/// off by the zone's hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl Time {
    /// A time stamp, or `None` outside the ranges `EFI_TIME` allows: years
    /// 1900 to 9999 and a real date and time of day.
    #[must_use]
    pub fn new(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Option<Self> {
        let valid = (1900..=9999).contains(&year)
            && (1..=days_in_month(year, month)).contains(&day)
            && hour < 24
            && minute < 60
            && second < 60;
        valid.then_some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    /// The stamp of an enrolment write made when the firmware clock reads
    /// `clock`, as `sys/time` shows it (`20261206090507` for
    /// 2026-12-06 09:05:07), and the write it takes the place of is stamped
    /// `staged`. The firmware may refuse a write stamped earlier than the value
    /// it replaces, such as a `db` the owner left in place, so this is the
    /// clock, unless it went back or gives no date since 2026: then the latest
    /// of `staged` and 2026-01-01.
    #[must_use]
    pub fn of_enrolment(clock: Option<u64>, staged: Option<Self>) -> Self {
        clock
            .and_then(Self::from_digits)
            .max(staged)
            .map_or(EARLIEST_ENROLMENT, |time| time.max(EARLIEST_ENROLMENT))
    }

    fn from_digits(digits: u64) -> Option<Self> {
        let field = |unit: u64| u8::try_from(digits.checked_div(unit)? % 100).ok();
        Self::new(
            u16::try_from(digits / 10_000_000_000).ok()?,
            field(100_000_000)?,
            field(1_000_000)?,
            field(10_000)?,
            field(100)?,
            field(1)?,
        )
    }

    /// Whether both have the same date.
    #[must_use]
    pub fn same_day(self, other: Self) -> bool {
        (self.year, self.month, self.day) == (other.year, other.month, other.day)
    }

    /// The time stamp of the `EFI_TIME` in `bytes`, or `None` for one no
    /// [`Update`] writes.
    pub(crate) fn from_bytes(bytes: [u8; 16]) -> Option<Self> {
        let [y0, y1, month, day, hour, minute, second, ..] = bytes;
        Self::new(
            u16::from_le_bytes([y0, y1]),
            month,
            day,
            hour,
            minute,
            second,
        )
        .filter(|time| time.to_bytes() == bytes)
    }

    /// The 16 bytes of the `EFI_TIME`: nanoseconds, time zone, daylight
    /// and padding are zero.
    fn to_bytes(self) -> [u8; 16] {
        let mut bytes = [0; 16];
        bytes[..2].copy_from_slice(&self.year.to_le_bytes());
        bytes[2..7].copy_from_slice(&[self.month, self.day, self.hour, self.minute, self.second]);
        bytes
    }
}

/// The days in `month` of `year`, or 0 for a month that does not exist.
fn days_in_month(year: u16, month: u8) -> u8 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

/// A new value for `variable`, stamped with `time`, which the firmware
/// requires to be later than the stamp of the value it replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub variable: Variable,
    pub time: Time,
    /// The new value: signature lists, as [`certificate_list`] and
    /// [`hash_list`] make them, one after another. An empty value deletes
    /// the variable.
    pub value: Vec<u8>,
}

impl Update {
    /// The SHA-256 digest the key signs for this update.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.signed_bytes())
    }

    /// What the signature covers: name, vendor, attributes, time and value.
    fn signed_bytes(&self) -> Vec<u8> {
        let (name, vendor) = self.variable.name_and_vendor();
        let mut bytes: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend_from_slice(&vendor);
        bytes.extend_from_slice(&ATTRIBUTES.to_le_bytes());
        bytes.extend_from_slice(&self.time.to_bytes());
        bytes.extend_from_slice(&self.value);
        bytes
    }
}

impl SecureBootKey {
    /// The data to pass to `SetVariable` with [`ATTRIBUTES`] for `update`,
    /// given the key's `certificate_signature` (see
    /// [`SecureBootKey::certificate`]) and its `signature` over
    /// [`Update::digest`].
    #[must_use]
    pub fn authenticated_update(
        &self,
        update: &Update,
        certificate_signature: &[u8; RSA_SIZE],
        signature: &[u8; RSA_SIZE],
    ) -> Option<Vec<u8>> {
        let signed_data = self.detached_signed_data(certificate_signature, signature);
        let size = WIN_CERTIFICATE_GUID_SIZE.checked_add(signed_data.len())?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&update.time.to_bytes());
        bytes.extend_from_slice(&u32::try_from(size).ok()?.to_le_bytes());
        bytes.extend_from_slice(&REVISION.to_le_bytes());
        bytes.extend_from_slice(&EFI_GUID.to_le_bytes());
        bytes.extend_from_slice(&CERT_TYPE_PKCS7);
        bytes.extend_from_slice(&signed_data);
        bytes.extend_from_slice(&update.value);
        Some(bytes)
    }

    /// A `SignedData`, without the `ContentInfo` around it as the variable
    /// header takes it, whose signer signed the detached content directly,
    /// with no signed attributes.
    fn detached_signed_data(
        &self,
        certificate_signature: &[u8; RSA_SIZE],
        signature: &[u8; RSA_SIZE],
    ) -> Vec<u8> {
        let digest_algorithm = algorithm(SHA256);
        let signer = sequence(&[
            &small(1),
            &self.issuer_and_serial(),
            &digest_algorithm,
            &algorithm(RSA_ENCRYPTION),
            &octets(signature),
        ]);
        sequence(&[
            &small(1),
            &set_of(&[&digest_algorithm]),
            &sequence(&[&object(DATA)]),
            &self.certificates(certificate_signature),
            &set_of(&[&signer]),
        ])
    }
}

/// A signature list holding one X.509 `certificate`, as `PK`, `KEK` and
/// `db` take a key. `None` for an empty certificate.
#[must_use]
pub fn certificate_list(certificate: &[u8]) -> Option<Vec<u8>> {
    signature_list(CERT_X509, &[certificate])
}

/// The certificate in `list` when `list` is exactly the signature list
/// [`certificate_list`] makes of it.
#[must_use]
pub(crate) fn listed_certificate(list: &[u8]) -> Option<&[u8]> {
    let certificate = list.get(LIST_HEADER_SIZE.checked_add(OWNER_SIZE)?..)?;
    (certificate_list(certificate)? == list).then_some(certificate)
}

/// A signature list of SHA-256 image hashes, as `db` takes images that are
/// not signed, such as option ROMs. `None` without hashes.
#[must_use]
pub fn hash_list(hashes: &[[u8; 32]]) -> Option<Vec<u8>> {
    let entries: Vec<&[u8]> = hashes.iter().map(<[u8; 32]>::as_slice).collect();
    signature_list(CERT_SHA256, &entries)
}

/// An `EFI_SIGNATURE_LIST` of `kind` holding `entries` of one size, each
/// owned by adkos. `None` without entries or with an empty one.
fn signature_list(kind: [u8; 16], entries: &[&[u8]]) -> Option<Vec<u8>> {
    let entry_len = entries.first()?.len();
    if entry_len == 0 || entries.iter().any(|entry| entry.len() != entry_len) {
        return None;
    }
    let entry_size = OWNER_SIZE.checked_add(entry_len)?;
    let size = entry_size
        .checked_mul(entries.len())?
        .checked_add(LIST_HEADER_SIZE)?;
    let mut list = Vec::with_capacity(size);
    list.extend_from_slice(&kind);
    list.extend_from_slice(&u32::try_from(size).ok()?.to_le_bytes());
    list.extend_from_slice(&0u32.to_le_bytes());
    list.extend_from_slice(&u32::try_from(entry_size).ok()?.to_le_bytes());
    for entry in entries {
        list.extend_from_slice(&OWNER);
        list.extend_from_slice(entry);
    }
    Some(list)
}

/// An `EFI_GUID` in memory order: the first three fields little-endian.
const fn guid(first: u32, second: u16, third: u16, rest: [u8; 8]) -> [u8; 16] {
    let mut bytes = [0; 16];
    let (head, tail) = bytes.split_at_mut(8);
    let (first_bytes, middle) = head.split_at_mut(4);
    first_bytes.copy_from_slice(&first.to_le_bytes());
    let (second_bytes, third_bytes) = middle.split_at_mut(2);
    second_bytes.copy_from_slice(&second.to_le_bytes());
    third_bytes.copy_from_slice(&third.to_le_bytes());
    tail.copy_from_slice(&rest);
    bytes
}
