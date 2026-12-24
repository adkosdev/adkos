//! What a machine stages to enrol its own key: its loader signed, and the
//! authenticated writes of `db`, `KEK` and `PK`.
//!
//! Attack: `mutants libs/secure-boot/src/*.rs`

use alloc::vec::Vec;

use crate::staging::Kind;
use crate::{RSA_SIZE, SecureBootKey, Time, Update, Variable, certificate_list, hash_list};

/// An `EFI_TIME`, which starts an authenticated write.
const TIME_SIZE: usize = 16;
/// A data directory entry: an offset and a size.
const ENTRY_SIZE: usize = 8;
/// The header a certificate table starts with, after its length: revision
/// 2.0 and type `WIN_CERT_TYPE_PKCS_SIGNED_DATA`.
const TABLE_HEADER: [u8; 4] = [0x00, 0x02, 0x02, 0x00];

/// Why the payloads could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal<E> {
    /// The key did not sign.
    Sign(E),
    /// The loader cannot be signed without changing its hash.
    Unsignable,
}

/// The staged payloads that enrol `key`, in the order the loader applies
/// them: `loader` with its signature, then the writes of `db` (the key's
/// certificate and the option ROMs `log` shows in PCR 2), `KEK` and `PK`
/// (the certificate), each stamped `time`. `certificate_signature` is the key's signature over
/// its certificate, and `sign` signs each SHA-256 digest with the key.
pub fn payloads<E>(
    key: &SecureBootKey,
    certificate_signature: &[u8; RSA_SIZE],
    (loader, log): (&[u8], &[u8]),
    time: Time,
    mut sign: impl FnMut(&[u8; 32]) -> Result<[u8; RSA_SIZE], E>,
) -> Result<Vec<(Kind, Vec<u8>)>, Refusal<E>> {
    let mut sign = |digest: &[u8; 32]| sign(digest).map_err(Refusal::Sign);
    let digest = crate::image_digest(loader).ok_or(Refusal::Unsignable)?;
    let signed = key
        .signed_image(loader, certificate_signature, &sign(&digest)?)
        .ok_or(Refusal::Unsignable)?;
    let certificate =
        certificate_list(&key.certificate(certificate_signature)).ok_or(Refusal::Unsignable)?;
    let mut database = certificate.clone();
    database.extend(hash_list(&crate::measured::option_roms(log)).unwrap_or_default());
    let mut payloads = Vec::from([(Kind::SignedLoader, signed)]);
    for (kind, variable, value) in [
        (Kind::Database, Variable::Database, database),
        (
            Kind::KeyExchangeKey,
            Variable::KeyExchangeKey,
            certificate.clone(),
        ),
        (Kind::PlatformKey, Variable::PlatformKey, certificate),
    ] {
        let update = Update {
            variable,
            time,
            value,
        };
        let signature = sign(&update.digest())?;
        let write = key
            .authenticated_update(&update, certificate_signature, &signature)
            .ok_or(Refusal::Unsignable)?;
        payloads.push((kind, write));
    }
    Ok(payloads)
}

/// The value an authenticated write sets: what follows its time stamp and
/// `WIN_CERTIFICATE_UEFI_GUID`, whose length it reads. `None` when `write`
/// is too short for them.
#[must_use]
pub fn written_value(write: &[u8]) -> Option<&[u8]> {
    let length = write.get(TIME_SIZE..TIME_SIZE.checked_add(4)?)?;
    let length = usize::try_from(u32::from_le_bytes(length.try_into().ok()?)).ok()?;
    write.get(TIME_SIZE.checked_add(length)?..)
}

/// The time stamp an authenticated write starts with, or `None` for one that
/// no [`Update`] has.
#[must_use]
pub fn written_time(write: &[u8]) -> Option<Time> {
    Time::from_bytes(*write.first_chunk()?)
}

/// How to make the loader file `own` the `signed` copy in place: write
/// `tail`, the certificate table, at `tail_at`, the end of the image, and
/// flush, then `directory` at `directory_at`, the table's entry, and flush.
/// Until that last write the file is the old image, maybe with part of the
/// table after it, which boots while Secure Boot is not enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InPlace<'a> {
    pub tail_at: usize,
    pub tail: &'a [u8],
    pub directory_at: usize,
    pub directory: &'a [u8],
}

/// The writes that make `own` the `signed` copy, as [`InPlace`] says.
/// `own` is the loader's own file, so its headers are read, never those of
/// `signed`. `None` unless `signed` is `own`'s image up to a certificate
/// table that starts at or after the end of `own`'s headers and sections,
/// with nothing changed before it but the table's entry, and the table is
/// one `WIN_CERTIFICATE` that ends the file. Whatever `own` holds after
/// that point, a table from an earlier attempt or part of one, is written
/// over.
#[must_use]
pub fn in_place<'a>(own: &[u8], signed: &'a [u8]) -> Option<InPlace<'a>> {
    let layout = crate::Layout::of(own)?;
    let entry = layout.certificates;
    let entry_end = entry.checked_add(ENTRY_SIZE)?;
    let directory = signed.get(entry..entry_end)?;
    let table_at =
        usize::try_from(u32::from_le_bytes(directory.get(..4)?.try_into().ok()?)).ok()?;
    let table_size = directory.get(4..)?;
    let table = signed.get(table_at..)?;
    let well_formed = table.len() >= ENTRY_SIZE
        && table.get(..4)? == table_size
        && table.get(4..ENTRY_SIZE)? == TABLE_HEADER
        && usize::try_from(u32::from_le_bytes(table_size.try_into().ok()?)).ok()? == table.len();
    let unchanged = table_at >= layout.image_end()?
        && table_at >= entry_end
        && own.len() >= table_at
        && own.get(..entry)? == signed.get(..entry)?
        && own.get(entry_end..table_at)? == signed.get(entry_end..table_at)?;
    (well_formed && unchanged).then_some(InPlace {
        tail_at: table_at,
        tail: table,
        directory_at: entry,
        directory,
    })
}
