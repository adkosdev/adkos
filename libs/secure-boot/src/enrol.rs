//! What a machine stages to enrol its own key: its loader signed, and the
//! authenticated writes of `db`, `KEK` and `PK`.

use alloc::vec::Vec;

use crate::staging::Kind;

/// An `EFI_TIME`, which starts an authenticated write.
const TIME_SIZE: usize = 16;
/// A data directory entry: an offset and a size.
const ENTRY_SIZE: usize = 8;
use crate::{
    ENROLMENT_TIME, RSA_SIZE, SecureBootKey, Update, Variable, certificate_list, hash_list,
};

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
/// (the certificate). `certificate_signature` is the key's signature over
/// its certificate, and `sign` signs each SHA-256 digest with the key.
pub fn payloads<E>(
    key: &SecureBootKey,
    certificate_signature: &[u8; RSA_SIZE],
    (loader, log): (&[u8], &[u8]),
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
            time: ENROLMENT_TIME,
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

/// How to make the loader file `own` the `signed` copy in place, so that a
/// power loss at any point leaves a loader that boots: write `tail` at
/// `tail_at`, the end of `own`, and flush, then `directory` at
/// `directory_at`, the certificate table entry, and flush. Until that last
/// write the file is `own`'s image with unused bytes after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InPlace<'a> {
    pub tail_at: usize,
    pub tail: &'a [u8],
    pub directory_at: usize,
    pub directory: &'a [u8],
}

/// The writes that make `own` the `signed` copy, as [`InPlace`] says;
/// `None` unless `signed` is a signed image whose bytes before its
/// certificate table are `own`'s but for the table's entry, and `own` is
/// that image, maybe with part of the table already written after it and
/// the entry already set. Nothing else of the loader ever changes.
#[must_use]
pub fn in_place<'a>(own: &[u8], signed: &'a [u8]) -> Option<InPlace<'a>> {
    let layout = crate::Layout::of(signed)?;
    let (image_end, entry) = (layout.signed_end, layout.certificates);
    let entry_end = entry.checked_add(ENTRY_SIZE)?;
    let own_entry = own.get(entry..entry_end)?;
    let directory = signed.get(entry..entry_end)?;
    let unchanged = own.len() >= image_end
        && own.len() <= signed.len()
        && image_end < signed.len()
        && own.get(..entry)? == signed.get(..entry)?
        && own.get(entry_end..)? == signed.get(entry_end..own.len())?
        && (own_entry == directory || own_entry.iter().all(|&byte| byte == 0));
    unchanged.then(|| InPlace {
        tail_at: own.len(),
        tail: signed.get(own.len()..).unwrap_or_default(),
        directory_at: entry,
        directory,
    })
}
