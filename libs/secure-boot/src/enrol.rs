//! What a machine stages to enrol its own key: its loader signed, and the
//! authenticated writes of `db`, `KEK` and `PK`.

use alloc::vec::Vec;

use crate::staging::Kind;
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
