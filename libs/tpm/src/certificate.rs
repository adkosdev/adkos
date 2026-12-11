//! The endorsement key's certificate: whether the EK a TPM answers with was
//! certified by its manufacturer, so that the TPM is a real one rather than
//! a device answering for it.
//!
//! A discrete TPM keeps the certificate of its ECC P-256 EK (template L-2)
//! in the NV index [`EK_CERTIFICATE`] (TCG EK Credential Profile), read
//! with [`read_certificate_public`] and [`read_certificate`].
//! [`check`] reads only the certificate itself, signed with ECDSA on SHA-256,
//! SHA-384 or SHA-512 by one of the manufacturer CAs in [`ANCHORS`], on
//! P-256, P-384 or P-521, and verifies the signature over the certificate's
//! own `TBSCertificate` bytes. Names are
//! never encoded again, since some vendors' are not in DER's canonical
//! order. Validity dates are not checked: nothing at boot has a trusted
//! clock, and some EK certificates outlive their dates. Revocation is not
//! checked either.

use alloc::vec::Vec;

use super::{
    AUTH_READ, Command, MALFORMED, NV_READ, NV_READ_PUBLIC, OWNER, OWNER_READ, PASSWORD, Reader,
    SESSIONS, body,
};

mod anchors;
mod der;
mod x509;

pub use anchors::ANCHORS;
pub use x509::{Certificate, PublicKey, Signature, SignatureHash, parse, same_name};

/// The NV index of the certificate of the ECC NIST P-256 EK, template L-2.
pub const EK_CERTIFICATE: u32 = 0x01c0_000a;
/// The most bytes [`read_certificate`] asks for at once, below the NV buffer
/// of every TPM the PC Client profile allows, so the TPM need not be asked
/// for its own (`TPM_PT_NV_BUFFER_MAX`).
pub const CHUNK: u16 = 512;
/// The header the PC Client profile (section 7.3.2) lets a TPM put before
/// the certificate in NV, followed by the certificate's length.
const NV_HEADER: [u8; 3] = [0x10, 0x01, 0x00];

/// A CA certificate whose key signs EK certificates.
#[derive(Clone, Copy, Debug)]
pub struct Anchor {
    /// The CA's common name, for the console.
    pub name: &'static str,
    /// The CA's certificate, DER.
    pub der: &'static [u8],
}

/// What [`check`] makes of a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Signed by the anchor of this name, for the EK.
    Genuine(&'static str),
    /// Not signed by any CA this check knows.
    Unknown(Unknown),
    /// Signed by a CA this check knows, but not for this EK, or with a
    /// signature that does not verify.
    Forged(Forged),
}

/// Why a certificate is [`Verdict::Unknown`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unknown {
    /// The NV index holds nothing.
    NoCertificate,
    /// The NV index holds something other than one certificate in DER.
    Malformed,
    /// Issued by a CA that is not among the anchors, with an algorithm
    /// other than ECDSA on SHA-256, SHA-384 or SHA-512.
    UnsupportedAlgorithm,
    /// Issued by a CA that is not among the anchors.
    UnknownIssuer,
}

/// Why a certificate is [`Verdict::Forged`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forged {
    /// No anchor of the issuer's name verifies the signature, or it is not
    /// ECDSA on SHA-256, SHA-384 or SHA-512.
    BadSignature,
    /// The certificate is for another key than the EK.
    OtherKey,
    /// The certificate's key is not an uncompressed P-256 point.
    NotP256,
}

impl Verdict {
    /// A few words for the console.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Genuine(_) => "genuine",
            Self::Unknown(Unknown::NoCertificate) => "no ek certificate",
            Self::Unknown(Unknown::Malformed) => "malformed ek certificate",
            Self::Unknown(Unknown::UnsupportedAlgorithm) => "unsupported signature algorithm",
            Self::Unknown(Unknown::UnknownIssuer) => "issuer not among the anchors",
            Self::Forged(Forged::BadSignature) => "bad signature",
            Self::Forged(Forged::OtherKey) => "certificate for another key",
            Self::Forged(Forged::NotP256) => "certificate key not p256",
        }
    }
}

/// Checks the certificate in `nv_blob`, the bytes of the NV index
/// [`EK_CERTIFICATE`], for the EK at `ek_point` (`x || y`), against
/// [`ANCHORS`].
///
/// A genuine certificate is public, so a device answering for the TPM can
/// copy one from another TPM. This defeats that only when `ek_point` is
/// the exact point the caller gives `TPM2_MakeCredential`: the device then
/// cannot activate the credential without that key's private half.
///
/// A device on the bus can always make the verdict [`Verdict::Unknown`]
/// (an empty index, garbage, an issuer that is no anchor), so `Unknown`
/// must never count as genuine.
#[must_use]
pub fn check(nv_blob: &[u8], ek_point: &[u8; 64]) -> Verdict {
    check_against(nv_blob, ek_point, ANCHORS)
}

/// [`check`] against `anchors`.
#[must_use]
pub fn check_against(nv_blob: &[u8], ek_point: &[u8; 64], anchors: &[Anchor]) -> Verdict {
    if nv_blob.is_empty() {
        return Verdict::Unknown(Unknown::NoCertificate);
    }
    let Some(certificate) = unwrap_nv(nv_blob).and_then(parse) else {
        return Verdict::Unknown(Unknown::Malformed);
    };
    let mut issuers = anchors
        .iter()
        .filter_map(|anchor| Some((anchor.name, parse(anchor.der)?)))
        .filter(|(_, ca)| same_name(ca.subject, certificate.issuer))
        .peekable();
    if issuers.peek().is_none() {
        return Verdict::Unknown(if certificate.signature == Signature::Unsupported {
            Unknown::UnsupportedAlgorithm
        } else {
            Unknown::UnknownIssuer
        });
    }
    let Some((issuer, _)) = issuers.find(|(_, ca)| signed_by(&certificate, ca.key)) else {
        return Verdict::Forged(Forged::BadSignature);
    };
    match certificate.key {
        PublicKey::P256(point) if point == ek_point => Verdict::Genuine(issuer),
        PublicKey::P256(_) => Verdict::Forged(Forged::OtherKey),
        PublicKey::P384(_) | PublicKey::P521(_) | PublicKey::Other => {
            Verdict::Forged(Forged::NotP256)
        }
    }
}

/// Whether `issuer_key` verifies the signature of `certificate`.
#[must_use]
pub fn signed_by(certificate: &Certificate<'_>, issuer_key: PublicKey<'_>) -> bool {
    let Signature::Ecdsa { hash, r, s } = certificate.signature else {
        return false;
    };
    let digest = hash.digest(certificate.tbs);
    let verified = match issuer_key {
        PublicKey::P256(point) => verify_p256(point, &digest, r, s),
        PublicKey::P384(point) => verify_p384(point, &digest, r, s),
        PublicKey::P521(point) => verify_p521(point, &digest, r, s),
        PublicKey::Other => None,
    };
    verified == Some(true)
}

fn verify_p256(point: &[u8; 64], digest: &[u8], r: &[u8], s: &[u8]) -> Option<bool> {
    let digest = fitted(digest)?;
    Some(adkos_crypto::p256_verify(
        point,
        &digest,
        &widened(r)?,
        &widened(s)?,
    ))
}

fn verify_p384(point: &[u8; 96], digest: &[u8], r: &[u8], s: &[u8]) -> Option<bool> {
    let digest = fitted(digest)?;
    Some(adkos_crypto::p384_verify(
        point,
        &digest,
        &widened(r)?,
        &widened(s)?,
    ))
}

/// A digest as P-521's ECDSA takes it: SHA-256, SHA-384 and SHA-512
/// digests are all shorter than 521 bits, so all of it, with zeros before it.
fn verify_p521(point: &[u8; 132], digest: &[u8], r: &[u8], s: &[u8]) -> Option<bool> {
    Some(adkos_crypto::p521_verify(
        point,
        &widened(digest)?,
        &widened(r)?,
        &widened(s)?,
    ))
}

/// A digest as a number of `N` bytes, as ECDSA takes it: its leftmost `N`
/// bytes when longer, with zeros before it when shorter.
fn fitted<const N: usize>(digest: &[u8]) -> Option<[u8; N]> {
    match digest.first_chunk::<N>() {
        Some(leftmost) => Some(*leftmost),
        None => widened(digest),
    }
}

/// `digits` with zeros before them up to `N` bytes; `None` when longer.
fn widened<const N: usize>(digits: &[u8]) -> Option<[u8; N]> {
    let mut number = [0; N];
    let start = N.checked_sub(digits.len())?;
    number.get_mut(start..)?.copy_from_slice(digits);
    Some(number)
}

/// The certificate in the bytes of the NV index: after the optional header
/// of the PC Client profile when there is one, the first DER element, which
/// must be a `SEQUENCE`; what follows it (often `0xff` padding) is ignored.
#[must_use]
pub fn unwrap_nv(blob: &[u8]) -> Option<&[u8]> {
    let content = match blob.strip_prefix(&NV_HEADER) {
        Some(rest) => {
            let (len, rest) = rest.split_first_chunk::<2>()?;
            rest.get(..usize::from(u16::from_be_bytes(*len)))?
        }
        None => blob,
    };
    let mut elements = der::Der(content);
    elements.expect_whole(der::SEQUENCE)
}

/// `TPM2_NV_ReadPublic` of [`EK_CERTIFICATE`], which needs no auth value.
#[must_use]
pub fn read_certificate_public() -> Vec<u8> {
    Command::new(false, NV_READ_PUBLIC)
        .u32(EK_CERTIFICATE)
        .finish()
}

/// How the certificate is stored: its size in bytes, and the handle whose
/// empty auth value lets it be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    pub size: u16,
    pub reader: u32,
}

/// The certificate's size and reader, from the answer to
/// [`read_certificate_public`]. The EK Credential Profile defines the index
/// with an empty auth value and both `TPMA_NV_AUTHREAD` and
/// `TPMA_NV_OWNERREAD`: the index's own auth value is used when it can be,
/// so that an owner password another system set does not stop the read.
pub fn stored_certificate(response: &[u8]) -> Result<Stored, u32> {
    let mut answer = body(response)?;
    let mut public = Reader(answer.sized().ok_or(MALFORMED)?);
    answer.sized().ok_or(MALFORMED)?;
    if !answer.0.is_empty() || public.u32() != Some(EK_CERTIFICATE) {
        return Err(MALFORMED);
    }
    public.u16().ok_or(MALFORMED)?;
    let attributes = public.u32().ok_or(MALFORMED)?;
    public.sized().ok_or(MALFORMED)?;
    let size = public.u16().ok_or(MALFORMED)?;
    if !public.0.is_empty() {
        return Err(MALFORMED);
    }
    let reader = if attributes & AUTH_READ != 0 {
        EK_CERTIFICATE
    } else if attributes & OWNER_READ != 0 {
        OWNER
    } else {
        return Err(MALFORMED);
    };
    Ok(Stored { size, reader })
}

/// The offset and size of each [`read_certificate`] that reads a certificate
/// of `size` bytes, in order.
pub fn chunks(size: u16) -> impl Iterator<Item = (u16, u16)> {
    (0..size)
        .step_by(usize::from(CHUNK))
        .map(move |offset| (offset, CHUNK.min(size.saturating_sub(offset))))
}

/// `TPM2_NV_Read` of `size` bytes from `offset` of [`EK_CERTIFICATE`],
/// authorized by `reader` (from [`stored_certificate`]) with its empty auth
/// value and no session: the certificate is public, and [`check`] decides
/// what to make of whatever comes back.
#[must_use]
pub fn read_certificate(reader: u32, (offset, size): (u16, u16)) -> Vec<u8> {
    Command::new(true, NV_READ)
        .u32(reader)
        .u32(EK_CERTIFICATE)
        .authorized(PASSWORD)
        .u16(size)
        .u16(offset)
        .finish()
}

/// The `size` bytes in an answer to [`read_certificate`].
pub fn certificate_chunk(response: &[u8], size: u16) -> Result<&[u8], u32> {
    let mut answer = body(response)?;
    if response.first_chunk() != Some(&SESSIONS.to_be_bytes()) {
        return Err(MALFORMED);
    }
    let len = usize::try_from(answer.u32().ok_or(MALFORMED)?).map_err(|_| MALFORMED)?;
    let mut parameters = Reader(answer.take(len).ok_or(MALFORMED)?);
    let data = parameters.sized().ok_or(MALFORMED)?;
    if !parameters.0.is_empty() || data.len() != usize::from(size) {
        return Err(MALFORMED);
    }
    Ok(data)
}

#[cfg(test)]
mod tests;
