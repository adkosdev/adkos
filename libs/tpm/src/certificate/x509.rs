//! The few fields of an X.509 certificate (RFC 5280) that the EK check
//! reads, taken as the certificate's own bytes and never encoded again: the
//! signed `TBSCertificate`, the issuer and subject names, the subject's key
//! and the signature.

use super::der::{
    BIT_STRING, Der, Element, INTEGER, NULL, OID, PRINTABLE_STRING, SEQUENCE, SET, UTF8_STRING,
    VERSION,
};
use alloc::vec::Vec;

/// `id-ecPublicKey`, 1.2.840.10045.2.1.
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `prime256v1`, 1.2.840.10045.3.1.7.
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `secp384r1`, 1.3.132.0.34.
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// `secp521r1`, 1.3.132.0.35.
const P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
/// `ecdsa-with-SHA256`, 1.2.840.10045.4.3.2.
const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// `ecdsa-with-SHA384`, 1.2.840.10045.4.3.3.
const ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
/// `ecdsa-with-SHA512`, 1.2.840.10045.4.3.4.
const ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
/// An uncompressed point (SEC 1, 2.3.3) in a bit string with no unused bits.
const UNCOMPRESSED: &[u8] = &[0x00, 0x04];
/// The longest scalar a CA signs with, P-521's. A scalar longer than the
/// issuer's curve fails verification.
const SCALAR_MAX: usize = 66;

/// What the EK check reads from a certificate, as slices of its bytes.
#[derive(Clone, Copy, Debug)]
pub struct Certificate<'a> {
    /// The signed `TBSCertificate`, tag and length included.
    pub tbs: &'a [u8],
    /// The issuer's `Name`, tag and length included.
    pub issuer: &'a [u8],
    /// The subject's `Name`, tag and length included.
    pub subject: &'a [u8],
    pub key: PublicKey<'a>,
    pub signature: Signature<'a>,
}

/// The subject's public key: an uncompressed point `x || y` on P-256,
/// P-384 or P-521, or any other key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKey<'a> {
    P256(&'a [u8; 64]),
    P384(&'a [u8; 96]),
    P521(&'a [u8; 132]),
    Other,
}

/// The certificate's signature: ECDSA with SHA-256, SHA-384 or SHA-512, its
/// scalars big-endian without leading zeros, or any other algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signature<'a> {
    Ecdsa {
        hash: SignatureHash,
        r: &'a [u8],
        s: &'a [u8],
    },
    Unsupported,
}

/// The hash an ECDSA signature is made over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureHash {
    Sha256,
    Sha384,
    Sha512,
}

impl SignatureHash {
    /// The digest of `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => adkos_crypto::sha256(data).to_vec(),
            Self::Sha384 => adkos_crypto::sha384(data).to_vec(),
            Self::Sha512 => adkos_crypto::sha512(data).to_vec(),
        }
    }
}

/// The fields of `der`, exactly one certificate, or `None` when it is not
/// well-formed DER of a certificate's shape.
#[must_use]
pub fn parse(der: &[u8]) -> Option<Certificate<'_>> {
    let mut outer = Der(der);
    let mut certificate = Der(outer.expect(SEQUENCE)?);
    outer.finish()?;
    let tbs = certificate.expect_whole(SEQUENCE)?;
    let algorithm = certificate.expect_whole(SEQUENCE)?;
    let signature_bits = certificate.expect(BIT_STRING)?;
    certificate.finish()?;
    let fields = tbs_fields(tbs)?;
    if fields.algorithm != algorithm {
        return None;
    }
    Some(Certificate {
        tbs,
        issuer: fields.issuer,
        subject: fields.subject,
        key: fields.key,
        signature: signature(algorithm, signature_bits)?,
    })
}

struct TbsFields<'a> {
    algorithm: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    key: PublicKey<'a>,
}

/// The fields of a `TBSCertificate`; the optional ones after the subject's
/// key (unique identifiers and extensions) need only be well-formed.
fn tbs_fields(tbs: &[u8]) -> Option<TbsFields<'_>> {
    let mut fields = Der(Der(tbs).expect(SEQUENCE)?);
    let mut serial = fields.element()?;
    if serial.tag == VERSION {
        serial = fields.element()?;
    }
    if serial.tag != INTEGER {
        return None;
    }
    let algorithm = fields.expect_whole(SEQUENCE)?;
    let issuer = fields.expect_whole(SEQUENCE)?;
    fields.expect(SEQUENCE)?;
    let subject = fields.expect_whole(SEQUENCE)?;
    let key = public_key(fields.expect(SEQUENCE)?)?;
    while !fields.is_empty() {
        fields.element()?;
    }
    Some(TbsFields {
        algorithm,
        issuer,
        subject,
        key,
    })
}

/// The key of a `SubjectPublicKeyInfo`'s content.
fn public_key(info: &[u8]) -> Option<PublicKey<'_>> {
    let mut info = Der(info);
    let mut algorithm = Der(info.expect(SEQUENCE)?);
    let bits = info.expect(BIT_STRING)?;
    info.finish()?;
    if algorithm.expect(OID)? != EC_PUBLIC_KEY {
        return Some(PublicKey::Other);
    }
    let curve = algorithm.expect(OID)?;
    algorithm.finish()?;
    let Some(point) = bits.strip_prefix(UNCOMPRESSED) else {
        return Some(PublicKey::Other);
    };
    let key = match curve {
        P256 => point.try_into().ok().map(PublicKey::P256),
        P384 => point.try_into().ok().map(PublicKey::P384),
        P521 => point.try_into().ok().map(PublicKey::P521),
        _ => None,
    };
    Some(key.unwrap_or(PublicKey::Other))
}

/// The signature in `bits` under the `AlgorithmIdentifier` `algorithm`,
/// whose parameters, for ECDSA, are absent or `NULL`.
fn signature<'a>(algorithm: &[u8], bits: &'a [u8]) -> Option<Signature<'a>> {
    let mut identifier = Der(Der(algorithm).expect(SEQUENCE)?);
    let hash = match identifier.expect(OID)? {
        ECDSA_SHA256 => SignatureHash::Sha256,
        ECDSA_SHA384 => SignatureHash::Sha384,
        ECDSA_SHA512 => SignatureHash::Sha512,
        _ => return Some(Signature::Unsupported),
    };
    if !identifier.is_empty() {
        let parameters = identifier.element()?;
        if parameters.tag != NULL || !parameters.content.is_empty() {
            return None;
        }
        identifier.finish()?;
    }
    let mut value = Der(bits.strip_prefix(&[0])?);
    let mut pair = Der(value.expect(SEQUENCE)?);
    value.finish()?;
    let r = scalar(pair.expect(INTEGER)?)?;
    let s = scalar(pair.expect(INTEGER)?)?;
    pair.finish()?;
    Some(Signature::Ecdsa { hash, r, s })
}

/// The digits of a DER `INTEGER`'s content, without the zero that keeps a
/// number positive; `None` for a negative number, a leading zero DER does
/// not allow, or more digits than [`SCALAR_MAX`].
fn scalar(content: &[u8]) -> Option<&[u8]> {
    let (&first, rest) = content.split_first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let digits = match rest.first() {
        Some(&next) if first == 0 => (next & 0x80 != 0).then_some(rest)?,
        _ => content,
    };
    (digits.len() <= SCALAR_MAX).then_some(digits)
}

/// Whether the names `a` and `b` are the same: byte for byte, or with the
/// same attributes in the same order where only some values differ by being
/// a `PrintableString` on one side and a `UTF8String` of the same bytes on
/// the other, as ST's intermediates name their root.
#[must_use]
pub fn same_name(a: &[u8], b: &[u8]) -> bool {
    a == b || same_attributes(a, b).unwrap_or(false)
}

fn same_attributes(a: &[u8], b: &[u8]) -> Option<bool> {
    let mut a_names = Der(Der(a).expect(SEQUENCE)?);
    let mut b_names = Der(Der(b).expect(SEQUENCE)?);
    while !a_names.is_empty() || !b_names.is_empty() {
        let mut a_set = Der(a_names.expect(SET)?);
        let mut b_set = Der(b_names.expect(SET)?);
        while !a_set.is_empty() || !b_set.is_empty() {
            let (a_type, a_value) = attribute(&mut a_set)?;
            let (b_type, b_value) = attribute(&mut b_set)?;
            if a_type != b_type || !same_value(a_value, b_value) {
                return Some(false);
            }
        }
    }
    Some(true)
}

/// The type and value of the next `AttributeTypeAndValue` in a set.
fn attribute<'a>(set: &mut Der<'a>) -> Option<(&'a [u8], Element<'a>)> {
    let mut pair = Der(set.expect(SEQUENCE)?);
    let kind = pair.expect(OID)?;
    let value = pair.element()?;
    pair.finish()?;
    Some((kind, value))
}

fn same_value(a: Element<'_>, b: Element<'_>) -> bool {
    let text = |tag| matches!(tag, PRINTABLE_STRING | UTF8_STRING);
    a.content == b.content && (a.tag == b.tag || (text(a.tag) && text(b.tag)))
}
