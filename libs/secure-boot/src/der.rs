//! The few DER encodings (ITU-T X.690) a certificate and an Authenticode
//! signature need. Each function returns one whole element, except
//! [`rsa_modulus`], which reads one back out of a certificate.
//!
//! Attack: pending LF-11, mutants over the crate, every survivor killed

use alloc::vec::Vec;

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT_IDENTIFIER: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
/// The fields of a `TBSCertificate` before its `subjectPublicKeyInfo`:
/// version, serial number, signature algorithm, issuer, validity and
/// subject.
const FIELDS_BEFORE_PUBLIC_KEY: usize = 6;

/// A context-specific constructed tag, `[n]`, as an explicit wrapper or
/// an implicit `SET` or `SEQUENCE`.
pub const fn context(number: u8) -> u8 {
    0xa0 | number
}

/// A context-specific primitive tag, `[n]`, as an implicit string.
pub const fn context_primitive(number: u8) -> u8 {
    0x80 | number
}

/// `tag`, the length of `content` and `content`.
pub fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len().saturating_add(10));
    out.push(tag);
    out.extend_from_slice(&length(content.len()));
    out.extend_from_slice(content);
    out
}

/// A length in the fewest bytes: below 0x80 in one byte, otherwise 0x80
/// plus the count of the big-endian bytes that follow (at most 8).
fn length(len: usize) -> Vec<u8> {
    match u8::try_from(len) {
        Ok(short) if short < 0x80 => Vec::from([short]),
        _ => {
            let bytes = len.to_be_bytes();
            let significant = without_leading_zeros(&bytes);
            let count = u8::try_from(significant.len()).unwrap_or_default();
            [&[0x80 | count], significant].concat()
        }
    }
}

fn without_leading_zeros(bytes: &[u8]) -> &[u8] {
    let zeros = bytes.iter().take_while(|&&byte| byte == 0).count();
    bytes.get(zeros..).unwrap_or_default()
}

/// A `tag` element whose content is `parts`, one after the other.
pub fn constructed(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    element(tag, &parts.concat())
}

pub fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    constructed(SEQUENCE, parts)
}

pub fn set_of(parts: &[&[u8]]) -> Vec<u8> {
    set_of_under(SET, parts)
}

/// A `SET OF` `parts` under `tag` (`SET`, or an implicit `[n]`), its
/// elements sorted by their encodings as DER requires (X.690, 11.6).
pub fn set_of_under(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut sorted = parts.to_vec();
    sorted.sort_unstable();
    constructed(tag, &sorted)
}

/// A non-negative `INTEGER` from its big-endian bytes.
pub fn unsigned(big_endian: &[u8]) -> Vec<u8> {
    let digits = without_leading_zeros(big_endian);
    let sign = if digits.first().is_none_or(|&byte| byte & 0x80 != 0) {
        &[0][..]
    } else {
        &[]
    };
    constructed(INTEGER, &[sign, digits])
}

pub fn small(value: u8) -> Vec<u8> {
    unsigned(&[value])
}

pub fn boolean(value: bool) -> Vec<u8> {
    element(BOOLEAN, &[if value { 0xff } else { 0 }])
}

/// An `OBJECT IDENTIFIER` from its encoded content.
pub fn object(content: &[u8]) -> Vec<u8> {
    element(OBJECT_IDENTIFIER, content)
}

pub fn null() -> Vec<u8> {
    element(NULL, &[])
}

pub fn octets(content: &[u8]) -> Vec<u8> {
    element(OCTET_STRING, content)
}

/// A `BIT STRING` of whole bytes.
pub fn bits(content: &[u8]) -> Vec<u8> {
    flags(0, content)
}

/// A `BIT STRING` of `content` whose last `unused` bits are not part of
/// it, as a named bit list ends on its last set bit in DER (X.690, 11.2.2).
pub fn flags(unused: u8, content: &[u8]) -> Vec<u8> {
    constructed(BIT_STRING, &[&[unused], content])
}

pub fn utf8(text: &str) -> Vec<u8> {
    element(UTF8_STRING, text.as_bytes())
}

/// A `BMPString`, UTF-16 big-endian, under `tag`.
pub fn bmp(tag: u8, text: &str) -> Vec<u8> {
    let content: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    element(tag, &content)
}

/// A `UTCTime`, from its text.
pub fn utc_time(text: &str) -> Vec<u8> {
    element(UTC_TIME, text.as_bytes())
}

/// A `GeneralizedTime`, from its text.
pub fn generalized_time(text: &str) -> Vec<u8> {
    element(GENERALIZED_TIME, text.as_bytes())
}

/// The RSA-2048 modulus in `certificate`, read from its
/// `subjectPublicKeyInfo`, the seventh field of its `TBSCertificate`; the
/// rest of the certificate is not checked. `None` when the elements on the
/// way do not parse or the modulus is not 256 bytes.
pub fn rsa_modulus(certificate: &[u8]) -> Option<[u8; 256]> {
    let (certificate, _) = read(certificate, SEQUENCE)?;
    let (mut fields, _) = read(certificate, SEQUENCE)?;
    for _ in 0..FIELDS_BEFORE_PUBLIC_KEY {
        fields = skip(fields)?;
    }
    let (public_key, _) = read(fields, SEQUENCE)?;
    let (bits, _) = read(skip(public_key)?, BIT_STRING)?;
    let (rsa_public_key, _) = read(bits.strip_prefix(&[0])?, SEQUENCE)?;
    let (modulus, _) = read(rsa_public_key, INTEGER)?;
    modulus.strip_prefix(&[0])?.try_into().ok()
}

/// What follows the first element of `bytes`, whatever its tag.
fn skip(bytes: &[u8]) -> Option<&[u8]> {
    let tag = *bytes.first()?;
    read(bytes, tag).map(|(_, rest)| rest)
}

/// The content of the first element of `bytes` when its tag is `tag`, and
/// what follows the element. Lengths of up to two bytes are read, enough
/// for a certificate.
fn read(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let rest = bytes.strip_prefix(&[tag])?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&len, rest) = rest.split_first()?;
            (usize::from(len), rest)
        }
        0x82 => {
            let (len, rest) = rest.split_first_chunk::<2>()?;
            (usize::from(u16::from_be_bytes(*len)), rest)
        }
        _ => return None,
    };
    rest.split_at_checked(len)
}
