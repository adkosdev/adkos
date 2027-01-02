//! The DER the chain check reads itself, beyond what `rustls-webpki` gives:
//! the two integers of an ECDSA signature and of an RSA key, the parts of a
//! certificate, the TPM names an EK certificate must carry, and a name
//! written again with `UTF8String` for `PrintableString`. Every length is
//! in its shortest form and at most two bytes long.
//!
//! Crypto: ours: EK certificate DER
//!
//! Attack: `fuzz ek_chain`, `mutants libs/tpm/src/genuine/*.rs`

use alloc::vec::Vec;

use adkos_bytes::be;
use rustls_pki_types::InvalidSignature;
use untrusted::{Input, Reader};

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const VERSION: u8 = 0xa0;
const ISSUER_UID: u8 = 0x81;
const SUBJECT_UID: u8 = 0x82;
const EXTENSIONS: u8 = 0xa3;
const DIRECTORY_NAME: u8 = 0xa4;

/// `countryName` (2.5.4.6), `serialNumber` (2.5.4.5) and `dnQualifier`
/// (2.5.4.46), always written as `PrintableString`.
const KEPT_PRINTABLE: [&[u8]; 3] = [
    &[0x55, 0x04, 0x06],
    &[0x55, 0x04, 0x05],
    &[0x55, 0x04, 0x2e],
];

/// `commonName` (2.5.4.3).
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// `subjectAltName` (2.5.29.17).
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// `tcg-at-tpmManufacturer` (2.23.133.2.1), which the TCG EK profile puts
/// in the `subjectAltName` of every EK certificate.
const TPM_MANUFACTURER: &[u8] = &[0x67, 0x81, 0x05, 0x02, 0x01];

/// The parts of a DER certificate (RFC 5280, section 4.1) the checks use,
/// each the contents of its field.
pub(crate) struct Certificate<'a> {
    /// The whole `tbsCertificate`, as signed.
    pub signed: &'a [u8],
    /// The signature, a `BIT STRING` without its unused-bits byte.
    pub signature: &'a [u8],
    /// The issuer's name.
    pub issuer: &'a [u8],
    /// The subject's name.
    pub subject: &'a [u8],
    /// The subject's key, without the unused-bits byte.
    pub key: &'a [u8],
    /// The extensions, empty when there are none.
    pub extensions: &'a [u8],
}

/// The parts of the certificate `der`, if it is one.
pub(crate) fn certificate(der: &[u8]) -> Option<Certificate<'_>> {
    let whole = Input::from(der)
        .read_all((), |outer| tagged(outer, SEQUENCE).map_err(drop))
        .ok()?;
    whole
        .read_all((), |whole| {
            let (signed, body) = whole.read_partial(|body| tagged(body, SEQUENCE).map_err(drop))?;
            field(whole, SEQUENCE)?;
            let signature = field(whole, BIT_STRING)?;
            Ok(Certificate {
                signed: signed.as_slice_less_safe(),
                signature: signature.strip_prefix(&[0]).ok_or(())?,
                ..body.read_all((), body_parts)?
            })
        })
        .ok()
}

/// The parts of a `tbsCertificate`'s contents.
fn body_parts<'a>(body: &mut Reader<'a>) -> Result<Certificate<'a>, ()> {
    optional(body, VERSION)?;
    let (_serial, _algorithm) = (field(body, INTEGER)?, field(body, SEQUENCE)?);
    let (issuer, _validity) = (field(body, SEQUENCE)?, field(body, SEQUENCE)?);
    let (subject, key_info) = (field(body, SEQUENCE)?, field(body, SEQUENCE)?);
    optional(body, ISSUER_UID)?;
    optional(body, SUBJECT_UID)?;
    let extensions = match optional(body, EXTENSIONS)? {
        Some(extensions) => Input::from(extensions).read_all((), |outer| field(outer, SEQUENCE))?,
        None => &[],
    };
    let key = Input::from(key_info).read_all((), |info| {
        field(info, SEQUENCE)?;
        field(info, BIT_STRING)
    })?;
    Ok(Certificate {
        signed: &[],
        signature: &[],
        issuer,
        subject,
        key: key.strip_prefix(&[0]).ok_or(())?,
        extensions,
    })
}

/// The contents of the element with `tag` at `reader`.
fn field<'a>(reader: &mut Reader<'a>, tag: u8) -> Result<&'a [u8], ()> {
    tagged(reader, tag)
        .map(|value| value.as_slice_less_safe())
        .map_err(drop)
}

/// The contents of the element with `tag` at `reader`, if it comes next.
fn optional<'a>(reader: &mut Reader<'a>, tag: u8) -> Result<Option<&'a [u8]>, ()> {
    if reader.peek(tag) {
        field(reader, tag).map(Some)
    } else {
        Ok(None)
    }
}

/// Whether `extensions` hold a `subjectAltName` with a TPM's manufacturer
/// in a directory name, as the TCG EK profile requires of an EK certificate
/// and no other certificate has.
pub(crate) fn names_a_tpm(extensions: &[u8]) -> bool {
    each(extensions, SEQUENCE, |extension| {
        let mut extension = Reader::new(extension);
        let oid = tagged(&mut extension, OID).ok()?;
        if extension.peek(BOOLEAN) {
            tagged(&mut extension, BOOLEAN).ok()?;
        }
        let value = tagged(&mut extension, OCTET_STRING).ok()?;
        if oid.as_slice_less_safe() != SUBJECT_ALT_NAME {
            return Some(false);
        }
        let names = value
            .read_all((), |outer| tagged(outer, SEQUENCE).map_err(drop))
            .ok()?;
        Some(each(
            names.as_slice_less_safe(),
            DIRECTORY_NAME,
            names_tpm_maker,
        ))
    })
}

/// Whether the directory name `name` has a TPM manufacturer attribute.
fn names_tpm_maker(name: Input<'_>) -> Option<bool> {
    let rdns = name
        .read_all((), |outer| tagged(outer, SEQUENCE).map_err(drop))
        .ok()?;
    Some(each(rdns.as_slice_less_safe(), SET, |rdn| {
        Some(each(rdn.as_slice_less_safe(), SEQUENCE, |attribute| {
            let mut attribute = Reader::new(attribute);
            Some(tagged(&mut attribute, OID).ok()?.as_slice_less_safe() == TPM_MANUFACTURER)
        }))
    }))
}

/// Whether `found` holds for one of the elements of `contents`, read in
/// turn; elements of another tag than `tag` are skipped, and the answer is
/// no if any element cannot be read.
fn each(contents: &[u8], tag: u8, found: impl Fn(Input<'_>) -> Option<bool>) -> bool {
    let mut reader = Reader::new(Input::from(contents));
    let mut any = false;
    while !reader.at_end() {
        let Ok((element_tag, value)) = element(&mut reader) else {
            return false;
        };
        if element_tag == tag {
            match found(value) {
                Some(true) => any = true,
                Some(false) => {}
                None => return false,
            }
        }
    }
    any
}

/// The name `rdns` (the contents of a `Name`) with its `PrintableString`
/// values written as `UTF8String`, if it has any, as RFC 5280 asks of new
/// certificates (section 4.1.2.4): the same name (section 7.1), which
/// `rustls-webpki` compares byte for byte. A country and a serial number
/// stay `PrintableString`, as they must, and so does a `dnQualifier`.
pub(crate) fn as_utf8(rdns: &[u8]) -> Option<Vec<u8>> {
    let mut changed = false;
    let mut out = Vec::new();
    let mut sets = Reader::new(Input::from(rdns));
    while !sets.at_end() {
        let mut set = Vec::new();
        let mut attributes = Reader::new(tagged(&mut sets, SET).ok()?);
        while !attributes.at_end() {
            let mut attribute = Reader::new(tagged(&mut attributes, SEQUENCE).ok()?);
            let oid = tagged(&mut attribute, OID).ok()?;
            let (mut tag, value) = element(&mut attribute).ok()?;
            if !attribute.at_end() {
                return None;
            }
            if tag == PRINTABLE_STRING && !KEPT_PRINTABLE.contains(&oid.as_slice_less_safe()) {
                (tag, changed) = (UTF8_STRING, true);
            }
            let mut fields = encoded(OID, oid.as_slice_less_safe())?;
            fields.extend(encoded(tag, value.as_slice_less_safe())?);
            set.extend(encoded(SEQUENCE, &fields)?);
        }
        out.extend(encoded(SET, &set)?);
    }
    changed.then_some(out)
}

/// The DER element of `tag` holding `contents`.
fn encoded(tag: u8, contents: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(contents.len()).ok()?;
    let [high, low] = length.to_be_bytes();
    let mut out = match length {
        0..0x80 => alloc::vec![tag, low],
        0x80..0x100 => alloc::vec![tag, 0x81, low],
        _ => alloc::vec![tag, 0x82, high, low],
    };
    out.extend_from_slice(contents);
    Some(out)
}

/// The two positive integers of a DER `SEQUENCE`, each as a scalar of `N`
/// bytes at most, right-aligned.
pub(super) fn scalars<const N: usize>(der: &[u8]) -> Result<[[u8; N]; 2], InvalidSignature> {
    let [first, second] = sequence(der)?;
    let aligned = |value: &[u8]| {
        let mut out = [0; N];
        let start = N.checked_sub(value.len()).ok_or(InvalidSignature)?;
        out.get_mut(start..)
            .ok_or(InvalidSignature)?
            .copy_from_slice(value);
        Ok(out)
    };
    Ok([aligned(first)?, aligned(second)?])
}

/// The two positive integers of a DER `SEQUENCE` and nothing else, without
/// the zero byte that keeps a high bit positive.
pub(super) fn sequence(der: &[u8]) -> Result<[&[u8]; 2], InvalidSignature> {
    Input::from(der).read_all(InvalidSignature, |outer| {
        let inner = tagged(outer, SEQUENCE)?;
        inner.read_all(InvalidSignature, |values| {
            Ok([positive(values)?, positive(values)?])
        })
    })
}

/// A positive DER `INTEGER` in its shortest form, without its sign byte.
fn positive<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], InvalidSignature> {
    let value = tagged(reader, INTEGER)?.as_slice_less_safe();
    match value {
        [] => Err(InvalidSignature),
        [0, rest @ ..] if rest.first().is_some_and(|&byte| byte >= 0x80) => Ok(rest),
        [first, ..] if *first == 0 || *first >= 0x80 => Err(InvalidSignature),
        _ => Ok(value),
    }
}

/// The contents of the DER element with `tag` at `reader`.
fn tagged<'a>(reader: &mut Reader<'a>, tag: u8) -> Result<Input<'a>, InvalidSignature> {
    match element(reader)? {
        (found, value) if found == tag => Ok(value),
        _ => Err(InvalidSignature),
    }
}

/// The first common name in the name `rdns`, written as `UTF8String` or
/// `PrintableString`.
pub(crate) fn common_name(rdns: &[u8]) -> Option<&str> {
    let mut sets = Reader::new(Input::from(rdns));
    while !sets.at_end() {
        let mut attributes = Reader::new(tagged(&mut sets, SET).ok()?);
        while !attributes.at_end() {
            let mut attribute = Reader::new(tagged(&mut attributes, SEQUENCE).ok()?);
            let oid = tagged(&mut attribute, OID).ok()?;
            let (tag, value) = element(&mut attribute).ok()?;
            let text = matches!(tag, UTF8_STRING | PRINTABLE_STRING);
            if oid.as_slice_less_safe() == COMMON_NAME && text {
                return core::str::from_utf8(value.as_slice_less_safe()).ok();
            }
        }
    }
    None
}

/// The tag and contents of the DER element at `reader`.
fn element<'a>(reader: &mut Reader<'a>) -> Result<(u8, Input<'a>), InvalidSignature> {
    let fail = |_| InvalidSignature;
    let tag = reader.read_byte().map_err(fail)?;
    let first = reader.read_byte().map_err(fail)?;
    let len = match first {
        0..=0x7f => usize::from(first),
        0x81 => match reader.read_byte().map_err(fail)? {
            short @ 0x80.. => usize::from(short),
            _ => return Err(InvalidSignature),
        },
        0x82 => {
            let high = reader.read_byte().map_err(fail)?;
            let low = reader.read_byte().map_err(fail)?;
            let len = usize::from(be::u16([high, low]));
            if len < 0x100 {
                return Err(InvalidSignature);
            }
            len
        }
        _ => return Err(InvalidSignature),
    };
    Ok((tag, reader.read_bytes(len).map_err(fail)?))
}

#[cfg(test)]
mod tests;
