//! The few DER encodings (ITU-T X.690) a certificate and an Authenticode
//! signature need. Each function returns one whole element.

use alloc::vec::Vec;

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT_IDENTIFIER: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
const BOOLEAN: u8 = 0x01;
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
    let mut out = Vec::with_capacity(content.len().saturating_add(6));
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.extend(u8::try_from(len));
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&byte| byte == 0).count();
        let significant = bytes.get(skip..).unwrap_or_default();
        out.extend(u8::try_from(significant.len()).map(|count| 0x80 | count));
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(content);
    out
}

/// A `tag` element whose content is `parts`, one after the other.
pub fn constructed(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    element(tag, &parts.concat())
}

pub fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    constructed(SEQUENCE, parts)
}

/// A non-negative `INTEGER` from its big-endian bytes.
pub fn unsigned(big_endian: &[u8]) -> Vec<u8> {
    let skip = big_endian.iter().take_while(|&&byte| byte == 0).count();
    let digits = big_endian.get(skip..).unwrap_or_default();
    let mut content = Vec::with_capacity(digits.len().saturating_add(1));
    if digits.first().is_none_or(|&byte| byte & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(digits);
    element(INTEGER, &content)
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
    constructed(BIT_STRING, &[&[0], content])
}

pub fn utf8(text: &str) -> Vec<u8> {
    element(UTF8_STRING, text.as_bytes())
}

/// A `BMPString`, UTF-16 big-endian, under `tag`.
pub fn bmp(tag: u8, text: &str) -> Vec<u8> {
    let content: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    element(tag, &content)
}

/// `UTCTime` or `GeneralizedTime`, from its text.
pub fn utc_time(text: &str) -> Vec<u8> {
    element(UTC_TIME, text.as_bytes())
}

pub fn generalized_time(text: &str) -> Vec<u8> {
    element(GENERALIZED_TIME, text.as_bytes())
}
