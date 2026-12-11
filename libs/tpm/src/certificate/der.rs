//! A strict reader of DER (ITU-T X.690): tags of one byte, definite lengths
//! in their shortest form and of at most two bytes, and every length within
//! the bytes left. Nothing is decoded recursively: each caller walks the
//! fixed depth of the structure it expects, so nesting is bounded by the
//! code, not by the input.

pub(super) const INTEGER: u8 = 0x02;
pub(super) const BIT_STRING: u8 = 0x03;
pub(super) const NULL: u8 = 0x05;
pub(super) const OID: u8 = 0x06;
pub(super) const UTF8_STRING: u8 = 0x0c;
pub(super) const PRINTABLE_STRING: u8 = 0x13;
pub(super) const SEQUENCE: u8 = 0x30;
pub(super) const SET: u8 = 0x31;
/// `[0]`, constructed: the version of a `TBSCertificate`.
pub(super) const VERSION: u8 = 0xa0;
/// The low bits of a tag that announce a tag number in the bytes after it.
const LONG_TAG: u8 = 0x1f;

/// One element: its tag, its content and all its bytes, tag and length
/// included.
#[derive(Clone, Copy, Debug)]
pub(super) struct Element<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub whole: &'a [u8],
}

/// The elements left to read, one after another.
#[derive(Clone, Copy, Debug)]
pub(super) struct Der<'a>(pub &'a [u8]);

impl<'a> Der<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The next element, or `None` when the bytes left do not start with a
    /// well-formed one.
    pub fn element(&mut self) -> Option<Element<'a>> {
        let start = self.0;
        let (&tag, rest) = start.split_first()?;
        if tag & LONG_TAG == LONG_TAG {
            return None;
        }
        let (len, rest) = length(rest)?;
        let header = start.len().checked_sub(rest.len())?;
        let (whole, rest) = start.split_at_checked(header.checked_add(len)?)?;
        self.0 = rest;
        Some(Element {
            tag,
            content: whole.get(header..)?,
            whole,
        })
    }

    /// The content of the next element, which must have the tag `tag`.
    pub fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.tagged(tag).map(|element| element.content)
    }

    /// The whole of the next element, which must have the tag `tag`.
    pub fn expect_whole(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.tagged(tag).map(|element| element.whole)
    }

    fn tagged(&mut self, tag: u8) -> Option<Element<'a>> {
        self.element().filter(|element| element.tag == tag)
    }

    /// `Some` when nothing is left.
    pub fn finish(self) -> Option<()> {
        self.is_empty().then_some(())
    }
}

/// A definite length in its shortest form, and the bytes after it.
fn length(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    match first {
        0..=0x7f => Some((usize::from(first), rest)),
        0x81 => {
            let (&len, rest) = rest.split_first()?;
            (len >= 0x80).then_some((usize::from(len), rest))
        }
        0x82 => {
            let (len, rest) = rest.split_first_chunk::<2>()?;
            let len = u16::from_be_bytes(*len);
            (len >= 0x100).then_some((usize::from(len), rest))
        }
        _ => None,
    }
}
