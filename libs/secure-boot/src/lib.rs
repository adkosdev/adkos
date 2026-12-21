#![allow(clippy::disallowed_methods, reason = "moving to adkos-bytes")]
//! What a machine needs to sign its own loader for UEFI Secure Boot and
//! enroll its own key, with the private key kept in the TPM: the
//! Authenticode hash of a PE32+ image ([`authenticode_sha256`]), the key's
//! self-signed certificate and the signature appended to an image
//! ([`SecureBootKey`], [`image_digest`]), and the authenticated writes of
//! `PK`, `KEK` and `db` ([`Update`], holding the signature lists that
//! [`certificate_list`] and [`hash_list`] make), and the loader the
//! firmware measured ([`measured`]), put together in what a machine stages
//! to enrol its key ([`enrol`]). The crate holds no private
//! key: it hands out each SHA-256 digest for the TPM to sign and builds the
//! result around the signature.
//!
//! The Authenticode hash is the one UEFI checks against `db` and `dbx` and
//! a signature covers (Microsoft's "Windows Authenticode Portable
//! Executable Signature Format", "Calculating the PE Image Hash"): the
//! headers without the checksum and the certificate table entry, each
//! section's raw data in file order, then any data after the sections, up
//! to the certificate table.
//!
//! Crypto: wraps adkos-crypto
//!
//! Attack: `mutants libs/secure-boot/src/*.rs`
#![no_std]
#![forbid(unsafe_code)]

#[expect(
    unused_imports,
    reason = "`vec!` is for cargo-mutants, which replaces a body that returns a `Vec` with one"
)]
#[macro_use]
extern crate alloc;

use alloc::vec::Vec;

use adkos_crypto::Sha256;

pub use sign::{RSA_SIZE, SecureBootKey, image_digest};
pub use variable::{
    ATTRIBUTES, ENROLMENT_TIME, Time, Update, Variable, certificate_list, hash_list,
};

mod der;
pub mod enrol;
pub mod measured;
pub mod replay;
mod sign;
pub mod staging;
mod variable;

const DOS_SIGNATURE: &[u8; 2] = b"MZ";
/// `e_lfanew`: where the PE signature starts.
const NEW_HEADER_AT: usize = 0x3c;
const SIGNATURE: &[u8; 4] = b"PE\0\0";
const COFF_SIZE: usize = 20;
/// `NumberOfSections` and `SizeOfOptionalHeader`, in the COFF header.
const SECTION_COUNT_AT: usize = 2;
const OPTIONAL_SIZE_AT: usize = 16;
/// The magic of a PE32+ optional header.
const PE32_PLUS: u16 = 0x20b;
const SIZE_OF_HEADERS_AT: usize = 60;
const CHECKSUM_AT: usize = 64;
const DIRECTORY_COUNT_AT: usize = 108;
/// The certificate table: the fifth data directory, an offset and a size.
const CERTIFICATES_AT: usize = 112 + 4 * 8;
const SECTION_SIZE: usize = 40;
/// `SizeOfRawData` and `PointerToRawData`, in a section header.
const RAW_SIZE_AT: usize = 16;
const RAW_POINTER_AT: usize = 20;

/// The SHA-256 Authenticode hash of `image`, or `None` when it is not a
/// PE32+ image with a certificate table entry, whose headers and sections
/// lie inside it and whose certificate table, if any, ends it after the
/// sections.
#[must_use]
pub fn authenticode_sha256(image: &[u8]) -> Option<[u8; 32]> {
    let layout = Layout::of(image)?;
    let mut hash = Sha256::new();
    hash.update(image.get(..layout.checksum)?);
    hash.update(image.get(layout.checksum.checked_add(4)?..layout.certificates)?);
    hash.update(image.get(layout.certificates.checked_add(8)?..layout.headers)?);
    let mut hashed = layout.headers;
    for (start, size) in layout.sections {
        let end = start.checked_add(size)?;
        hash.update(image.get(start..end)?);
        hashed = hashed.checked_add(size)?;
    }
    hash.update(image.get(hashed..layout.signed_end)?);
    Some(hash.finish())
}

/// Where the certificate table entry of `image` lies, when it is a PE32+
/// image this crate can hash and has no certificate table yet.
fn unsigned_certificate_entry(image: &[u8]) -> Option<usize> {
    let layout = Layout::of(image)?;
    (layout.signed_end == image.len()).then_some(layout.certificates)
}

/// Where the parts of a PE32+ image that the hash skips or covers lie.
struct Layout {
    checksum: usize,
    certificates: usize,
    headers: usize,
    /// Where the certificate table starts, or the image's length without one.
    signed_end: usize,
    /// Each section's raw data, as an offset and a size, in file order.
    sections: Vec<(usize, usize)>,
}

impl Layout {
    /// Where the headers and the last section's raw data end.
    fn image_end(&self) -> Option<usize> {
        self.sections
            .iter()
            .map(|&(start, size)| start.checked_add(size))
            .try_fold(self.headers, |end, section| Some(end.max(section?)))
    }

    fn of(image: &[u8]) -> Option<Self> {
        if image.get(..2)? != DOS_SIGNATURE {
            return None;
        }
        let pe = usize::try_from(u32_at(image, NEW_HEADER_AT)?).ok()?;
        if image.get(pe..pe.checked_add(4)?)? != SIGNATURE {
            return None;
        }
        let coff = pe.checked_add(4)?;
        let section_count = usize::from(u16_at(image, coff.checked_add(SECTION_COUNT_AT)?)?);
        let optional_size = usize::from(u16_at(image, coff.checked_add(OPTIONAL_SIZE_AT)?)?);
        let optional = coff.checked_add(COFF_SIZE)?;
        if u16_at(image, optional)? != PE32_PLUS
            || u32_at(image, optional.checked_add(DIRECTORY_COUNT_AT)?)? < 5
            || optional_size < CERTIFICATES_AT.checked_add(8)?
        {
            return None;
        }
        let certificates = optional.checked_add(CERTIFICATES_AT)?;
        let signed_end = signed_end(image, certificates)?;
        let table = optional.checked_add(optional_size)?;
        let mut sections = (0..section_count)
            .map(|index| section(image, table.checked_add(index.checked_mul(SECTION_SIZE)?)?))
            .collect::<Option<Vec<_>>>()?;
        sections.retain(|&(_, size)| size != 0);
        sections.sort_unstable();
        let headers =
            usize::try_from(u32_at(image, optional.checked_add(SIZE_OF_HEADERS_AT)?)?).ok()?;
        (headers >= certificates.checked_add(8)? && headers <= image.len()).then_some(Self {
            checksum: optional.checked_add(CHECKSUM_AT)?,
            certificates,
            headers,
            signed_end,
            sections,
        })
    }
}

/// Where the certificate table that the directory entry at `at` names
/// starts, which must end the image, or the image's length without one.
fn signed_end(image: &[u8], at: usize) -> Option<usize> {
    let offset = usize::try_from(u32_at(image, at)?).ok()?;
    let size = usize::try_from(u32_at(image, at.checked_add(4)?)?).ok()?;
    if size == 0 {
        return Some(image.len());
    }
    (offset.checked_add(size)? == image.len()).then_some(offset)
}

/// The raw data of the section header at `at`: `PointerToRawData` and
/// `SizeOfRawData`.
fn section(image: &[u8], at: usize) -> Option<(usize, usize)> {
    let size = usize::try_from(u32_at(image, at.checked_add(RAW_SIZE_AT)?)?).ok()?;
    let start = usize::try_from(u32_at(image, at.checked_add(RAW_POINTER_AT)?)?).ok()?;
    Some((start, size))
}

fn u16_at(image: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*image.get(at..)?.first_chunk()?))
}

fn u32_at(image: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*image.get(at..)?.first_chunk()?))
}

#[cfg(test)]
mod tests;
