//! Reading the endorsement key's certificate, which its manufacturer stored
//! in an NV index of the TPM (TCG EK Credential Profile 2.5, section 2.2.1).
//! Only the certificate of the ECC P-256 key is read, since that is the EK
//! [`crate::endorsement`] makes (template L-2). Its bytes are not trusted
//! here: what proves them is the manufacturer's signature, checked by the
//! caller. The certificate names one chip, so it is only checked on the
//! machine, never stored or reported.
//!
//! The TPM gives at most `TPM_PT_NV_BUFFER_MAX` bytes per `TPM2_NV_Read`, so
//! the certificate is read in [`pieces`].
//!
//! Attack: `fuzz tpm_responses`

use alloc::vec::Vec;

use adkos_bytes::be;

use super::{Command, MALFORMED, NV_READ, NV_READ_PUBLIC, OWNER, PASSWORD, Reader, body, plain_nv};
use crate::probe::{NO_SUCH_INDEX, properties, property_values};

/// The NV index of the ECC P-256 EK certificate.
pub const INDEX: u32 = 0x01c0_000a;
/// The largest certificate read. The profile fixes no size; EK
/// certificates hold about one kilobyte, and an index holds at most
/// `TPM_PT_NV_INDEX_MAX` bytes, 2048 on the TPMs seen so far.
pub const MAX_SIZE: u16 = 4096;
/// `TPM_PT_NV_BUFFER_MAX`.
const NV_BUFFER_MAX: u32 = 0x12c;
/// `TPMA_NV_WRITTEN`: the index holds data.
const WRITTEN: u32 = 1 << 29;

/// Asks how many bytes one `TPM2_NV_Read` can give, which [`buffer_max`]
/// reads.
#[must_use]
pub fn buffer_question() -> Vec<u8> {
    properties(NV_BUFFER_MAX, 1)
}

/// The fewest bytes a TPM may say one `TPM2_NV_Read` gives. Real TPMs give
/// hundreds; fewer would let one make a reader send thousands of commands.
pub const MIN_BUFFER: u16 = 64;

/// The bytes one `TPM2_NV_Read` gives, from the answer to
/// [`buffer_question`]: at least [`MIN_BUFFER`], and at most [`MAX_SIZE`].
pub fn buffer_max(response: &[u8]) -> Result<u16, u32> {
    match property_values(response, NV_BUFFER_MAX).as_deref() {
        Some(&[value]) if value >= u32::from(MIN_BUFFER) => {
            Ok(u16::try_from(value).map_or(MAX_SIZE, |value| value.min(MAX_SIZE)))
        }
        _ => Err(MALFORMED),
    }
}

/// `TPM2_NV_ReadPublic` of [`INDEX`], which [`stored_size`] reads.
#[must_use]
pub fn size_question() -> Vec<u8> {
    Command::new(false, NV_READ_PUBLIC).u32(INDEX).finish()
}

/// The size of the certificate in the answer to [`size_question`], or
/// `None` when the TPM holds none: no such index, or one never written.
/// An index larger than [`MAX_SIZE`], or empty, is malformed, as is an
/// answer without the index's name after its public area.
pub fn stored_size(response: &[u8]) -> Result<Option<u16>, u32> {
    let mut reader = match body(response) {
        Err(NO_SUCH_INDEX) => return Ok(None),
        answer => answer?,
    };
    let mut public = Reader(reader.sized().ok_or(MALFORMED)?);
    let (index, attributes, size) = public_area(&mut public).ok_or(MALFORMED)?;
    let named = reader.sized().is_some_and(|name| name.len() >= 2);
    if index != INDEX || !public.0.is_empty() || !named || !reader.0.is_empty() {
        return Err(MALFORMED);
    }
    if attributes & WRITTEN == 0 {
        return Ok(None);
    }
    if size == 0 || size > MAX_SIZE {
        return Err(MALFORMED);
    }
    Ok(Some(size))
}

/// The index, attributes and data size of a `TPMS_NV_PUBLIC`.
fn public_area(public: &mut Reader<'_>) -> Option<(u32, u32, u16)> {
    let index = public.u32()?;
    public.u16()?;
    let attributes = public.u32()?;
    public.sized()?;
    Some((index, attributes, public.u16()?))
}

/// The offset and length of each read that together cover `size` bytes,
/// each at most `buffer` bytes long; none when `buffer` is zero.
pub fn pieces(size: u16, buffer: u16) -> impl Iterator<Item = (u16, u16)> {
    let step = usize::from(buffer.max(1));
    (0..size)
        .step_by(step)
        .filter(move |_| buffer > 0)
        .map(move |offset| (offset, buffer.min(size.saturating_sub(offset))))
}

/// `TPM2_NV_Read` of `len` bytes of [`INDEX`] from `offset`, with the
/// owner hierarchy's empty password, as the profile lets anyone read it.
#[must_use]
pub fn read_piece(offset: u16, len: u16) -> Vec<u8> {
    Command::new(true, NV_READ)
        .u32(OWNER)
        .u32(INDEX)
        .authorized(PASSWORD)
        .u16(len)
        .u16(offset)
        .finish()
}

/// The bytes in the answer to a [`read_piece`] of `len` bytes, which must
/// be exactly that many.
pub fn piece(response: &[u8], len: u16) -> Result<&[u8], u32> {
    plain_nv(response).and_then(|bytes| {
        if bytes.len() == usize::from(len) {
            Ok(bytes)
        } else {
            Err(MALFORMED)
        }
    })
}

/// The certificate at the start of `stored`, without what follows its DER
/// `SEQUENCE`: some manufacturers size the index larger than the
/// certificate and pad it. Anything that does not start as a `SEQUENCE`
/// whose length fits is answered whole, for the chain check to refuse.
#[must_use]
pub fn without_padding(stored: &[u8]) -> &[u8] {
    let (header, len): (usize, usize) = match stored {
        [0x30, short, ..] if *short < 0x80 => (2, usize::from(*short)),
        [0x30, 0x81, len, ..] => (3, usize::from(*len)),
        [0x30, 0x82, high, low, ..] => (4, usize::from(be::u16([*high, *low]))),
        _ => return stored,
    };
    header
        .checked_add(len)
        .and_then(|end| stored.get(..end))
        .unwrap_or(stored)
}

#[cfg(test)]
mod tests;
