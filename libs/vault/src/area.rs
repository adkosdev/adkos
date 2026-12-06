//! The start of a disk that `files` serves, and the header area of an
//! encrypted one, format `adkos-crypt3`: two copies of eight sectors, each
//! with the magic, a generation, the header's length, the header and a
//! SHA-384 checksum of all that. A reader takes the whole copy with the
//! highest generation, so a header can be replaced by writing over the older
//! copy alone and survive a power loss in the middle of the write. A writer
//! must not wrap the generation. The file system follows the area.

use adkos_crypto::sha384;

use crate::volume::MAX_HEADER;

/// The magic that starts each copy of the header area.
pub const MAGIC: &[u8] = b"adkos-crypt3\0";
/// The magic of the previous format, `adkos-crypt2`: one copy of the header
/// over the first eight sectors, then the file system. It is still opened.
pub const PREVIOUS: &[u8] = b"adkos-crypt2\0";
/// The magic of the first format, whose key came from the TPM alone: refused.
pub const FIRST: &[u8] = b"adkos-crypt\0";
/// The magic of a disk to format encrypted.
pub const SCRATCH: &[u8] = b"adkos-scratch";
/// The start of a plain `adkfs` superblock, which rules out the second copy:
/// that sector lies in the plain file system's journal, where a program's
/// data may land.
const PLAIN: &[u8] = b"adkfs\0";
pub const SECTOR: usize = 512;
/// The sectors of one copy, and of the previous format's single header.
pub const COPY_SECTORS: usize = 8;
pub const COPY: usize = COPY_SECTORS * SECTOR;
/// The sectors of the whole area, where the file system starts.
pub const SECTORS: usize = 2 * COPY_SECTORS;
const GENERATION: usize = 4;
const LENGTH: usize = 2;
const CHECKSUM: usize = 48;
const FIXED: usize = MAGIC.len() + GENERATION + LENGTH;
const _: () = assert!(FIXED + MAX_HEADER + CHECKSUM <= COPY);
const _: () = assert!(PREVIOUS.len() + LENGTH + MAX_HEADER <= COPY);

/// What a disk holds, from its first [`SECTORS`] sectors.
#[derive(Debug, PartialEq, Eq)]
pub enum Kind<'a> {
    /// To be formatted encrypted, in the current format.
    Scratch,
    /// An encrypted volume in the current format, with its newest header.
    Current(Newest<'a>),
    /// An encrypted volume in the previous format, with its header, or
    /// `None` when it does not fit.
    Previous(Option<&'a [u8]>),
    /// An encrypted volume in the first format.
    First,
    /// Anything else: mounted unencrypted if it holds a file system.
    Plain,
}

/// The copy of the area that holds the newest header.
#[derive(Debug, PartialEq, Eq)]
pub struct Newest<'a> {
    /// The copy's place in the area: 0 or 1.
    pub index: usize,
    pub generation: u32,
    pub header: &'a [u8],
}

/// What a disk starting with `start`, its first [`SECTORS`] sectors, holds.
/// A current volume whose first
/// copy is damaged is still found by its second, unless the first sector is
/// a plain superblock.
#[must_use]
pub fn kind(start: &[u8]) -> Kind<'_> {
    if start.starts_with(FIRST) {
        return Kind::First;
    }
    if start.starts_with(SCRATCH) {
        return Kind::Scratch;
    }
    if let Some(rest) = start.strip_prefix(PREVIOUS) {
        return Kind::Previous(sized(rest));
    }
    match newest(start) {
        Some(newest) if newest.index == 0 || !start.starts_with(PLAIN) => Kind::Current(newest),
        _ => Kind::Plain,
    }
}

/// The header behind its two-byte length, or `None` past [`MAX_HEADER`].
fn sized(bytes: &[u8]) -> Option<&[u8]> {
    let (&len, rest) = bytes.split_first_chunk::<LENGTH>()?;
    let len = usize::from(u16::from_le_bytes(len));
    rest.get(..len).filter(|_| len <= MAX_HEADER)
}

/// The area of a new volume: both copies hold `header` at generation 0;
/// `None` past [`MAX_HEADER`].
#[must_use]
pub fn new(header: &[u8]) -> Option<[u8; 2 * COPY]> {
    let copy = encode(0, header)?;
    let mut area = [0; 2 * COPY];
    let (first, second) = area.split_at_mut(COPY);
    first.copy_from_slice(&copy);
    second.copy_from_slice(&copy);
    Some(area)
}

/// The copy that replaces the header of `newest`: its first sector in the
/// area, the older copy's, and its bytes at the next generation; `None` past
/// [`MAX_HEADER`] or the last generation.
#[must_use]
pub fn replace(newest: &Newest<'_>, header: &[u8]) -> Option<(usize, [u8; COPY])> {
    let generation = newest.generation.checked_add(1)?;
    let older = if newest.index == 0 { COPY_SECTORS } else { 0 };
    Some((older, encode(generation, header)?))
}

/// One copy: the magic, `generation`, the length of `header`, `header` and
/// the checksum, then zeros; `None` past [`MAX_HEADER`].
#[must_use]
pub fn encode(generation: u32, header: &[u8]) -> Option<[u8; COPY]> {
    let len = u16::try_from(header.len())
        .ok()
        .filter(|_| header.len() <= MAX_HEADER)?;
    let body = [MAGIC, &generation.to_le_bytes(), &len.to_le_bytes(), header].concat();
    let mut copy = [0; COPY];
    let (start, rest) = copy.split_at_mut_checked(body.len())?;
    start.copy_from_slice(&body);
    rest.get_mut(..CHECKSUM)?.copy_from_slice(&sha384(&body));
    Some(copy)
}

/// The generation and header of a copy whose magic, length and checksum
/// hold.
#[must_use]
pub fn decode(copy: &[u8]) -> Option<(u32, &[u8])> {
    let rest = copy.strip_prefix(MAGIC)?;
    let (&generation, rest) = rest.split_first_chunk::<GENERATION>()?;
    let header = sized(rest)?;
    let body = copy.get(..FIXED.checked_add(header.len())?)?;
    let checksum = copy.get(body.len()..body.len().checked_add(CHECKSUM)?)?;
    (sha384(body) == checksum).then_some((u32::from_le_bytes(generation), header))
}

/// The copy of `area` with the highest generation among those that decode,
/// the first on a tie.
#[must_use]
pub fn newest(area: &[u8]) -> Option<Newest<'_>> {
    let (first, second) = area.split_at_checked(COPY)?;
    [first, second]
        .into_iter()
        .enumerate()
        .filter_map(|(index, copy)| {
            decode(copy).map(|(generation, header)| Newest {
                index,
                generation,
                header,
            })
        })
        .reduce(|best, next| {
            if next.generation > best.generation {
                next
            } else {
                best
            }
        })
}

#[cfg(test)]
mod tests;
