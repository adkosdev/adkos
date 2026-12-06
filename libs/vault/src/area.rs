//! The area at the start of an encrypted disk that holds its volume header,
//! format `adkos-crypt3`: two copies of eight sectors, each with the magic, a
//! generation, the header's length, the header and a SHA-384 checksum of all
//! that. A new header is written over the older copy only, so a write cut
//! short by a power loss leaves the other copy whole. The file system follows
//! the area.

use adkos_crypto::sha384;

use crate::volume::MAX_HEADER;

pub const MAGIC: &[u8] = b"adkos-crypt3\0";
pub const SECTOR: usize = 512;
pub const COPY_SECTORS: usize = 8;
pub const COPY: usize = COPY_SECTORS * SECTOR;
/// The sectors of the whole area, where the file system starts.
pub const SECTORS: usize = 2 * COPY_SECTORS;
const GENERATION: usize = 4;
const LENGTH: usize = 2;
const CHECKSUM: usize = 48;
const FIXED: usize = MAGIC.len() + GENERATION + LENGTH;
const _: () = assert!(FIXED + MAX_HEADER + CHECKSUM <= COPY);

/// The copy of the area that holds the newest header.
#[derive(Debug, PartialEq, Eq)]
pub struct Newest<'a> {
    /// The copy's place in the area: 0 or 1.
    pub index: usize,
    pub generation: u32,
    pub header: &'a [u8],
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
    let (&len, rest) = rest.split_first_chunk::<LENGTH>()?;
    let len = usize::from(u16::from_le_bytes(len));
    let (header, rest) = rest.split_at_checked(len).filter(|_| len <= MAX_HEADER)?;
    let checksum = rest.get(..CHECKSUM)?;
    let body = copy.get(..FIXED.checked_add(len)?)?;
    (sha384(body) == checksum).then_some((u32::from_le_bytes(generation), header))
}

/// The copy of `area` with the highest generation among those that decode,
/// the first on a tie.
#[must_use]
pub fn newest(area: &[u8; 2 * COPY]) -> Option<Newest<'_>> {
    let (first, second) = area.split_at(COPY);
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

/// Whether a sector read from the start of either copy begins the area.
#[must_use]
pub fn starts(sector: &[u8]) -> bool {
    sector.starts_with(MAGIC)
}

#[cfg(test)]
mod tests;
