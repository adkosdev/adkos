//! The staging partition: how the running system, which cannot write the
//! ESP or set firmware variables, hands the loader what to apply
//! ([installer](../../../docs/installer.md#staging)).
//!
//! Its first two sectors are two copies of a header: the magic, a
//! generation, the entries (kind, byte offset in the partition, length and
//! SHA-384 of each payload) and a SHA-384 of all that. The rest is split in
//! two halves, one for each copy, so a writer puts the payloads in the half
//! of the older copy, flushes, then writes that copy's header: a power loss
//! at any point leaves the newer copy and its half whole.

use alloc::vec::Vec;

use adkos_crypto::sha384;

pub const MAGIC: &[u8; 14] = b"adkos-stage-1\0";
pub const SECTOR: usize = 512;
/// The sectors before the payload halves: the two header copies and room.
pub const HEADER_SECTORS: u64 = 8;
/// The most entries a header holds.
pub const MAX_ENTRIES: usize = 4;
const GENERATION: usize = 4;
const ENTRY: usize = 1 + 8 + 4 + DIGEST;
const DIGEST: usize = 48;
const BODY: usize = MAGIC.len() + GENERATION + 1 + MAX_ENTRIES * ENTRY;
const _: () = assert!(BODY + DIGEST <= SECTOR);

/// What a payload is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The running loader with its Authenticode signature.
    SignedLoader = 1,
    /// The authenticated writes of `db`, `KEK` and `PK`.
    Database = 2,
    KeyExchangeKey = 3,
    PlatformKey = 4,
}

impl Kind {
    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::SignedLoader),
            2 => Some(Self::Database),
            3 => Some(Self::KeyExchangeKey),
            4 => Some(Self::PlatformKey),
            _ => None,
        }
    }
}

/// One payload: where it lies in the partition, and its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: Kind,
    pub offset: u64,
    pub len: u32,
    pub digest: [u8; DIGEST],
}

impl Entry {
    /// Whether `payload`, read from [`Entry::offset`], is this entry's.
    #[must_use]
    pub fn holds(&self, payload: &[u8]) -> bool {
        payload.len() == self.len as usize && sha384(payload) == self.digest
    }
}

/// A header copy that decodes: its place (sector 0 or 1), generation and
/// entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub index: usize,
    pub generation: u32,
    pub entries: Vec<Entry>,
}

/// The header with the highest generation among the two copies in
/// `sectors`, the first two sectors of a partition of `len` bytes; the
/// first on a tie. A copy counts only when it decodes and each payload lies
/// in its own half. `None` when neither counts, as on a partition never
/// written.
#[must_use]
pub fn newest(sectors: &[u8], len: u64) -> Option<Header> {
    let (first, second) = sectors.split_at_checked(SECTOR)?;
    [first, second]
        .into_iter()
        .enumerate()
        .filter_map(|(index, copy)| decode(index, copy, half(len, index)?))
        .reduce(|best, next| {
            if next.generation > best.generation {
                next
            } else {
                best
            }
        })
}

/// What to write to stage `payloads` in a partition of `len` bytes whose
/// newest header is `newest`: each payload at its offset, then `header` at
/// sector `index`. `None` when the payloads do not fit in one half, there
/// are too many, two share a kind, or the generation would wrap.
#[must_use]
pub fn stage(newest: Option<&Header>, len: u64, payloads: &[(Kind, &[u8])]) -> Option<Staged> {
    if payloads.len() > MAX_ENTRIES
        || payloads.iter().enumerate().any(|(at, (kind, _))| {
            payloads
                .iter()
                .skip(at.saturating_add(1))
                .any(|(other, _)| other == kind)
        })
    {
        return None;
    }
    let (index, generation) = match newest {
        Some(header) => (
            usize::from(header.index == 0),
            header.generation.checked_add(1)?,
        ),
        None => (0, 0),
    };
    let (start, end) = half(len, index)?;
    let mut offset = start;
    let mut entries = Vec::with_capacity(payloads.len());
    for (kind, payload) in payloads {
        let size = u64::try_from(payload.len()).ok()?;
        entries.push(Entry {
            kind: *kind,
            offset,
            len: u32::try_from(payload.len()).ok()?,
            digest: sha384(payload),
        });
        offset = offset
            .checked_add(size)?
            .checked_next_multiple_of(SECTOR as u64)?;
    }
    if offset > end {
        return None;
    }
    let header = encode(generation, &entries)?;
    Some(Staged {
        index,
        header,
        entries,
    })
}

/// A staging plan from [`stage`]: write each payload at its entry's offset,
/// flush, then write `header` at sector `index` and flush.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    pub index: usize,
    pub header: [u8; SECTOR],
    pub entries: Vec<Entry>,
}

/// The byte range of the payload half of copy `index` in a partition of
/// `len` bytes, starting on a sector.
fn half(len: u64, index: usize) -> Option<(u64, u64)> {
    let sector = SECTOR as u64;
    let data = HEADER_SECTORS.checked_mul(sector)?;
    let sectors = len.checked_sub(data)?.checked_div(sector)?.checked_div(2)?;
    let size = sectors.checked_mul(sector)?;
    let start = data.checked_add(size.checked_mul(u64::try_from(index).ok()?)?)?;
    Some((start, start.checked_add(size)?))
}

fn encode(generation: u32, entries: &[Entry]) -> Option<[u8; SECTOR]> {
    let mut body = Vec::with_capacity(BODY);
    body.extend_from_slice(MAGIC);
    body.extend_from_slice(&generation.to_le_bytes());
    body.push(u8::try_from(entries.len()).ok()?);
    for entry in entries {
        body.push(entry.kind as u8);
        body.extend_from_slice(&entry.offset.to_le_bytes());
        body.extend_from_slice(&entry.len.to_le_bytes());
        body.extend_from_slice(&entry.digest);
    }
    body.resize(BODY, 0);
    let mut sector = [0; SECTOR];
    sector.get_mut(..BODY)?.copy_from_slice(&body);
    sector
        .get_mut(BODY..BODY + DIGEST)?
        .copy_from_slice(&sha384(&body));
    Some(sector)
}

fn decode(index: usize, copy: &[u8], (start, end): (u64, u64)) -> Option<Header> {
    let body = copy.get(..BODY)?;
    if copy.get(BODY..BODY + DIGEST)? != sha384(body) {
        return None;
    }
    let rest = body.strip_prefix(MAGIC)?;
    let (generation, rest) = rest.split_first_chunk::<GENERATION>()?;
    let (&count, mut rest) = rest.split_first()?;
    let count = usize::from(count);
    if count > MAX_ENTRIES {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let (fields, next) = rest.split_first_chunk::<ENTRY>()?;
        let entry = decode_entry(fields)?;
        let entry_end = entry.offset.checked_add(u64::from(entry.len))?;
        if entry.offset < start || entry_end > end {
            return None;
        }
        entries.push(entry);
        rest = next;
    }
    Some(Header {
        index,
        generation: u32::from_le_bytes(*generation),
        entries,
    })
}

fn decode_entry(fields: &[u8; ENTRY]) -> Option<Entry> {
    let (&kind, rest) = fields.split_first()?;
    let (offset, rest) = rest.split_first_chunk::<8>()?;
    let (len, rest) = rest.split_first_chunk::<4>()?;
    Some(Entry {
        kind: Kind::from_byte(kind)?,
        offset: u64::from_le_bytes(*offset),
        len: u32::from_le_bytes(*len),
        digest: *rest.first_chunk::<DIGEST>()?,
    })
}
