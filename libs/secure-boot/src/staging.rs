//! The staging partition: how the running system, which cannot write the
//! ESP or set firmware variables, hands the loader what to apply
//! ([installer](../../../docs/installer.md#staging)).
//!
//! It starts with two copies of a header, one sector each at
//! [`COPY_OFFSETS`]: the magic, a generation, the entries (kind, byte offset
//! in the partition, length and SHA-384 of each payload) and a SHA-384 of
//! all that. Each copy owns 4 KiB, so writing one never touches the other,
//! even on a disk of 4 KiB sectors. The rest is split in two halves, one for
//! each copy, so a writer puts the payloads in the half of the older copy,
//! flushes, then writes that copy's header: a power loss at any point
//! leaves the newer copy and its half whole.

use alloc::vec::Vec;

use adkos_crypto::sha384;

pub const MAGIC: &[u8; 14] = b"adkos-stage-1\0";
pub const SECTOR: usize = 512;
/// The bytes each header copy owns, of which its header fills the first
/// [`SECTOR`].
pub const COPY_SIZE: u64 = 4096;
/// Where the two header copies start, in bytes from the partition's start.
pub const COPY_OFFSETS: [u64; 2] = [0, COPY_SIZE];
/// Where the payload halves start: after both copies.
pub const PAYLOADS: u64 = 2 * COPY_SIZE;
/// The most entries a header holds.
pub const MAX_ENTRIES: usize = 4;
/// The longest payload, so a reader's buffer stays bounded whatever size
/// the partition claims.
pub const MAX_PAYLOAD: u32 = 2 << 20;
const SECTOR_BYTES: u64 = 512;
const GENERATION: usize = 4;
const ENTRY: usize = 1 + 8 + 4 + DIGEST;
const DIGEST: usize = 48;
const BODY: usize = MAGIC.len() + GENERATION + 1 + MAX_ENTRIES * ENTRY;
const _: () = assert!(BODY + DIGEST <= SECTOR && SECTOR as u64 == SECTOR_BYTES);

/// What a payload is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// The running loader with its Authenticode signature.
    SignedLoader = 1,
    /// The authenticated write of `db`.
    Database = 2,
    /// The authenticated write of `KEK`.
    KeyExchangeKey = 3,
    /// The authenticated write of `PK`.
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

/// One payload: where it lies in the partition, and its digest. The offset
/// is on a sector and the length at most [`MAX_PAYLOAD`].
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

    /// The byte just past the payload.
    fn end(&self) -> Option<u64> {
        self.offset.checked_add(u64::from(self.len))
    }
}

/// A header copy that decodes: which copy it is (0 or 1), its generation
/// and its entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub copy: usize,
    pub generation: u32,
    pub entries: Vec<Entry>,
}

/// The header with the highest generation among `copies`, the [`SECTOR`]
/// read at each of [`COPY_OFFSETS`] in a partition of `len` bytes; the
/// first on a tie. A copy counts only when it decodes and each payload lies
/// in its own half, on a sector, with a kind of its own and at most
/// [`MAX_PAYLOAD`] bytes. `None` when neither counts, as on a partition
/// never written.
#[must_use]
pub fn newest(copies: [&[u8]; 2], len: u64) -> Option<Header> {
    let mut newest: Option<Header> = None;
    for (copy, bytes) in copies.into_iter().enumerate() {
        let Some(header) = half(len, copy).and_then(|half| decode(copy, bytes, half)) else {
            continue;
        };
        if newest
            .as_ref()
            .is_none_or(|newest| header.generation > newest.generation)
        {
            newest = Some(header);
        }
    }
    newest
}

impl Header {
    /// Whether this header already holds `payloads`, of the same kinds in
    /// the same order: staging them again would write the same bytes.
    #[must_use]
    pub fn holds_all(&self, payloads: &[(Kind, &[u8])]) -> bool {
        self.entries.len() == payloads.len()
            && self
                .entries
                .iter()
                .zip(payloads)
                .all(|(entry, (kind, payload))| entry.kind == *kind && entry.holds(payload))
    }
}

/// A staging plan from [`stage`]: write each payload at its entry's offset,
/// flush, then write `header` at `header_offset` and flush.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    pub copy: usize,
    pub generation: u32,
    pub header_offset: u64,
    pub header: [u8; SECTOR],
    pub entries: Vec<Entry>,
}

/// What to write to stage `payloads` in a partition of `len` bytes whose
/// newest header, from [`newest`], is `newest`: the other copy, one
/// generation on, with the payloads one after another in its half, each
/// from a sector. `None` when there are more than [`MAX_ENTRIES`], two share
/// a kind, one is longer than [`MAX_PAYLOAD`], they do not fit in the half,
/// or the generation would wrap.
#[must_use]
pub fn stage(newest: Option<&Header>, len: u64, payloads: &[(Kind, &[u8])]) -> Option<Staged> {
    if payloads.len() > MAX_ENTRIES || repeats_a_kind(payloads, |(kind, _)| *kind) {
        return None;
    }
    let (copy, generation) = match newest {
        Some(header) => (other(header.copy), header.generation.checked_add(1)?),
        None => (0, 0),
    };
    let entries = place(payloads, half(len, copy)?)?;
    Some(Staged {
        copy,
        generation,
        header_offset: *COPY_OFFSETS.get(copy)?,
        header: encode(generation, &entries)?,
        entries,
    })
}

const fn other(copy: usize) -> usize {
    if copy == 0 { 1 } else { 0 }
}

/// The entries of `payloads` laid out from the start of the half `(start,
/// end)`, each from a sector; `None` when they do not fit.
fn place(payloads: &[(Kind, &[u8])], (start, end): (u64, u64)) -> Option<Vec<Entry>> {
    let mut offset = start;
    let mut entries = Vec::with_capacity(payloads.len());
    for &(kind, payload) in payloads {
        let entry = Entry {
            kind,
            offset,
            len: u32::try_from(payload.len()).ok()?,
            digest: sha384(payload),
        };
        if entry.len > MAX_PAYLOAD {
            return None;
        }
        offset = entry.end()?.checked_next_multiple_of(SECTOR_BYTES)?;
        entries.push(entry);
    }
    (offset <= end).then_some(entries)
}

/// Whether two of `items` have the same kind.
fn repeats_a_kind<T>(items: &[T], kind: impl Fn(&T) -> Kind) -> bool {
    items.iter().enumerate().any(|(at, item)| {
        items
            .iter()
            .take(at)
            .any(|earlier| kind(earlier) == kind(item))
    })
}

/// The byte range of the payload half of `copy` in a partition of `len`
/// bytes, from a sector to a sector.
fn half(len: u64, copy: usize) -> Option<(u64, u64)> {
    let sectors = len.checked_sub(PAYLOADS)? / SECTOR_BYTES / 2;
    let size = sectors.checked_mul(SECTOR_BYTES)?;
    let start = PAYLOADS.checked_add(size.checked_mul(u64::try_from(copy).ok()?)?)?;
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
    let (head, tail) = sector.split_at_mut(BODY);
    head.copy_from_slice(&body);
    tail.get_mut(..DIGEST)?.copy_from_slice(&sha384(&body));
    Some(sector)
}

fn decode(copy: usize, bytes: &[u8], (start, end): (u64, u64)) -> Option<Header> {
    let (body, rest) = bytes.split_at_checked(BODY)?;
    if rest.get(..DIGEST)? != sha384(body) {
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
        let well_placed = entry.offset >= start
            && entry.end()? <= end
            && entry.offset.is_multiple_of(SECTOR_BYTES)
            && entry.len <= MAX_PAYLOAD;
        if !well_placed {
            return None;
        }
        entries.push(entry);
        rest = next;
    }
    if repeats_a_kind(&entries, |entry| entry.kind) {
        return None;
    }
    Some(Header {
        copy,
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
