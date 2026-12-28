//! A node of a directory, which spreads its names by the bits of their hash,
//! from the highest down.
//!
//! Attack: `fuzz fs_v7_structures`

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{BLOCK, Block, Refused, Reserved, ensure, half, put, zeros};
use crate::long;

const HEADER: usize = 16;
/// The bytes a leaf has for its entries.
pub const LEAF_BYTES: usize = BLOCK - HEADER;
/// The inode and the length before a name.
const ENTRY_HEADER: usize = 10;
/// The most bytes of a name.
pub const MAX_NAME: usize = 255;
/// The nodes an inner node leads to.
pub const FANOUT: usize = 256;
/// The bits of the hash an inner node takes.
const INNER_BITS: u8 = 8;
pub(super) const HASH_BITS: u8 = 64;

const LEAF: u8 = 1;
const INNER: u8 = 2;

/// The bytes of an encrypted name, a multiple of [`ENCRYPTED_STEP`].
const ENCRYPTED_NAME: core::ops::RangeInclusive<usize> = 64..=288;
const ENCRYPTED_STEP: usize = 32;

/// How a directory keeps its names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Naming {
    Clear,
    /// Encrypted under the directory's own key, which only `users` has.
    Encrypted,
}

impl Naming {
    /// Whether the format takes the bytes of `name` in such a directory.
    #[must_use]
    pub fn takes(self, name: &[u8]) -> bool {
        match self {
            Self::Clear => is_name(name),
            Self::Encrypted => {
                ENCRYPTED_NAME.contains(&name.len()) && name.len().is_multiple_of(ENCRYPTED_STEP)
            }
        }
    }
}

/// The highest bits of a hash, which every name below a node shares.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Prefix {
    len: u8,
    bits: u64,
}

impl Prefix {
    /// The first `len` bits of `hash`, 64 at most.
    #[must_use]
    pub fn of(hash: u64, len: u8) -> Self {
        let rest = HASH_BITS.saturating_sub(len);
        let mask = u64::MAX.checked_shl(u32::from(rest)).unwrap_or(0);
        Self {
            len: HASH_BITS.min(len),
            bits: hash & mask,
        }
    }

    /// How many bits are shared.
    #[must_use]
    pub const fn len(self) -> u8 {
        self.len
    }

    /// Whether nothing is shared, as in node 0.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Whether `hash` starts with these bits.
    #[must_use]
    pub fn leads(self, hash: u64) -> bool {
        Self::of(hash, self.len) == self
    }

    /// These bits and one more, for each value of it; `None` when all are
    /// shared already.
    #[must_use]
    pub fn halves(self) -> Option<[Self; 2]> {
        let len = self.len.checked_add(1).filter(|len| *len <= HASH_BITS)?;
        let bit = 1_u64.checked_shl(u32::from(HASH_BITS.saturating_sub(len)))?;
        Some([self.bits, self.bits | bit].map(|bits| Self { len, bits }))
    }

    /// The place in an inner node that shares `above` bits of what `hash`
    /// leads to.
    #[must_use]
    pub fn place(hash: u64, above: u8) -> usize {
        let shift = HASH_BITS.saturating_sub(INNER_BITS).saturating_sub(above);
        ((hash >> shift) & 0xff) as usize
    }
}

/// A name and the inode it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub inode: u64,
    pub name: Box<[u8]>,
}

impl Entry {
    /// The bytes the entry takes in a leaf.
    #[must_use]
    pub const fn stored_len(&self) -> usize {
        ENTRY_HEADER.saturating_add(self.name.len())
    }
}

/// A node with the bits that everything below it shares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub prefix: Prefix,
    pub content: Content,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Leaf(Vec<Entry>),
    /// The logical block of the node each value of the next bits leads to.
    Inner(Box<[u64; FANOUT]>),
}

impl Node {
    /// The node in `raw` of a directory that keeps names as `naming` says and
    /// spreads them by `hash`.
    ///
    /// # Errors
    ///
    /// [`Refused::Corrupt`] when it breaks a rule of the format or holds a name
    /// that belongs in another node.
    pub fn decode(
        raw: &Block,
        naming: Naming,
        reserved: Reserved,
        hash: impl Fn(&[u8]) -> u64,
    ) -> Result<Self, Refused> {
        let (bits, used) = (long::<8, _>(raw), usize::from(half::<2, _>(raw)));
        let prefix = Prefix::of(bits, raw[1]);
        ensure(prefix.len == raw[1] && prefix.bits == bits)?;
        reserved.check(&raw[4..8])?;
        let content = match raw[0] {
            LEAF => {
                let belongs = |name: &[u8]| naming.takes(name) && prefix.leads(hash(name));
                Content::Leaf(leaf_entries(raw, used, belongs)?)
            }
            INNER => {
                ensure(used == 0 && prefix.len < HASH_BITS)?;
                ensure(prefix.len.is_multiple_of(INNER_BITS))?;
                let (places, rest) = raw[HEADER..].split_at(FANOUT * 8);
                reserved.check(rest)?;
                Content::Inner(children(places)?)
            }
            _ => return Err(Refused::Corrupt),
        };
        Ok(Self { prefix, content })
    }

    /// The bytes of the node; `None` when its entries do not fit.
    #[must_use]
    pub fn encode(&self) -> Option<Box<Block>> {
        let mut block = zeros();
        let raw = &mut *block;
        raw[1] = self.prefix.len;
        put::<8, 8, _>(raw, self.prefix.bits.to_le_bytes());
        match &self.content {
            Content::Leaf(entries) => {
                raw[0] = LEAF;
                let used = put_entries(raw, entries)?;
                put::<2, 2, _>(raw, u16::try_from(used).ok()?.to_le_bytes());
            }
            Content::Inner(children) => {
                raw[0] = INNER;
                let places = raw[HEADER..].as_chunks_mut().0;
                for (place, child) in places.iter_mut().zip(children.iter()) {
                    *place = child.to_le_bytes();
                }
            }
        }
        Some(block)
    }

    /// Whether a leaf has room for one more entry of `len` bytes.
    #[must_use]
    pub fn has_room(&self, len: usize) -> bool {
        let Content::Leaf(entries) = &self.content else {
            return false;
        };
        let used = entries.iter().map(Entry::stored_len).sum::<usize>();
        used.saturating_add(len) <= LEAF_BYTES
    }

    /// The two leaves that take the entries of a full one, by the next bit of
    /// their `hash`; `None` for an inner node, or when they share every bit.
    #[must_use]
    pub fn split(self, hash: impl Fn(&[u8]) -> u64) -> Option<[Self; 2]> {
        let [low, high] = self.prefix.halves()?;
        let Content::Leaf(entries) = self.content else {
            return None;
        };
        let (upper, lower): (Vec<_>, Vec<_>) = entries
            .into_iter()
            .partition(|entry| high.leads(hash(&entry.name)));
        Some([(low, lower), (high, upper)].map(|(prefix, entries)| Self {
            prefix,
            content: Content::Leaf(entries),
        }))
    }
}

/// The places of an inner node that shares `above` bits which lead to a leaf
/// that shares `leaf`; `None` when that leaf cannot hang from it.
#[must_use]
pub fn places(above: Prefix, leaf: Prefix) -> Option<core::ops::Range<usize>> {
    let own = leaf.len.checked_sub(above.len)?;
    if !above.leads(leaf.bits) || !(1..=INNER_BITS).contains(&own) {
        return None;
    }
    let first = Prefix::place(leaf.bits, above.len);
    let count = 1_usize.checked_shl(u32::from(INNER_BITS.saturating_sub(own)))?;
    Some(first..first.checked_add(count)?)
}

/// The entries in the first `used` bytes of a leaf, when only zeros follow and
/// each name is there once and `belongs` here.
fn leaf_entries(
    raw: &Block,
    used: usize,
    belongs: impl Fn(&[u8]) -> bool,
) -> Result<Vec<Entry>, Refused> {
    let (mut rest, free) = raw[HEADER..]
        .split_at_checked(used)
        .ok_or(Refused::Corrupt)?;
    ensure(free.iter().all(|byte| *byte == 0))?;
    let mut entries: Vec<Entry> = Vec::new();
    while !rest.is_empty() {
        let (header, tail) = rest
            .split_first_chunk::<ENTRY_HEADER>()
            .ok_or(Refused::Corrupt)?;
        let len = usize::from(half::<8, _>(header));
        let (name, tail) = tail.split_at_checked(len).ok_or(Refused::Corrupt)?;
        let inode = long::<0, _>(header);
        ensure(inode != 0 && belongs(name))?;
        ensure(entries.iter().all(|entry| *entry.name != *name))?;
        entries.push(Entry {
            inode,
            name: name.into(),
        });
        rest = tail;
    }
    Ok(entries)
}

/// Writes `entries` one after another and gives the bytes they take, or `None`
/// when they do not fit.
fn put_entries(raw: &mut Block, entries: &[Entry]) -> Option<usize> {
    let mut rest = &mut raw[HEADER..];
    for entry in entries {
        let (header, tail) = rest.split_first_chunk_mut::<ENTRY_HEADER>()?;
        put::<0, 8, _>(header, entry.inode.to_le_bytes());
        put::<8, 2, _>(header, u16::try_from(entry.name.len()).ok()?.to_le_bytes());
        let (name, tail) = tail.split_at_mut_checked(entry.name.len())?;
        name.copy_from_slice(&entry.name);
        rest = tail;
    }
    LEAF_BYTES.checked_sub(rest.len())
}

fn children(places: &[u8]) -> Result<Box<[u64; FANOUT]>, Refused> {
    let mut children = Box::new([0; FANOUT]);
    for (child, place) in children.iter_mut().zip(places.as_chunks::<8>().0) {
        *child = long::<0, _>(place);
        ensure(*child != 0)?;
    }
    Ok(children)
}

/// Whether the format takes `name`: 1 to 255 bytes of UTF-8 without `/` or
/// control characters, and never `.` or `..`.
#[must_use]
pub fn is_name(name: &[u8]) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name != b"."
        && name != b".."
        && core::str::from_utf8(name)
            .is_ok_and(|name| !name.chars().any(|c| c == '/' || c.is_control()))
}

#[cfg(test)]
mod tests;
