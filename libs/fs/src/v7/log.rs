//! A logical commit: a block of the log with a few small changes, each an
//! entry that says what to do with the files, not which blocks change.
//!
//! Attack: `fuzz fs_v7_structures`

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::crypt::{Keys, NO_TAG, Tag};
use super::directory::{Entry as Named, Naming};
use super::extents::Owner;
use super::groups::Space;
use super::inode::{EXTENT, Extent, FILE_KEY, INODE, Kind, MAX_FILE_BLOCKS};
use super::journal::MAGIC;
use super::{BLOCK, Block, MAX_FILE, Refused, Reserved, TAG, copy, ensure, half, put, zeros};
use crate::{field, long, word};

const LOGICAL_COMMIT: u8 = 2;
/// Where the entries start.
const ENTRIES: usize = 64;
const OWN_TAG: usize = 32;
/// The most bytes of entries of a logical commit.
pub const LOG_BYTES: usize = BLOCK - ENTRIES;

const SET: u8 = 1;
const ADD_EXTENT: u8 = 2;
const FREE_RANGE: u8 = 3;
const MAKE: u8 = 4;
const ADD_NAME: u8 = 5;
const REMOVE_NAME: u8 = 6;
const FREE: u8 = 7;

/// Which logical commit a block is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// From 0 after each block commit.
    pub sequence: u32,
    /// The generation of the superblock it changes.
    pub generation: u64,
}

/// The block of the log at `place` with `entries`, and its tag; `None` when
/// they do not fit.
pub(super) fn encode(
    place: Place,
    entries: &[u8],
    before: &Tag,
    keys: &Keys,
) -> Option<(Box<Block>, Tag)> {
    let mut block = zeros();
    let raw = &mut *block;
    put::<0, 8, _>(raw, MAGIC);
    raw[8] = LOGICAL_COMMIT;
    put::<10, 2, _>(raw, u16::try_from(entries.len()).ok()?.to_le_bytes());
    put::<12, 4, _>(raw, place.sequence.to_le_bytes());
    put::<16, 8, _>(raw, place.generation.to_le_bytes());
    let bytes = raw[ENTRIES..].get_mut(..entries.len())?;
    bytes.copy_from_slice(entries);
    let tag = keys.log_tag(before, raw);
    put::<OWN_TAG, TAG, _>(raw, tag);
    Some((block, tag))
}

/// The tag of `raw` when it is the block of the log at `place`, after the one
/// of the tag `before`.
pub(super) fn check(raw: &Block, place: Place, before: &Tag, keys: &Keys) -> Option<Tag> {
    let found = Place {
        sequence: word::<12, _>(raw),
        generation: long::<16, _>(raw),
    };
    let tag = field::<OWN_TAG, TAG, _>(raw);
    let mut without_tag = copy(raw);
    put::<OWN_TAG, TAG, _>(&mut without_tag, NO_TAG);
    let is_next = raw[..8] == MAGIC
        && raw[8] == LOGICAL_COMMIT
        && found == place
        && adkos_crypto::same_bytes(&keys.log_tag(before, &without_tag), &tag);
    is_next.then_some(tag)
}

/// The entries of the block `raw` of the log, of a volume of this `space`.
///
/// # Errors
///
/// [`Refused::Corrupt`] when one breaks a rule of the format.
pub fn decode(raw: &Block, space: Space, reserved: Reserved) -> Result<Vec<Entry>, Refused> {
    reserved.check(&raw[9..10])?;
    reserved.check(&raw[24..OWN_TAG])?;
    let used = usize::from(half::<10, _>(raw));
    let (mut left, rest) = raw[ENTRIES..]
        .split_at_checked(used)
        .ok_or(Refused::Corrupt)?;
    reserved.check(rest)?;
    let mut entries = Vec::new();
    while !left.is_empty() {
        let (header, after) = left.split_first_chunk::<8>().ok_or(Refused::Corrupt)?;
        reserved.check(&header[1..2])?;
        reserved.check(&header[4..])?;
        let len = usize::from(half::<2, _>(header));
        let (body, after) = after.split_at_checked(len).ok_or(Refused::Corrupt)?;
        entries.push(Entry::decode(header[0], body, space, reserved)?);
        left = after;
    }
    Ok(entries)
}

/// The most inodes that the inode file may have room for.
const MAX_INODES: u64 = MAX_FILE / INODE as u64;

/// One change to the files of the volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Sets the size and the dates of an inode.
    Set {
        owner: Owner,
        /// 0 for a directory, whose names say its size.
        size: u64,
        created: u64,
        content_changed: u64,
        inode_changed: u64,
    },
    /// Adds an extent to the file of the inode, with the tag of each block,
    /// zeros when they were never written.
    AddExtent {
        inode: u64,
        extent: Extent,
        tags: Vec<Tag>,
    },
    /// Frees `blocks` of the file from its block `logical` on.
    FreeRange {
        inode: u64,
        logical: u64,
        blocks: u64,
    },
    Make {
        owner: Owner,
        created: u64,
        kind: Kind,
        key: [u8; FILE_KEY],
    },
    AddName {
        directory: u64,
        name: Named,
    },
    RemoveName {
        directory: u64,
        name: Named,
    },
    /// Frees an inode, which has no extents left.
    Free(Owner),
}

impl Entry {
    /// Adds the bytes of the entry to `entries`.
    pub fn encode(&self, entries: &mut Vec<u8>) {
        let mut body = Vec::new();
        let kind = match self {
            Self::Set {
                owner,
                size,
                created,
                content_changed,
                inode_changed,
            } => {
                push(&mut body, &[owner.inode, owner.generation, *size]);
                push(&mut body, &[*created, *content_changed, *inode_changed]);
                SET
            }
            Self::AddExtent {
                inode,
                extent,
                tags,
            } => {
                push(&mut body, &[*inode]);
                body.extend_from_slice(&extent.encode());
                body.extend_from_slice(tags.as_flattened());
                ADD_EXTENT
            }
            Self::FreeRange {
                inode,
                logical,
                blocks,
            } => {
                push(&mut body, &[*inode, *logical, *blocks]);
                FREE_RANGE
            }
            Self::Make {
                owner,
                created,
                kind,
                key,
            } => {
                push(&mut body, &[owner.inode, owner.generation, *created]);
                push(&mut body, &[u64::from(kind.code())]);
                body.extend_from_slice(key);
                MAKE
            }
            Self::AddName { directory, name } | Self::RemoveName { directory, name } => {
                push(&mut body, &[*directory, name.inode]);
                body.extend_from_slice(&name.name);
                if matches!(self, Self::AddName { .. }) {
                    ADD_NAME
                } else {
                    REMOVE_NAME
                }
            }
            Self::Free(owner) => {
                push(&mut body, &[owner.inode, owner.generation]);
                FREE
            }
        };
        let len = u16::try_from(body.len()).unwrap_or(u16::MAX).to_le_bytes();
        entries.extend_from_slice(&[kind, 0, len[0], len[1], 0, 0, 0, 0]);
        entries.extend_from_slice(&body);
    }

    fn decode(kind: u8, body: &[u8], space: Space, reserved: Reserved) -> Result<Self, Refused> {
        let entry = match kind {
            SET => {
                let body = whole::<48>(body)?;
                Self::Set {
                    owner: owner(field::<0, 16, _>(body)),
                    size: long::<16, _>(body),
                    created: long::<24, _>(body),
                    content_changed: long::<32, _>(body),
                    inode_changed: long::<40, _>(body),
                }
            }
            ADD_EXTENT => {
                let (start, tags) = split::<{ 8 + EXTENT }>(body)?;
                let extent = Extent::decode(&field::<8, EXTENT, _>(start), space, reserved)?;
                let (tags, rest) = tags.as_chunks::<TAG>();
                ensure(rest.is_empty() && tags.len() == extent.len as usize)?;
                ensure(tags.iter().all(|tag| (*tag == NO_TAG) == extent.unwritten))?;
                Self::AddExtent {
                    inode: long::<0, _>(start),
                    extent,
                    tags: tags.to_vec(),
                }
            }
            FREE_RANGE => {
                let body = whole::<24>(body)?;
                Self::FreeRange {
                    inode: long::<0, _>(body),
                    logical: long::<8, _>(body),
                    blocks: long::<16, _>(body),
                }
            }
            MAKE => {
                let body = whole::<{ 32 + FILE_KEY }>(body)?;
                reserved.check(&body[25..32])?;
                reserved.check(&body[34..40])?;
                Self::Make {
                    owner: owner(field::<0, 16, _>(body)),
                    created: long::<16, _>(body),
                    kind: Kind::new(body[24])?,
                    key: field::<32, FILE_KEY, _>(body),
                }
            }
            ADD_NAME | REMOVE_NAME => {
                let (start, stored) = split::<16>(body)?;
                let name = Named {
                    inode: long::<8, _>(start),
                    name: Box::from(stored),
                };
                let directory = long::<0, _>(start);
                if kind == ADD_NAME {
                    Self::AddName { directory, name }
                } else {
                    Self::RemoveName { directory, name }
                }
            }
            FREE => Self::Free(owner(*whole::<16>(body)?)),
            _ => return Err(Refused::Corrupt),
        };
        entry.check()?;
        Ok(entry)
    }

    /// The inode it changes, and the one of the name that it adds or removes.
    pub(super) const fn inodes(&self) -> (u64, Option<u64>) {
        match self {
            Self::Set { owner, .. } | Self::Make { owner, .. } | Self::Free(owner) => {
                (owner.inode, None)
            }
            Self::AddExtent { inode, .. } | Self::FreeRange { inode, .. } => (*inode, None),
            Self::AddName { directory, name } | Self::RemoveName { directory, name } => {
                (*directory, Some(name.inode))
            }
        }
    }

    fn check(&self) -> Result<(), Refused> {
        let (inode, named) = self.inodes();
        let is_number = |inode: u64| (1..MAX_INODES).contains(&inode);
        ensure(is_number(inode) && is_number(named.unwrap_or(inode)))?;
        ensure(match self {
            Self::Set { size, .. } => *size <= MAX_FILE,
            Self::FreeRange {
                logical, blocks, ..
            } => {
                let end = logical.checked_add(*blocks);
                *blocks != 0 && end.is_some_and(|end| end <= MAX_FILE_BLOCKS)
            }
            Self::Make {
                owner, kind, key, ..
            } => {
                owner.generation != 0
                    && matches!(kind, Kind::File | Kind::Directory | Kind::GuestLink)
                    && (key[0] != 0 || *key == [0; FILE_KEY])
            }
            Self::AddName { name, .. } | Self::RemoveName { name, .. } => {
                Naming::Clear.takes(&name.name) || Naming::Encrypted.takes(&name.name)
            }
            Self::AddExtent { .. } | Self::Free(_) => true,
        })
    }
}

fn owner(raw: [u8; 16]) -> Owner {
    Owner {
        inode: long::<0, _>(&raw),
        generation: long::<8, _>(&raw),
    }
}

fn push(body: &mut Vec<u8>, numbers: &[u64]) {
    for number in numbers {
        body.extend_from_slice(&number.to_le_bytes());
    }
}

/// The body of an entry of exactly `LEN` bytes.
fn whole<const LEN: usize>(body: &[u8]) -> Result<&[u8; LEN], Refused> {
    body.try_into().map_err(|_| Refused::Corrupt)
}

fn split<const LEN: usize>(body: &[u8]) -> Result<(&[u8; LEN], &[u8]), Refused> {
    body.split_first_chunk().ok_or(Refused::Corrupt)
}

#[cfg(test)]
mod tests;
