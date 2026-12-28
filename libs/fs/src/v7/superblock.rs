//! Block 0, which every commit of whole blocks replaces: the size of the
//! volume, its features and the top of its tree, under a tag of its own.
//!
//! Crypto: wraps adkos-crypto
//!
//! Attack: `fuzz fs_v7_structures`

use adkos_crypto::{blake2b_keyed, same_bytes};

use super::groups::{JOURNAL, Journal, Space};
use super::inode::{INODE, Inode, Kind, PER_BLOCK};
use super::{BLOCK, Block, KEY, Refused, Reserved, TAG, ensure, half, put};
use crate::{field, long, word};

const MAGIC: [u8; 8] = *b"adkfs\0\0\x07";
/// Where the superblock's own tag starts, which covers every byte before it.
const OWN_TAG: usize = BLOCK - TAG;

/// Where the mark of a re-encryption under way will be, which this release
/// never writes.
const RE_ENCRYPTION: usize = 480;

/// Features of the volume, each a bit, by what a release that does not know
/// one may still do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    /// Read and write.
    pub compat: u64,
    /// Only read.
    pub ro_compat: u64,
    /// Nothing.
    pub incompat: u64,
}

/// What this release may do with a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Write,
    Read,
}

impl Flags {
    /// The features this release knows: none yet.
    const KNOWN: Self = Self {
        compat: 0,
        ro_compat: 0,
        incompat: 0,
    };

    /// What this release may do with a volume of these features.
    ///
    /// # Errors
    ///
    /// [`Refused::Unsupported`] when it may not even read it.
    pub const fn access(self) -> Result<Access, Refused> {
        if self.incompat & !Self::KNOWN.incompat != 0 {
            Err(Refused::Unsupported)
        } else if self.ro_compat & !Self::KNOWN.ro_compat != 0 {
            Ok(Access::Read)
        } else {
            Ok(Access::Write)
        }
    }

    /// Whether reserved bytes of the superblock and of inodes must be zero.
    #[must_use]
    pub const fn reserved(self) -> Reserved {
        let unknown =
            (self.compat & !Self::KNOWN.compat) | (self.ro_compat & !Self::KNOWN.ro_compat);
        if unknown == 0 {
            Reserved::Zero
        } else {
            Reserved::Any
        }
    }

    /// Whether reserved bytes of every other structure must be zero. A `compat`
    /// feature never uses them, since a release that does not know it would
    /// drop them when it writes.
    #[must_use]
    pub const fn reserved_elsewhere(self) -> Reserved {
        if self.ro_compat & !Self::KNOWN.ro_compat == 0 {
            Reserved::Zero
        } else {
            Reserved::Any
        }
    }
}

/// The content of block 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Superblock {
    pub space: Space,
    pub flags: Flags,
    /// The cipher suite and the id of the volume, those of its header.
    pub suite: u16,
    pub volume: [u8; 32],
    /// The key of the directory hash.
    pub name_key: [u8; 16],
    /// One more at each commit of whole blocks.
    pub generation: u64,
    /// The boot counter's epoch.
    pub epoch: u64,
    /// The lowest generation of the volume's header that is taken.
    pub header_generation: u64,
    /// The first inode of each list, or 0.
    pub first_unfinished: u64,
    pub first_free: u64,
    /// The inodes the inode file has room for.
    pub inodes: u64,
    /// The tag of the top node of the tree.
    pub root: [u8; TAG],
    /// The digest of the other blocks of the commit that wrote it.
    pub digest: [u8; TAG],
    pub inode_file: Inode,
}

impl Superblock {
    /// The superblock in `raw`, whose tag `key` makes.
    ///
    /// # Errors
    ///
    /// [`Refused::Corrupt`] when its tag is wrong or it breaks a rule of the
    /// format, and [`Refused::Unsupported`] when it has a feature that keeps
    /// this release from reading the volume.
    pub fn decode(raw: &Block, key: &[u8; KEY]) -> Result<Self, Refused> {
        ensure(is_genuine(raw, key))?;
        let flags = Flags {
            compat: long::<32, _>(raw),
            ro_compat: long::<40, _>(raw),
            incompat: long::<48, _>(raw),
        };
        flags.access()?;
        let reserved = flags.reserved();
        reserved.check(&raw[58..64])?;
        reserved.check(&raw[488..OWN_TAG])?;
        ensure(long::<16, _>(raw) == JOURNAL && long::<RE_ENCRYPTION, _>(raw) == 0)?;
        let space = Journal::new(word::<24, _>(raw), word::<28, _>(raw))
            .and_then(|journal| Space::new(long::<8, _>(raw), journal))
            .ok_or(Refused::Corrupt)?;
        let superblock = Self {
            space,
            flags,
            suite: half::<56, _>(raw),
            volume: field::<64, 32, _>(raw),
            name_key: field::<96, 16, _>(raw),
            generation: long::<112, _>(raw),
            epoch: long::<120, _>(raw),
            header_generation: long::<128, _>(raw),
            first_unfinished: long::<136, _>(raw),
            first_free: long::<144, _>(raw),
            inodes: long::<152, _>(raw),
            root: field::<160, TAG, _>(raw),
            digest: field::<192, TAG, _>(raw),
            inode_file: Inode::decode(&field::<224, INODE, _>(raw), space, flags)?,
        };
        superblock.check()?;
        Ok(superblock)
    }

    /// The generation and the digest of the commit that wrote `raw`, whatever its
    /// features; `None` when its tag is wrong.
    pub(super) fn commit(raw: &Block, key: &[u8; KEY]) -> Option<(u64, [u8; TAG])> {
        is_genuine(raw, key).then(|| (long::<112, _>(raw), field::<192, TAG, _>(raw)))
    }

    fn check(&self) -> Result<(), Refused> {
        ensure(self.inode_file.kind == Kind::File && self.inode_file.generation == 0)?;
        let room = self.inodes.checked_mul(INODE as u64);
        ensure(room == Some(self.inode_file.size) && self.inodes.is_multiple_of(PER_BLOCK as u64))?;
        ensure(self.first_unfinished < self.inodes && self.first_free < self.inodes)
    }

    /// Writes the superblock over `raw`, whose reserved bytes stay, with its
    /// tag under `key`.
    pub fn encode(&self, raw: &mut Block, key: &[u8; KEY]) {
        put::<0, 8, _>(raw, MAGIC);
        put::<8, 8, _>(raw, self.space.blocks().to_le_bytes());
        put::<16, 8, _>(raw, JOURNAL.to_le_bytes());
        put::<24, 4, _>(raw, self.space.journal().slots().to_le_bytes());
        put::<28, 4, _>(raw, self.space.journal().log().to_le_bytes());
        put::<32, 8, _>(raw, self.flags.compat.to_le_bytes());
        put::<40, 8, _>(raw, self.flags.ro_compat.to_le_bytes());
        put::<48, 8, _>(raw, self.flags.incompat.to_le_bytes());
        put::<56, 2, _>(raw, self.suite.to_le_bytes());
        put::<64, 32, _>(raw, self.volume);
        put::<96, 16, _>(raw, self.name_key);
        put::<112, 8, _>(raw, self.generation.to_le_bytes());
        put::<120, 8, _>(raw, self.epoch.to_le_bytes());
        put::<128, 8, _>(raw, self.header_generation.to_le_bytes());
        put::<136, 8, _>(raw, self.first_unfinished.to_le_bytes());
        put::<144, 8, _>(raw, self.first_free.to_le_bytes());
        put::<152, 8, _>(raw, self.inodes.to_le_bytes());
        put::<160, TAG, _>(raw, self.root);
        put::<192, TAG, _>(raw, self.digest);
        let mut inode_file = field::<224, INODE, _>(raw);
        self.inode_file.encode(&mut inode_file);
        put::<224, INODE, _>(raw, inode_file);
        let tag = own_tag(raw, key);
        put::<OWN_TAG, TAG, _>(raw, tag);
    }
}

/// The tag that the superblock in `raw` has.
pub(super) fn tag_in(raw: &Block) -> [u8; TAG] {
    field::<OWN_TAG, TAG, _>(raw)
}

fn is_genuine(raw: &Block, key: &[u8; KEY]) -> bool {
    raw[..8] == MAGIC && same_bytes(&raw[OWN_TAG..], &own_tag(raw, key))
}

/// The tag of the superblock itself in `raw`.
fn own_tag(raw: &Block, key: &[u8; KEY]) -> [u8; TAG] {
    let mut tag = [0; TAG];
    blake2b_keyed(&mut tag, key, &[&raw[..OWN_TAG]]);
    tag
}

#[cfg(test)]
mod tests;
