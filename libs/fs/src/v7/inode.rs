//! An inode, 256 bytes, and the extents that map a file's content to blocks.
//!
//! Attack: `fuzz fs_v7_structures`

use super::directory::Naming;
use super::extents::Owner;
use super::groups::Space;
use super::superblock::Flags;
use super::{BLOCK, MAX_FILE, Refused, Reserved, ensure, half, put};
use crate::{field, long, word};

/// The bytes of an inode.
pub const INODE: usize = 256;
/// The inodes of a block of the inode file.
pub const PER_BLOCK: usize = BLOCK / INODE;
/// The bytes of an extent.
pub const EXTENT: usize = 32;
/// The extents an inode keeps in itself.
pub const INLINE: usize = 2;
/// The most bytes of the attributes a guest gives a file.
pub const MAX_GUEST_ATTRIBUTES: u32 = 64 << 10;
/// The most blocks of a file.
pub const MAX_FILE_BLOCKS: u64 = MAX_FILE / BLOCK as u64;

/// The most bytes of the target of a guest's link.
pub const MAX_GUEST_LINK: u64 = 4096;
/// A file's own key as it is wrapped: class, version, nonce, key and tag.
pub const FILE_KEY: usize = 88;

const EXECUTABLE: u16 = 1;
const UNWRITTEN: u8 = 1;
/// Extents that are shared or compressed, which this release has none of.
const LATER_FLAGS: u8 = 0b110;

/// What an inode is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    Free,
    File,
    Directory,
    /// Removed, with blocks still to free.
    Orphan,
    /// A symbolic link of a virtual machine, which adkos never follows.
    GuestLink,
}

impl Kind {
    pub(super) fn new(kind: u8) -> Result<Self, Refused> {
        Ok(match kind {
            0 => Self::Free,
            1 => Self::File,
            2 => Self::Directory,
            3 => Self::Orphan,
            4 => Self::GuestLink,
            _ => return Err(Refused::Corrupt),
        })
    }

    /// The number that stands for this kind on the disk.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Free => 0,
            Self::File => 1,
            Self::Directory => 2,
            Self::Orphan => 3,
            Self::GuestLink => 4,
        }
    }
}

/// Blocks of a file that follow each other in it and on the disk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Extent {
    /// Its first block in the file.
    pub logical: u64,
    /// Its first block on the disk.
    pub physical: u64,
    pub len: u32,
    /// Set aside but never written: it reads as zeros.
    pub unwritten: bool,
}

impl Extent {
    /// The block of the file after this extent.
    #[must_use]
    pub const fn logical_end(self) -> u64 {
        self.logical.saturating_add(self.len as u64)
    }

    /// The block of the disk after this extent.
    #[must_use]
    pub const fn physical_end(self) -> u64 {
        self.physical.saturating_add(self.len as u64)
    }

    /// The extent in `raw`, of a volume of this `space`.
    ///
    /// # Errors
    ///
    /// [`Refused::Corrupt`] when it holds no block or one that cannot be data,
    /// or uses a feature that no volume this release mounts has.
    pub fn decode(raw: &[u8; EXTENT], space: Space, reserved: Reserved) -> Result<Self, Refused> {
        let (logical_len, flags) = (word::<20, _>(raw), raw[24]);
        let (algorithm, key_id) = (raw[25], word::<28, _>(raw));
        ensure(flags & LATER_FLAGS == 0 && algorithm == 0 && key_id == 0)?;
        let extent = Self {
            logical: long::<0, _>(raw),
            physical: long::<8, _>(raw),
            len: word::<16, _>(raw),
            unwritten: flags & UNWRITTEN != 0,
        };
        reserved.check(&[flags & !UNWRITTEN])?;
        reserved.check(&raw[26..28])?;
        ensure(logical_len == extent.len)?;
        ensure(space.holds_data(extent.physical, u64::from(extent.len)))?;
        ensure(extent.logical_end() <= MAX_FILE_BLOCKS)?;
        Ok(extent)
    }

    #[must_use]
    pub fn encode(self) -> [u8; EXTENT] {
        let mut raw = [0; EXTENT];
        put::<0, 8, _>(&mut raw, self.logical.to_le_bytes());
        put::<8, 8, _>(&mut raw, self.physical.to_le_bytes());
        put::<16, 4, _>(&mut raw, self.len.to_le_bytes());
        put::<20, 4, _>(&mut raw, self.len.to_le_bytes());
        raw[24] = u8::from(self.unwritten);
        raw
    }
}

/// The content of an inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inode {
    pub kind: Kind,
    /// Whether a guest may run the file; it means nothing to adkos.
    pub guest_executable: bool,
    /// The bytes of the content. Blocks past it wait to be freed.
    pub size: u64,
    /// One more each time the number is used again.
    pub generation: u64,
    /// Nanoseconds since 1970 in UTC, as the two dates after it.
    pub created: u64,
    pub content_changed: u64,
    pub inode_changed: u64,
    /// The next inode of the list it is in, the free or the unfinished one, or
    /// 0.
    pub next: u64,
    /// The first block of the guest's attributes and their bytes, both 0
    /// without any.
    pub guest_attributes: (u64, u32),
    /// The top block of the extent tree, or 0.
    pub extent_tree: u64,
    /// The file the tree was made for, which its blocks name; the default
    /// without a tree.
    pub tree_owner: Owner,
    /// The extents of a file without an extent tree, in order.
    pub extents: [Option<Extent>; INLINE],
    /// The file's own key, wrapped, which only `users` reads; zeros without
    /// one.
    pub key: [u8; FILE_KEY],
}

impl Default for Inode {
    fn default() -> Self {
        Self {
            kind: Kind::Free,
            guest_executable: false,
            size: 0,
            generation: 0,
            created: 0,
            content_changed: 0,
            inode_changed: 0,
            next: 0,
            guest_attributes: (0, 0),
            extent_tree: 0,
            tree_owner: Owner::default(),
            extents: [None; INLINE],
            key: [0; FILE_KEY],
        }
    }
}

impl Inode {
    /// The inode in `raw`, of a volume of this `space` and these `volume`
    /// flags.
    ///
    /// # Errors
    ///
    /// [`Refused::Corrupt`] when it breaks a rule of the format.
    pub fn decode(raw: &[u8; INODE], space: Space, volume: Flags) -> Result<Self, Refused> {
        let reserved = volume.reserved();
        let flags = half::<2, _>(raw);
        let inode = Self {
            kind: Kind::new(raw[0])?,
            guest_executable: flags & EXECUTABLE != 0,
            size: long::<8, _>(raw),
            generation: long::<16, _>(raw),
            created: long::<24, _>(raw),
            content_changed: long::<32, _>(raw),
            inode_changed: long::<40, _>(raw),
            next: long::<48, _>(raw),
            guest_attributes: (long::<56, _>(raw), word::<64, _>(raw)),
            extent_tree: long::<72, _>(raw),
            tree_owner: Owner {
                inode: long::<232, _>(raw),
                generation: long::<240, _>(raw),
            },
            extents: inline_extents(raw, space, volume.reserved_elsewhere())?,
            key: field::<144, FILE_KEY, _>(raw),
        };
        reserved.check(&raw[1..2])?;
        reserved.check(&(flags & !EXECUTABLE).to_le_bytes())?;
        for bytes in [&raw[4..8], &raw[68..72], &raw[146..152], &raw[248..]] {
            reserved.check(bytes)?;
        }
        inode.check(space)?;
        Ok(inode)
    }

    pub(super) fn check(&self, space: Space) -> Result<(), Refused> {
        ensure(match self.kind {
            Kind::Directory => self.size.is_multiple_of(BLOCK as u64) && self.size <= MAX_FILE,
            Kind::GuestLink => self.size <= MAX_GUEST_LINK,
            _ => self.size <= MAX_FILE,
        })?;
        ensure(self.key[0] != 0 || self.key == [0; FILE_KEY])?;
        let (first, len) = self.guest_attributes;
        let taken = u64::from(len).div_ceil(BLOCK as u64);
        ensure(match first {
            0 => len == 0,
            _ => len <= MAX_GUEST_ATTRIBUTES && space.holds_data(first, taken),
        })?;
        if self.extent_tree != 0 {
            ensure(space.holds_data(self.extent_tree, 1))?;
            ensure(self.extents == [None; INLINE])?;
            let is_inode_file = self.generation == 0;
            ensure((self.tree_owner.inode == 0) == is_inode_file)?;
            ensure((self.tree_owner.generation == 0) == is_inode_file)?;
        }
        ensure(self.extent_tree != 0 || self.tree_owner == Owner::default())?;
        if let [first, Some(second)] = self.extents {
            ensure(first.is_some_and(|first| first.logical_end() <= second.logical))?;
        }
        let without_content = Self {
            generation: self.generation,
            next: self.next,
            ..Self::default()
        };
        ensure(self.kind != Kind::Free || *self == without_content)
    }

    /// Whether the file has a key of its own, under which it is encrypted.
    #[must_use]
    pub const fn has_key(&self) -> bool {
        self.key[0] != 0
    }

    /// How this directory keeps its names.
    #[must_use]
    pub const fn naming(&self) -> Naming {
        if self.has_key() {
            Naming::Encrypted
        } else {
            Naming::Clear
        }
    }

    /// Writes the inode over `raw`, whose reserved bytes stay.
    pub fn encode(&self, raw: &mut [u8; INODE]) {
        raw[0] = self.kind.code();
        let flags = (half::<2, _>(raw) & !EXECUTABLE) | u16::from(self.guest_executable);
        put::<2, 2, _>(raw, flags.to_le_bytes());
        put::<8, 8, _>(raw, self.size.to_le_bytes());
        put::<16, 8, _>(raw, self.generation.to_le_bytes());
        put::<24, 8, _>(raw, self.created.to_le_bytes());
        put::<32, 8, _>(raw, self.content_changed.to_le_bytes());
        put::<40, 8, _>(raw, self.inode_changed.to_le_bytes());
        put::<48, 8, _>(raw, self.next.to_le_bytes());
        put::<56, 8, _>(raw, self.guest_attributes.0.to_le_bytes());
        put::<64, 4, _>(raw, self.guest_attributes.1.to_le_bytes());
        put::<72, 8, _>(raw, self.extent_tree.to_le_bytes());
        let [first, second] = self
            .extents
            .map(|extent| extent.map_or([0; EXTENT], Extent::encode));
        put::<80, EXTENT, _>(raw, first);
        put::<112, EXTENT, _>(raw, second);
        put::<144, FILE_KEY, _>(raw, self.key);
        put::<232, 8, _>(raw, self.tree_owner.inode.to_le_bytes());
        put::<240, 8, _>(raw, self.tree_owner.generation.to_le_bytes());
    }
}

fn inline_extents(
    raw: &[u8; INODE],
    space: Space,
    reserved: Reserved,
) -> Result<[Option<Extent>; INLINE], Refused> {
    let one = |raw: [u8; EXTENT]| {
        if raw == [0; EXTENT] {
            Ok(None)
        } else {
            Extent::decode(&raw, space, reserved).map(Some)
        }
    };
    Ok([
        one(field::<80, EXTENT, _>(raw))?,
        one(field::<112, EXTENT, _>(raw))?,
    ])
}

#[cfg(test)]
mod tests;
