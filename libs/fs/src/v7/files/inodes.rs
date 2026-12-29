//! The inode file: every inode by its number, and the list of the free ones.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/tree_props.rs::a_tree_is_what_was_done_to_it`

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::super::extents::Owner;
use super::super::inode::{Extent, INODE, Inode, Kind, PER_BLOCK};
use super::super::log::Entry;
use super::super::volume::{Device, Error};
use super::super::{BLOCK, Block, MAX_FILE, Refused, zeros};
use super::Files;
use super::map::Spot;

const CORRUPT: Error = Error::Refused(Refused::Corrupt);
const NUMBERS: u64 = PER_BLOCK as u64;
/// The inode file itself, whose inode is in the superblock.
const INODE_FILE: Owner = Owner {
    inode: 0,
    generation: 0,
};

impl<D: Device> Files<D> {
    /// The inode `number`. A `next` that is no inode ends the list there.
    pub(super) fn load(&mut self, number: u64) -> Result<Inode, Error> {
        let mut block = zeros();
        let at = self.inode_block(number)?;
        self.volume.read(at, &mut block)?;
        let superblock = self.volume.superblock()?;
        let (space, flags, inodes) = (superblock.space, superblock.flags, superblock.inodes);
        let mut inode = Inode::decode(slot(&mut block, number)?, space, flags)?;
        if inode.next >= inodes {
            inode.next = 0;
        }
        Ok(inode)
    }

    /// Writes the inode `number`, whose reserved bytes stay.
    pub(super) fn store(&mut self, number: u64, inode: &Inode) -> Result<(), Error> {
        let old = self.load(number)?;
        self.record_set(number, &old, inode);
        self.change_inode(number, |raw| inode.encode(raw))
    }

    /// Records the size and the dates of `inode`; its extents have entries of
    /// their own. An orphan has none: what is left of it goes in this commit, or
    /// that is a block commit, as is any that changes a file made aside. No
    /// operation changes when a file was made, and a file that has another after
    /// it in the unfinished list waits there, so no log takes its commit.
    fn record_set(&mut self, number: u64, old: &Inode, inode: &Inode) {
        if inode.kind == Kind::Orphan {
            if self.aside.contains_key(&number) {
                self.record.refuse();
            }
            return;
        }
        let entry = Entry::Set {
            owner: Owner {
                inode: number,
                generation: inode.generation,
            },
            size: if inode.kind == Kind::Directory {
                0
            } else {
                inode.size
            },
            created: inode.created,
            content_changed: inode.content_changed,
            inode_changed: inode.inode_changed,
        };
        self.record.add(&entry);
        let recorded = Inode {
            size: inode.size,
            content_changed: inode.content_changed,
            inode_changed: inode.inode_changed,
            extents: inode.extents,
            extent_tree: inode.extent_tree,
            tree_owner: inode.tree_owner,
            next: inode.next,
            ..*old
        };
        if recorded != *inode {
            self.record.refuse();
        }
    }

    /// What [`Files::new_inode`] will answer next, unless a block commit comes
    /// before.
    pub(super) fn next_inode(&mut self) -> Result<Owner, Error> {
        let (number, used) = match self.first_free()? {
            Some((number, free)) => (number, free.generation),
            None => (self.volume.superblock()?.inodes, 0),
        };
        Ok(Owner {
            inode: number,
            generation: used.checked_add(1).ok_or(CORRUPT)?,
        })
    }

    /// Takes a free number for `inode`, of a generation never used with it.
    pub(super) fn new_inode(&mut self, inode: Inode) -> Result<Owner, Error> {
        let mut first = self.first_free()?;
        if first.is_none() {
            self.grow_inode_file()?;
            first = self.first_free()?;
        }
        let (number, free) = first.ok_or(CORRUPT)?;
        let owner = Owner {
            inode: number,
            generation: free.generation.checked_add(1).ok_or(CORRUPT)?,
        };
        self.use_inode(owner, free.next, inode)?;
        self.record.add(&Entry::Make {
            owner,
            created: inode.created,
            kind: inode.kind,
            key: inode.key,
        });
        let made = Inode {
            kind: inode.kind,
            generation: owner.generation,
            created: inode.created,
            key: inode.key,
            ..Inode::default()
        };
        let inode = Inode {
            generation: owner.generation,
            ..inode
        };
        self.record_set(number, &made, &inode);
        Ok(owner)
    }

    /// Takes the number of an inode that the log makes out of the list of free
    /// ones and gives it its generation, but leaves it free. It is the first of
    /// the list, unless that ends at a damaged one before it.
    pub(super) fn reserve_inode(&mut self, owner: Owner) -> Result<(), Error> {
        if owner.inode == self.volume.superblock()?.inodes {
            self.grow_inode_file()?;
        }
        let old = self.load(owner.inode)?;
        let first = self.first_free()?.map_or(owner.inode, |(first, _)| first);
        if first != owner.inode || old.kind != Kind::Free || old.generation >= owner.generation {
            return Err(CORRUPT);
        }
        self.use_inode(owner, old.next, Inode::default())
    }

    /// Makes an inode that the log names, whose number was reserved.
    pub(super) fn make_again(&mut self, owner: Owner, inode: Inode) -> Result<(), Error> {
        let inode = Inode {
            generation: owner.generation,
            ..inode
        };
        self.replace_inode(owner.inode, &inode)
    }

    /// Keeps the number of `owner`, which could not be reserved, from going to
    /// another file under the same generation: the list of free inodes no longer
    /// starts at it, or the inode file, which lacks it, grows no more until the
    /// next mount.
    pub(super) fn never_give(&mut self, owner: Owner) -> Result<(), Error> {
        let superblock = self.volume.superblock_mut()?;
        if superblock.first_free == owner.inode {
            superblock.first_free = 0;
        }
        self.is_inode_file_full |= owner.inode >= superblock.inodes;
        Ok(())
    }

    /// Writes `inode` as `owner`, which was free; `next` is now the first free.
    fn use_inode(&mut self, owner: Owner, next: u64, inode: Inode) -> Result<(), Error> {
        self.volume.superblock_mut()?.first_free = next;
        let inode = Inode {
            generation: owner.generation,
            ..inode
        };
        self.replace_inode(owner.inode, &inode)
    }

    /// The first of the list of free inodes, which ends at one that is damaged
    /// or in use.
    fn first_free(&mut self) -> Result<Option<(u64, Inode)>, Error> {
        let first = self.volume.superblock()?.first_free;
        if first == 0 {
            return Ok(None);
        }
        match self.load(first) {
            Ok(free) if free.kind == Kind::Free => Ok(Some((first, free))),
            Ok(_) | Err(Error::Refused(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Makes `owner` a free inode, which the next block commit puts in the list.
    pub(super) fn free_inode(&mut self, owner: Owner) -> Result<(), Error> {
        let free = Inode {
            generation: owner.generation,
            ..Inode::default()
        };
        self.record.add(&Entry::Free(owner));
        self.replace_inode(owner.inode, &free)?;
        self.freed_inodes.push(owner.inode);
        Ok(())
    }

    /// Puts the inodes freed since the last block commit first in the list of
    /// free ones.
    pub(super) fn list_freed_inodes(&mut self) -> Result<(), Error> {
        for number in self.freed_inodes.clone() {
            let mut free = self.load(number)?;
            free.next = self.volume.superblock()?.first_free;
            self.replace_inode(number, &free)?;
            self.volume.superblock_mut()?.first_free = number;
        }
        Ok(())
    }

    /// Writes the inode `number` over zeros.
    fn replace_inode(&mut self, number: u64, inode: &Inode) -> Result<(), Error> {
        self.change_inode(number, |raw| {
            *raw = [0; INODE];
            inode.encode(raw);
        })
    }

    fn change_inode(
        &mut self,
        number: u64,
        change: impl FnOnce(&mut [u8; INODE]),
    ) -> Result<(), Error> {
        let mut block = zeros();
        let at = self.inode_block(number)?;
        self.volume.read(at, &mut block)?;
        change(slot(&mut block, number)?);
        self.volume.put(at, &block)
    }

    /// The block that has the inode `number`.
    fn inode_block(&mut self, number: u64) -> Result<u64, Error> {
        let superblock = *self.volume.superblock()?;
        if number == 0 || number >= superblock.inodes {
            return Err(CORRUPT);
        }
        let logical = number / NUMBERS;
        match self.find(&superblock.inode_file, logical)? {
            Spot::Extent(extent) if !extent.unwritten => {
                let inside = logical.saturating_sub(extent.logical);
                Ok(extent.physical.saturating_add(inside))
            }
            _ => Err(CORRUPT),
        }
    }

    /// Adds a block of free inodes to the inode file, the lowest number first
    /// in the list, in place of what the list had.
    fn grow_inode_file(&mut self) -> Result<(), Error> {
        let superblock = *self.volume.superblock()?;
        let (mut inode_file, first) = (superblock.inode_file, superblock.inodes);
        let end = first.saturating_add(NUMBERS);
        let size = inode_file.size.saturating_add(BLOCK as u64);
        if size > MAX_FILE || self.is_inode_file_full {
            return Err(Error::Full);
        }
        let logical = first / NUMBERS;
        let near = self.near(&inode_file, logical)?;
        let physical = self.allocate(near, 1)?.first;
        self.record.choose(1);
        let new = Extent {
            logical,
            physical,
            len: 1,
            unwritten: false,
        };
        self.add_extent(INODE_FILE, &mut inode_file, new)?;
        inode_file.size = size;
        self.volume.put(physical, &free_inodes(first, end))?;
        let superblock = self.volume.superblock_mut()?;
        superblock.inode_file = inode_file;
        superblock.inodes = end;
        superblock.first_free = first;
        Ok(())
    }
}

/// A block of the inodes from `first` to `end`, each the next of the one before
/// it.
fn free_inodes(first: u64, end: u64) -> Box<Block> {
    let mut block = zeros();
    let nexts: Vec<u64> = (first.saturating_add(1)..end).chain([0]).collect();
    for (raw, next) in block.as_chunks_mut().0.iter_mut().zip(nexts) {
        let free = Inode {
            next,
            ..Inode::default()
        };
        free.encode(raw);
    }
    block
}

/// Where the inode `number` is in its block.
fn slot(block: &mut Block, number: u64) -> Result<&mut [u8; INODE], Error> {
    let place = (number % NUMBERS) as usize;
    block.as_chunks_mut().0.get_mut(place).ok_or(CORRUPT)
}
