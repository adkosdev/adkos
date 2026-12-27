//! The inode file: every inode by its number, and the list of the free ones.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/tree_props.rs::a_tree_is_what_was_done_to_it`

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::super::extents::Owner;
use super::super::inode::{Extent, INODE, Inode, Kind, PER_BLOCK};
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
        self.change_inode(number, |raw| inode.encode(raw))
    }

    /// Takes a free number for `inode`, of a generation never used with it.
    pub(super) fn new_inode(&mut self, inode: Inode) -> Result<Owner, Error> {
        let mut first = self.first_free()?;
        if first.is_none() {
            self.grow_inode_file()?;
            first = self.first_free()?;
        }
        let (number, free) = first.ok_or(CORRUPT)?;
        let generation = free.generation.checked_add(1).ok_or(CORRUPT)?;
        self.volume.superblock_mut()?.first_free = free.next;
        let inode = Inode {
            generation,
            ..inode
        };
        self.replace_inode(number, &inode)?;
        Ok(Owner {
            inode: number,
            generation,
        })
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

    /// Puts the number of `owner` first in the list of free ones.
    pub(super) fn free_inode(&mut self, owner: Owner) -> Result<(), Error> {
        let superblock = self.volume.superblock_mut()?;
        let next = core::mem::replace(&mut superblock.first_free, owner.inode);
        let free = Inode {
            generation: owner.generation,
            next,
            ..Inode::default()
        };
        self.replace_inode(owner.inode, &free)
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
        if size > MAX_FILE {
            return Err(Error::Full);
        }
        let logical = first / NUMBERS;
        let near = self.near(&inode_file, logical)?;
        let physical = self.allocate(near, 1)?.first;
        let new = Extent {
            logical,
            physical,
            len: 1,
            unwritten: false,
        };
        self.add_extent(INODE_FILE, &mut inode_file, new)?;
        inode_file.size = size;
        self.volume.put_new(physical, &free_inodes(first, end))?;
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
