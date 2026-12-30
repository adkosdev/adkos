//! The content of a file with a key of its own, which comes and goes as the
//! whole blocks that whoever has the key encrypted.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/encrypted_props.rs::an_encrypted_file_keeps_whole_writes`

use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use super::super::extents::Owner;
use super::super::inode::{Inode, Kind};
use super::super::volume::{Device, Error};
use super::super::{BLOCK, Block, MAX_FILE};
use super::Files;

const BLOCK_BYTES: u64 = BLOCK as u64;
/// The blocks that [`Files::write_encrypted`] takes at most.
pub const MAX_WRITTEN: usize = 256;
/// The blocks that [`Files::read_encrypted`] gives at most.
pub const MAX_READ: usize = 64;

impl<D: Device> Files<D> {
    /// Reads whole blocks of a file with a key of its own, from `first` on:
    /// `most` of them, or fewer where the file ends and past [`MAX_READ`]. A
    /// block that is not there is `None`, and stands for zeros in clear.
    ///
    /// # Errors
    ///
    /// [`Error::WrongContent`] for a file without a key, [`Error::IsDirectory`],
    /// and those of [`Files::open`].
    pub fn read_encrypted(
        &mut self,
        owner: Owner,
        first: u64,
        most: usize,
    ) -> Result<Vec<Option<Block>>, Error> {
        let inode = self.open_encrypted(owner)?;
        let left = inode.size.div_ceil(BLOCK_BYTES).saturating_sub(first);
        let end = first.saturating_add(left.min(most.min(MAX_READ) as u64));
        let mut blocks = Vec::new();
        let mut at = first;
        while let Some(rest) = NonZeroU64::new(end.saturating_sub(at)) {
            let run = self.run(&inode, at, rest.get())?;
            let len = usize::try_from(run.len).map_err(|_| Error::TooLarge)?;
            match run.first {
                Some(place) => {
                    let mut content = vec![[0; BLOCK]; len];
                    self.volume.read_run(place, &mut content)?;
                    blocks.extend(content.into_iter().map(Some));
                }
                None => blocks.resize(blocks.len().saturating_add(len), None),
            }
            at = at.saturating_add(run.len);
        }
        Ok(blocks)
    }

    /// Writes whole blocks of a file with a key of its own, from `first` on, and
    /// gives it `size` bytes, all in one commit. A `size` under the one that
    /// [`Files::open`] tells cuts the file, whatever was written; a cut inside a
    /// block that is there has to bring it, and takes no free one if it brings
    /// nothing else; inside a hole it brings nothing. It repairs no file
    /// with damaged extents: another one takes its name instead.
    ///
    /// # Errors
    ///
    /// [`Error::WrongContent`] for a file without a key, for blocks past the end
    /// that `size` gives the file, and for a cut inside a block that does not
    /// bring that block, whose bytes past the size have to be zeros in clear.
    /// [`Error::TooLarge`] past [`MAX_WRITTEN`], past the longest file or when
    /// one commit has no room, and those of [`Files::write`].
    pub fn write_encrypted(
        &mut self,
        owner: Owner,
        first: u64,
        contents: &[Block],
        size: u64,
        now: u64,
    ) -> Result<(), Error> {
        if contents.len() > MAX_WRITTEN || size > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let end = first.checked_add(contents.len() as u64);
        let blocks = first..end.ok_or(Error::TooLarge)?;
        self.operation(|files| {
            let mut inode = files.open_encrypted(owner)?;
            if inode.kind != Kind::File {
                return Err(Error::ReadOnly);
            }
            let cut = files.cut_block(&inode, size)?;
            let is_past = !blocks.is_empty() && blocks.end > size.div_ceil(BLOCK_BYTES);
            if is_past || cut.is_some_and(|_| !blocks.contains(&(size / BLOCK_BYTES))) {
                return Err(Error::WrongContent);
            }
            if size > inode.size {
                files.check_growth(&inode)?;
            }
            if let ([content], Some(place)) = (contents, cut) {
                files.record.refuse();
                files.volume.put(place, content)?;
            } else {
                files.write_blocks(owner, &mut inode, first, contents)?;
            }
            files.set_size(owner, inode, size, now)
        })
    }

    fn open_encrypted(&mut self, owner: Owner) -> Result<Inode, Error> {
        let inode = self.open_content(owner)?;
        if inode.has_key() {
            Ok(inode)
        } else {
            Err(Error::WrongContent)
        }
    }

    /// Where the block is that a cut to `size` bytes ends inside of, if it does
    /// and the block is there.
    fn cut_block(&mut self, inode: &Inode, size: u64) -> Result<Option<u64>, Error> {
        if size >= inode.size || size.is_multiple_of(BLOCK_BYTES) {
            return Ok(None);
        }
        Ok(self.run(inode, size / BLOCK_BYTES, 1)?.first)
    }
}
