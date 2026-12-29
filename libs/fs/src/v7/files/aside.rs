//! Files made aside: they have no name, wait in the unfinished list, so that a
//! mount frees them, and give their content to another file in one commit.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/aside_props.rs::what_is_aside_is_never_seen_half_placed`

use super::super::BLOCK;
use super::super::extents::Owner;
use super::super::inode::{Inode, Kind};
use super::super::volume::{Device, Error};
use super::Files;
use super::operations::{Place, new_inode};
use super::unfinished::Freed;

/// The most files that are aside at once.
pub const MAX_ASIDE: usize = 128;

/// A file made aside.
pub(super) struct Aside {
    generation: u64,
    /// Whether it only waits to be freed.
    is_dropped: bool,
}

impl<D: Device> Files<D> {
    /// Makes an empty file without a name, which every call that takes a handle
    /// takes until [`Files::place`] or [`Files::drop_aside`]. The next mount
    /// frees it.
    ///
    /// # Errors
    ///
    /// [`Error::TooManyAside`] past [`MAX_ASIDE`], and those of
    /// [`Files::create`].
    pub fn make_aside(&mut self, now: u64) -> Result<Owner, Error> {
        self.finish()?;
        if self.aside.len() >= MAX_ASIDE {
            return Err(Error::TooManyAside);
        }
        let owner = self.new_orphan(now)?;
        let aside = Aside {
            generation: owner.generation,
            is_dropped: false,
        };
        self.aside.insert(owner.inode, aside);
        Ok(owner)
    }

    /// Puts the content of the file `aside` in the place of the one of `owner`,
    /// all or nothing, and frees what that had. The handle `aside` is then no
    /// longer good, nor is it when the disk fails, since it may have been
    /// placed. The file of `owner` changed at `now`, whatever date `aside` had.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] when one of the two is not there, [`Error::BadName`]
    /// when both are the same, and those of [`Files::write`].
    pub fn place(&mut self, aside: Owner, owner: Owner, now: u64) -> Result<(), Error> {
        if aside == owner {
            return Err(Error::BadName);
        }
        self.give(aside, now, |_, _| Ok(owner)).map(drop)
    }

    /// Makes a file called `name` in a directory with the content of the file
    /// `aside`, all or nothing, and gives its handle. The handle `aside` is then
    /// no longer good, as after [`Files::place`]; it still is when the name is
    /// taken.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] when `aside` or the directory is not there,
    /// [`Error::NotDirectory`], [`Error::Exists`], [`Error::BadName`], also in a
    /// directory with a key of its own, and those of [`Files::write`].
    pub fn place_in(
        &mut self,
        aside: Owner,
        directory: Owner,
        name: &[u8],
        now: u64,
    ) -> Result<Owner, Error> {
        self.give(aside, now, |files, new| {
            files.check_key(directory, new)?;
            files.make_named(Place::In(directory, name), new_inode(Kind::File, now), None)
        })
    }

    /// Gives the content of the file `aside` to the one that `to` answers, in
    /// one commit.
    fn give(
        &mut self,
        aside: Owner,
        now: u64,
        to: impl Fn(&mut Self, &Inode) -> Result<Owner, Error>,
    ) -> Result<Owner, Error> {
        let placed = self.operation(|files| {
            let new = files.open(aside)?;
            if !files.is_aside(aside.inode) {
                return Err(Error::NotFound);
            }
            let owner = to(files, &new)?;
            files.swap_content(owner, aside, new, now)?;
            Ok(owner)
        });
        if matches!(placed, Ok(_) | Err(Error::Device)) {
            self.drop_aside(aside);
        }
        placed
    }

    /// Frees a file made aside, now or before the next change. Any other handle
    /// stays as it is.
    pub fn drop_aside(&mut self, owner: Owner) {
        let aside = self.aside.get_mut(&owner.inode);
        if let Some(aside) = aside.filter(|aside| aside.generation == owner.generation) {
            aside.is_dropped = true;
            self.finish_later();
        }
    }

    /// Whether the inode `number` is of a file still aside.
    pub(super) fn is_aside(&self, number: u64) -> bool {
        let aside = self.aside.get(&number);
        aside.is_some_and(|aside| !aside.is_dropped)
    }

    /// Cuts a file made aside to `size` bytes, in as many commits as it needs.
    pub(super) fn cut_aside(&mut self, owner: Owner, size: u64, now: u64) -> Result<(), Error> {
        self.finish()?;
        loop {
            let cut = self.transaction(|files| {
                let mut inode = files.open_to_write(owner)?;
                let cut = files.cut(owner, &mut inode, size.div_ceil(BLOCK as u64))?;
                if matches!(cut, Freed::All) {
                    files.clear_tail(&inode, size)?;
                    inode.size = size;
                    (inode.content_changed, inode.inode_changed) = (now, now);
                }
                files.store(owner.inode, &inode)?;
                Ok(cut)
            })?;
            if matches!(cut, Freed::All) {
                return Ok(());
            }
        }
    }

    /// Moves a file that was dropped to the start of the unfinished list, where
    /// it is freed. One that damage keeps out of reach stays with its blocks.
    /// False when none is left.
    pub(super) fn bring_dropped(&mut self) -> Result<bool, Error> {
        let mut dropped = self.aside.iter().filter(|(_, aside)| aside.is_dropped);
        let Some((&number, &Aside { generation, .. })) = dropped.next() else {
            return Ok(false);
        };
        match self.transaction(|files| files.move_first(number, generation)) {
            Ok(()) => {}
            Err(Error::Refused(_)) => drop(self.lost.insert(number)),
            Err(error) => return Err(error),
        }
        self.aside.remove(&number);
        Ok(true)
    }

    /// Moves the file `number` of the unfinished list to its start, unless it
    /// was freed already. Damage before it cuts it off from the list, which then
    /// takes it again.
    fn move_first(&mut self, number: u64, generation: u64) -> Result<(), Error> {
        let mut moved = self.load(number)?;
        if (moved.kind, moved.generation) != (Kind::Orphan, generation) {
            return Ok(());
        }
        let first = self.volume.superblock()?.first_unfinished;
        let mut before = first;
        for _ in 0..self.aside.len() {
            let mut inode = match self.load(before) {
                Err(Error::Refused(_)) => break,
                inode => inode?,
            };
            if inode.next == number {
                inode.next = moved.next;
                self.store(before, &inode)?;
                break;
            }
            before = inode.next;
        }
        moved.next = first;
        self.store(number, &moved)?;
        self.volume.superblock_mut()?.first_unfinished = number;
        Ok(())
    }
}
