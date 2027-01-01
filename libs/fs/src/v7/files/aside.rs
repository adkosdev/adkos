//! Files made aside: they have no name and give their content to another file
//! in one commit. They are in memory while they are small; those on the disk
//! wait in the unfinished list, so that a mount frees them.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/aside_props.rs::what_is_aside_is_never_seen_half_placed`

use super::super::BLOCK;
use super::super::extents::Owner;
use super::super::inode::Kind;
use super::super::volume::{Device, Error};
use super::Files;
use super::drafts::Content;
use super::operations::{Place, new_inode};
use super::unfinished::Freed;

/// The most files that are aside at once.
pub const MAX_ASIDE: usize = 128;

/// A file made aside that the disk has.
pub(super) struct Aside {
    generation: u64,
    /// Whether it only waits to be freed.
    is_dropped: bool,
}

impl<D: Device> Files<D> {
    /// Makes an empty file without a name, which every call for a file in clear
    /// takes until [`Files::place`] or [`Files::drop_aside`]. While it holds up
    /// to [`MAX_DRAFT`](super::MAX_DRAFT) bytes it may be in memory, and the room
    /// that its bytes need on the disk is kept for it, not that of a new name. The next mount frees it, and its
    /// handle is not to be used after that.
    ///
    /// # Errors
    ///
    /// [`Error::TooManyAside`] past [`MAX_ASIDE`], and those of [`Files::write`].
    pub fn make_aside(&mut self, now: u64) -> Result<Owner, Error> {
        self.finish()?;
        self.volume.check_writable()?;
        let count = self.aside.len().saturating_add(self.drafts.in_memory());
        if count >= MAX_ASIDE {
            return Err(Error::TooManyAside);
        }
        let owner = self.drafts.add(now);
        let room = self.find_room();
        if room.is_err() {
            self.drafts.end(owner);
        }
        room.map(|()| owner)
    }

    /// Checks that the files in memory have their room on the disk, once what was
    /// freed is counted.
    fn find_room(&mut self) -> Result<(), Error> {
        let reserved = self.drafts.reserved();
        if self.has_free(reserved)? {
            return Ok(());
        }
        self.finish()?;
        if self.volume.is_logged() {
            self.commit_blocks()?;
        }
        if self.has_free(reserved)? {
            Ok(())
        } else {
            Err(Error::Full)
        }
    }

    /// Runs `change` on the file of `owner` and answers true, if it is in memory
    /// and may have `size` bytes there.
    pub(super) fn change_draft(
        &mut self,
        owner: Owner,
        size: u64,
        change: impl FnOnce(&mut Content),
    ) -> Result<bool, Error> {
        if !self.drafts.may_hold(owner, size) {
            return Ok(false);
        }
        self.ready()?;
        self.volume.check_writable()?;
        let before = self.drafts.reserved();
        let len = self.drafts.grow(owner, size);
        if self.drafts.reserved() != before
            && let Err(error) = self.find_room()
        {
            self.drafts.cut(owner, len);
            return Err(error);
        }
        self.drafts.content_mut(owner).map(change);
        Ok(true)
    }

    /// The handle on the disk of the file of `owner`, which goes there first if
    /// it was made aside and is in memory.
    pub(super) fn moved_to_disk(&mut self, owner: Owner) -> Result<Owner, Error> {
        let Some(content) = self.drafts.take(owner) else {
            return self.drafts.on_disk(owner);
        };
        match self.write_orphan(&content) {
            Ok(there) => {
                self.drafts.move_to(owner, there);
                Ok(there)
            }
            Err(error) => {
                self.drafts.keep(owner, content);
                Err(error)
            }
        }
    }

    /// Makes a file aside on the disk with `content`.
    fn write_orphan(&mut self, content: &Content) -> Result<Owner, Error> {
        self.finish()?;
        let there = self.new_orphan(content.created)?;
        let aside = Aside {
            generation: there.generation,
            is_dropped: false,
        };
        self.aside.insert(there.inode, aside);
        let written = self.write_parts(there, 0, &content.bytes, content.modified);
        if written.is_err() {
            self.drop_orphan(there);
        }
        written.map(|()| there)
    }

    /// Puts the content of the file `aside` in the place of the one of `owner`,
    /// all or nothing, and frees what that had. The handle `aside` is then no
    /// longer good, nor is it when the disk fails, since it may have been
    /// placed. The file of `owner` changed at `now`, whatever date `aside` had.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] when one of the two is not there or both were made
    /// aside, [`Error::BadName`] when both are the same, and those of [`Files::write`].
    pub fn place(&mut self, aside: Owner, owner: Owner, now: u64) -> Result<(), Error> {
        if aside == owner {
            return Err(Error::BadName);
        }
        let whole = |files: &mut Self, data: &[u8]| {
            files.replace_whole(owner, data, now)?;
            Ok(owner)
        };
        self.give(aside, now, whole, |_| Ok(owner)).map(drop)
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
        let place = Place::In(directory, name);
        let whole = |files: &mut Self, data: &[u8]| {
            files.operation(|files| files.make_with(place, data, now))
        };
        self.give(aside, now, whole, |files| {
            files.make_named(place, new_inode(Kind::File, now), None)
        })
    }

    /// Gives the content of the file `aside` to another, in one commit: with
    /// `whole` when it is in memory, and otherwise from the disk to the one that
    /// `to` answers.
    fn give(
        &mut self,
        aside: Owner,
        now: u64,
        whole: impl Fn(&mut Self, &[u8]) -> Result<Owner, Error>,
        to: impl Fn(&mut Self) -> Result<Owner, Error>,
    ) -> Result<Owner, Error> {
        if let Some(content) = self.drafts.take(aside) {
            let placed = whole(self, &content.bytes);
            if !matches!(placed, Ok(_) | Err(Error::Device)) {
                self.drafts.keep(aside, content);
            }
            return placed;
        }
        let there = self.drafts.on_disk(aside)?;
        let placed = self.give_from_disk(there, now, to);
        if matches!(placed, Ok(_) | Err(Error::Device)) {
            self.drop_aside(aside);
        }
        placed
    }

    fn give_from_disk(
        &mut self,
        aside: Owner,
        now: u64,
        to: impl Fn(&mut Self) -> Result<Owner, Error>,
    ) -> Result<Owner, Error> {
        self.operation(|files| {
            let new = files.open_on_disk(aside)?;
            if !files.is_aside(aside.inode) {
                return Err(Error::NotFound);
            }
            let owner = to(files)?;
            files.swap_content(owner, aside, new, now)?;
            Ok(owner)
        })
    }

    /// Frees a file made aside, now or before the next change. Any other handle
    /// stays as it is.
    pub fn drop_aside(&mut self, owner: Owner) {
        let there = self.drafts.on_disk(owner);
        self.drafts.end(owner);
        if let Ok(there) = there {
            self.drop_orphan(there);
        }
    }

    fn drop_orphan(&mut self, owner: Owner) {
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
