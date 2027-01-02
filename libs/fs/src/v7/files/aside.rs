//! Files made aside: they have no name and give their content to another file
//! in one commit. They are in memory while they are small; those on the disk
//! wait in the unfinished list, so that a mount frees them.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/aside_props.rs::what_is_aside_is_never_seen_half_placed`

use alloc::vec::Vec;
use core::ops::Range;

use super::super::BLOCK;
use super::super::extents::Owner;
use super::super::inode::Kind;
use super::super::volume::{Device, Error};
use super::Files;
use super::drafts::{Before, Content};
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
    /// takes until [`Files::place`] or [`Files::drop_aside`]. Up to
    /// [`MAX_DRAFT`](super::MAX_DRAFT) bytes at its end may be in memory, and the
    /// room that they need on the disk is kept for them, not that of a new name.
    /// The next mount frees it, and its handle is not to be used after that.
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

    /// Runs `change` on the file of `owner` and answers true, if `bytes`, all
    /// that it touches, are in memory or may be: none for a change of the dates.
    /// A file that is on the disk but for its end may still fit there when this
    /// finds no room, and the answer is false.
    pub(super) fn change_draft(
        &mut self,
        owner: Owner,
        bytes: Option<Range<u64>>,
        change: impl FnOnce(&mut Content),
    ) -> Result<bool, Error> {
        let may_hold = match &bytes {
            Some(bytes) => self.drafts.may_hold(owner, bytes),
            None => self.drafts.content(owner).is_some(),
        };
        if !may_hold {
            return Ok(false);
        }
        self.ready()?;
        self.volume.check_writable()?;
        let before = self.drafts.reserved();
        let len = self.drafts.grow(owner, bytes.map_or(0, |bytes| bytes.end));
        if self.drafts.reserved() != before
            && let Err(error) = self.find_room()
        {
            self.drafts.cut(owner, len);
            let has_end = self.drafts.on_disk(owner).is_ok();
            return if has_end && error == Error::Full {
                Ok(false)
            } else {
                Err(error)
            };
        }
        self.drafts.content_mut(owner).map(change);
        Ok(true)
    }

    /// Writes `data` at the end of the file of `owner`, all of it on the disk as
    /// `there`, and answers true, if it may be in memory until more comes.
    pub(super) fn write_end(
        &mut self,
        owner: Owner,
        there: Owner,
        (offset, data): (u64, &[u8]),
        now: u64,
    ) -> Result<bool, Error> {
        if owner == there || offset == 0 || data.is_empty() {
            return Ok(false);
        }
        let inode = self.open_to_write(there)?;
        if inode.size != offset {
            return Ok(false);
        }
        let before = Before {
            there,
            size: offset,
            levels: self.levels(&inode)?,
        };
        let content = Content {
            before: Some(before),
            bytes: Vec::new(),
            created: inode.created,
            modified: now,
            changed: now,
        };
        self.drafts.keep(owner, content);
        let end = offset.saturating_add(data.len() as u64);
        let change = |content: &mut Content| content.write(offset, data, now);
        let done = self.change_draft(owner, Some(offset..end), change);
        if done != Ok(true) {
            self.drafts.move_to(owner, there);
        }
        done
    }

    /// The handle on the disk of the file of `owner`, which goes there first, or
    /// its end, if it was made aside and is in memory.
    pub(super) fn moved_to_disk(&mut self, owner: Owner) -> Result<Owner, Error> {
        let Some(content) = self.drafts.take(owner) else {
            return self.drafts.on_disk(owner);
        };
        let written = match &content.before {
            None => self.write_orphan(&content),
            Some(before) => self.write_after(before, &content),
        };
        match written {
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

    /// Writes `content` after what the disk has of its file, without what an
    /// earlier try that failed may have left there.
    fn write_after(&mut self, before: &Before, content: &Content) -> Result<Owner, Error> {
        self.finish()?;
        let (there, dates) = (before.there, (content.modified, content.changed));
        if self.open_to_write(there)?.size > before.size {
            self.cut_aside(there, before.size, content.changed)?;
        }
        self.write_parts(there, before.size, &content.bytes, dates)?;
        Ok(there)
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
        let dates = (content.modified, content.changed);
        let written = self.write_parts(there, 0, &content.bytes, dates);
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
        if self.drafts.on_disk(aside).is_ok()
            && let Err(error) = self.moved_to_disk(aside)
        {
            if error == Error::Device {
                self.drop_aside(aside);
            }
            return Err(error);
        }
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
