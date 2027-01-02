//! What a program does with files, by path or by handle. Each operation is on
//! the disk, safe from a power loss, when it returns, but for those on a file
//! made aside, which a mount frees.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/tree_props.rs::a_tree_is_what_was_done_to_it`

use alloc::vec::Vec;

use super::super::directory::{self, is_name};
use super::super::extents::Owner;
use super::super::inode::{FILE_KEY, Inode, Kind, MAX_FILE_BLOCKS};
use super::super::log::Entry;
use super::super::superblock::Access;
use super::super::volume::{Device, Error, Volume};
use super::super::{BLOCK, MAX_FILE, Refused, zeros};
use super::Files;
use super::content::place;
use super::drafts::{Content, is_draft};

const CORRUPT: Error = Error::Refused(Refused::Corrupt);
/// The bytes a commit writes at most.
const PART: usize = 256 * BLOCK;

/// The root directory.
pub const ROOT: Owner = Owner {
    inode: 1,
    generation: 1,
};

/// Where a name is: by its path from a directory, whose names are all in clear,
/// or in the directory of a handle, as that directory keeps it.
#[derive(Clone, Copy)]
pub(super) enum Place<'n> {
    Path(Owner, &'n str),
    In(Owner, &'n [u8]),
}

/// A name in a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: Vec<u8>,
    /// `None` when its inode is damaged.
    pub kind: Option<Kind>,
    pub size: u64,
    /// When its content changed last.
    pub modified: u64,
}

impl<D: Device> Files<D> {
    /// The files of `volume`. What a power loss left half freed is freed now,
    /// unless the volume may only be read.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::read`] and [`Volume::commit`].
    pub fn mount(volume: Volume<D>) -> Result<Self, Error> {
        let mut files = Self::new(volume);
        files.ready()?;
        if files.volume.superblock()?.flags.access() == Ok(Access::Write) {
            files.finish()?;
        }
        Ok(files)
    }

    /// The handle and the inode of the file at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], and [`Error::NotDirectory`] when the path goes
    /// through a file.
    pub fn lookup(&mut self, path: &str) -> Result<(Owner, Inode), Error> {
        self.lookup_below(ROOT, path)
    }

    /// What is at `path` from the directory `base`.
    fn lookup_below(&mut self, base: Owner, path: &str) -> Result<(Owner, Inode), Error> {
        let mut found = (base, self.open_on_disk(base)?);
        for name in segments(path) {
            let child = self.child(&found.1, name.as_bytes())?;
            found = child.ok_or(Error::NotFound)?;
        }
        Ok(found)
    }

    /// The inode of the file that a handle is for.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`] when the file was removed.
    pub fn open(&mut self, owner: Owner) -> Result<Inode, Error> {
        if let Some(inode) = self.drafts.inode(owner) {
            return Ok(inode);
        }
        let owner = self.drafts.on_disk(owner)?;
        self.open_on_disk(owner)
    }

    /// The inode of the file that a handle is for, unless it was made aside.
    pub(super) fn open_on_disk(&mut self, owner: Owner) -> Result<Inode, Error> {
        if is_draft(owner) {
            return Err(Error::NotFound);
        }
        self.ready()?;
        let inode = self.load(owner.inode)?;
        let is_there = match inode.kind {
            Kind::Free => false,
            Kind::Orphan => self.is_aside(owner.inode),
            Kind::File | Kind::Directory | Kind::GuestLink => true,
        };
        if inode.generation != owner.generation || !is_there {
            return Err(Error::NotFound);
        }
        Ok(inode)
    }

    /// The handle and the inode of what is called `name` in a directory, as it
    /// keeps that name.
    ///
    /// # Errors
    ///
    /// [`Error::NotFound`], [`Error::NotDirectory`], [`Error::BadName`] and
    /// those of [`Files::open`].
    pub fn lookup_in(&mut self, directory: Owner, name: &[u8]) -> Result<(Owner, Inode), Error> {
        let (directory, name) = self.parent(Place::In(directory, name))?;
        self.named(directory, name)?.ok_or(Error::NotFound)
    }

    /// Makes an empty file or directory at `path` and gives its handle.
    ///
    /// # Errors
    ///
    /// [`Error::Exists`], [`Error::BadName`], also in a directory with a key of
    /// its own, and those of [`Files::lookup`].
    pub fn create(&mut self, path: &str, kind: Kind, now: u64) -> Result<Owner, Error> {
        self.create_empty(Place::Path(ROOT, path), new_inode(kind, now), None)
    }

    /// Makes an empty file or directory called `name` in a directory without a
    /// key, and gives its handle.
    ///
    /// # Errors
    ///
    /// Those of [`Files::create`].
    pub fn create_in(
        &mut self,
        (directory, name): (Owner, &[u8]),
        kind: Kind,
        now: u64,
    ) -> Result<Owner, Error> {
        self.create_empty(Place::In(directory, name), new_inode(kind, now), None)
    }

    /// The handle that the next file made will have, which its key is wrapped
    /// for.
    ///
    /// # Errors
    ///
    /// Those of [`Files::open`].
    pub fn next_owner(&mut self) -> Result<Owner, Error> {
        self.ready()?;
        self.next_inode()
    }

    /// Makes an empty file or directory called `name` in a directory, with a key
    /// of its own: `key` as it was wrapped for `owner`, the answer of
    /// [`Files::next_owner`].
    ///
    /// # Errors
    ///
    /// [`Error::OtherHandle`] when the next file has another handle by now, so
    /// that the key has to be wrapped again, [`Error::WrongContent`] for a key
    /// without a class or with a reserved byte in use, and those of [`Files::create`].
    pub fn create_with_key(
        &mut self,
        (directory, name): (Owner, &[u8]),
        kind: Kind,
        (owner, key): (Owner, [u8; FILE_KEY]),
        now: u64,
    ) -> Result<(), Error> {
        let inode = Inode {
            key,
            ..new_inode(kind, now)
        };
        if !inode.has_key() || key[2..8] != [0; 6] {
            return Err(Error::WrongContent);
        }
        let place = Place::In(directory, name);
        self.create_empty(place, inode, Some(owner)).map(drop)
    }

    /// Makes `inode` at `place`, with the handle `promised` if there is one.
    fn create_empty(
        &mut self,
        place: Place<'_>,
        inode: Inode,
        promised: Option<Owner>,
    ) -> Result<Owner, Error> {
        if !matches!(inode.kind, Kind::File | Kind::Directory) {
            return Err(Error::BadName);
        }
        self.operation(|files| files.make_named(place, inode, promised))
    }

    /// Makes `inode`, new, with the name of `place`, which nothing has, and the
    /// handle `promised`, if any was.
    pub(super) fn make_named(
        &mut self,
        place: Place<'_>,
        inode: Inode,
        promised: Option<Owner>,
    ) -> Result<Owner, Error> {
        let (parent, name) = self.parent(place)?;
        self.check_key(parent, &inode)?;
        self.check_absent(parent, name)?;
        let owner = self.new_inode(inode)?;
        if promised.is_some_and(|promised| promised != owner) {
            return Err(Error::OtherHandle);
        }
        self.link(parent, name, owner, inode.created)?;
        Ok(owner)
    }

    /// Makes a file with `data`, all or nothing.
    ///
    /// # Errors
    ///
    /// Those of [`Files::create`] and [`Files::write`].
    pub fn create_with(&mut self, path: &str, data: &[u8], now: u64) -> Result<Owner, Error> {
        let small = self.operation(|files| files.make_with(Place::Path(ROOT, path), data, now));
        if small != Err(Error::TooLarge) {
            return small;
        }
        self.through_orphan(data, now, |files, spare, mut inode| {
            let (parent, name) = files.parent(Place::Path(ROOT, path))?;
            files.volume.superblock_mut()?.first_unfinished = inode.next;
            (inode.kind, inode.next) = (Kind::File, 0);
            files.store(spare.inode, &inode)?;
            files.link(parent, name, spare, now)?;
            Ok(spare)
        })
    }

    /// Makes a file at `place` with `data`, if one commit holds it.
    pub(super) fn make_with(
        &mut self,
        place: Place<'_>,
        data: &[u8],
        now: u64,
    ) -> Result<Owner, Error> {
        let (parent, name) = self.parent(place)?;
        let inode = new_inode(Kind::File, now);
        self.check_key(parent, &inode)?;
        self.check_absent(parent, name)?;
        if data.len() > PART {
            return Err(Error::TooLarge);
        }
        let owner = self.new_inode(inode)?;
        let mut inode = self.load(owner.inode)?;
        self.write_content(owner, &mut inode, 0, data)?;
        self.store(owner.inode, &inode)?;
        self.link(parent, name, owner, now)?;
        Ok(owner)
    }

    /// Reads a file from `offset` on, and gives how many bytes there were.
    ///
    /// # Errors
    ///
    /// [`Error::IsDirectory`], [`Error::WrongContent`] for a file with a key of
    /// its own, and those of [`Files::open`].
    pub fn read(&mut self, owner: Owner, offset: u64, buffer: &mut [u8]) -> Result<usize, Error> {
        let start = self.drafts.content(owner).map(Content::start);
        let mut count = 0;
        let is_past = start.is_some_and(|start| offset >= start);
        if !is_past {
            let on_disk = self.drafts.on_disk(owner)?;
            let inode = self.open_file(on_disk)?;
            let left = start.map_or(u64::MAX, |start| start.saturating_sub(offset));
            let len = usize::try_from(left).unwrap_or(usize::MAX);
            let len = len.min(buffer.len());
            let part = buffer.get_mut(..len).unwrap_or_default();
            count = self.read_content(&inode, offset, part)?;
        }
        let rest = buffer.get_mut(count..).unwrap_or_default();
        let content = self.drafts.content(owner);
        let offset = offset.saturating_add(count as u64);
        Ok(content.map_or(count, |content| {
            count.saturating_add(content.read(offset, rest))
        }))
    }

    /// Writes in a file from `offset` on, in as many commits as it needs, each
    /// whole after a power loss.
    ///
    /// # Errors
    ///
    /// [`Error::Full`], [`Error::TooLarge`] past the longest file, and those of
    /// [`Files::read`].
    pub fn write(&mut self, owner: Owner, offset: u64, data: &[u8], now: u64) -> Result<(), Error> {
        let end = offset.saturating_add(data.len() as u64);
        let bytes = (!data.is_empty()).then_some(offset..end);
        let change = |content: &mut Content| content.write(offset, data, now);
        if self.change_draft(owner, bytes, change)? {
            return Ok(());
        }
        let there = self.moved_to_disk(owner)?;
        if self.write_end(owner, there, (offset, data), now)? {
            return Ok(());
        }
        self.finish()?;
        self.open_to_write(there)?;
        self.write_parts(there, offset, data, (now, now))
    }

    /// Replaces the content of a file, all or nothing, also when what it had is
    /// damaged.
    ///
    /// # Errors
    ///
    /// Those of [`Files::write`].
    pub fn replace(&mut self, owner: Owner, data: &[u8], now: u64) -> Result<(), Error> {
        let len = data.len() as u64;
        let is_done = self.change_draft(owner, Some(0..len), |content| {
            content.resize(len, now);
            content.write(0, data, now);
        })?;
        if is_done {
            return Ok(());
        }
        let owner = self.moved_to_disk(owner)?;
        match self.replace_whole(owner, data, now) {
            Err(Error::Full) if data.is_empty() => self.resize(owner, 0, now),
            Err(Error::Full) => self.operation(|files| files.replace_block(owner, data, now)),
            replaced => replaced,
        }
    }

    /// Replaces the content of a file with new blocks.
    pub(super) fn replace_whole(
        &mut self,
        owner: Owner,
        data: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        let small = self.operation(|files| {
            let mut inode = files.open_to_write(owner)?;
            if data.len() > PART {
                return Err(Error::TooLarge);
            }
            files.unmap(owner, &mut inode, 0..MAX_FILE_BLOCKS)?;
            inode.size = 0;
            files.write_content(owner, &mut inode, 0, data)?;
            (inode.content_changed, inode.inode_changed) = (now, now);
            files.store(owner.inode, &inode)
        });
        if !matches!(small, Err(Error::TooLarge | CORRUPT)) {
            return small;
        }
        self.through_orphan(data, now, |files, spare, new| {
            files.swap_content(owner, spare, new, now)
        })
    }

    /// Gives a file the content of `new`, the inode of `spare`, which takes the
    /// one it had.
    pub(super) fn swap_content(
        &mut self,
        owner: Owner,
        spare: Owner,
        mut new: Inode,
        now: u64,
    ) -> Result<(), Error> {
        let mut inode = self.open_to_write(owner)?;
        core::mem::swap(&mut inode.size, &mut new.size);
        core::mem::swap(&mut inode.extents, &mut new.extents);
        core::mem::swap(&mut inode.extent_tree, &mut new.extent_tree);
        core::mem::swap(&mut inode.tree_owner, &mut new.tree_owner);
        (inode.content_changed, inode.inode_changed) = (now, now);
        self.store(owner.inode, &inode)?;
        self.store(spare.inode, &new)
    }

    /// Replaces the content of a file of one block where it is, which needs no
    /// free block, so what counts wrong passwords goes on in a full volume.
    fn replace_block(&mut self, owner: Owner, data: &[u8], now: u64) -> Result<(), Error> {
        let mut inode = self.open_to_write(owner)?;
        let block = self.run(&inode, 0, 1)?.first.ok_or(Error::Full)?;
        let mut content = zeros();
        let start = content.get_mut(..data.len()).ok_or(Error::Full)?;
        if inode.size > BLOCK as u64 {
            return Err(Error::Full);
        }
        start.copy_from_slice(data);
        self.record.refuse();
        self.volume.put(block, &content)?;
        inode.size = data.len() as u64;
        (inode.content_changed, inode.inode_changed) = (now, now);
        self.store(owner.inode, &inode)
    }

    /// Cuts a file to `size` bytes, or makes it longer with zeros.
    ///
    /// # Errors
    ///
    /// Those of [`Files::write`].
    pub fn resize(&mut self, owner: Owner, size: u64, now: u64) -> Result<(), Error> {
        if size > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let last = size.saturating_sub(1)..size;
        if self.change_draft(owner, Some(last), |content| content.resize(size, now))? {
            return Ok(());
        }
        let owner = self.moved_to_disk(owner)?;
        if self.is_aside(owner.inode) && size < self.open_on_disk(owner)?.size {
            return self.cut_aside(owner, size, now);
        }
        self.operation(|files| {
            let inode = files.open_to_write(owner)?;
            if size < inode.size {
                files.clear_tail(&inode, size)?;
            } else {
                files.check_growth(&inode)?;
            }
            files.set_size(owner, inode, size, now)
        })
    }

    /// Has a file, with a key of its own or not, say that its content changed
    /// last at `modified`, until it changes again.
    ///
    /// # Errors
    ///
    /// [`Error::IsDirectory`], [`Error::ReadOnly`] for a guest's link, and those
    /// of [`Files::open`].
    pub fn set_date(&mut self, owner: Owner, modified: u64, now: u64) -> Result<(), Error> {
        let is_done = self.change_draft(owner, None, |content| {
            (content.modified, content.changed) = (modified, now);
        })?;
        if is_done {
            return Ok(());
        }
        let owner = self.drafts.on_disk(owner)?;
        self.operation(|files| {
            let mut inode = files.open_content(owner)?;
            if inode.kind == Kind::GuestLink {
                return Err(Error::ReadOnly);
            }
            (inode.content_changed, inode.inode_changed) = (modified, now);
            files.store(owner.inode, &inode)
        })
    }

    /// Gives the file `inode` its new size, and lets go of the blocks past it.
    pub(super) fn set_size(
        &mut self,
        owner: Owner,
        mut inode: Inode,
        size: u64,
        now: u64,
    ) -> Result<(), Error> {
        let is_cut = size < inode.size;
        inode.size = size;
        (inode.content_changed, inode.inode_changed) = (now, now);
        if is_cut {
            self.begin(owner, inode)
        } else {
            self.store(owner.inode, &inode)
        }
    }

    /// Up to `most` names of a directory, after the `first` ones. Adding or
    /// removing a name between two calls moves the places of the others.
    ///
    /// # Errors
    ///
    /// [`Error::NotDirectory`], and those of [`Files::open`].
    pub fn list(&mut self, owner: Owner, first: usize, most: usize) -> Result<Vec<Listed>, Error> {
        self.list_from(owner, None, first, most)
    }

    /// Up to `most` names of a directory, after the name `after`, there or not
    /// any more, or from the first one if it is empty. The order never changes,
    /// so going on from the last name told gives what is there all the time
    /// once, whatever changes between two calls.
    ///
    /// # Errors
    ///
    /// Those of [`Files::list`].
    pub fn list_after(
        &mut self,
        owner: Owner,
        after: &[u8],
        most: usize,
    ) -> Result<Vec<Listed>, Error> {
        self.list_from(owner, Some(after), 0, most)
    }

    fn list_from(
        &mut self,
        owner: Owner,
        after: Option<&[u8]>,
        first: usize,
        most: usize,
    ) -> Result<Vec<Listed>, Error> {
        let inode = self.open_directory(owner)?;
        if most == 0 {
            return Ok(Vec::new());
        }
        let (mut before, mut entries) = (first, Vec::new());
        self.each_name(&inode, after, |entry| {
            if before > 0 {
                before = before.saturating_sub(1);
            } else {
                entries.push(entry.clone());
            }
            entries.len() < most
        })?;
        let listed = entries.into_iter().map(|entry| {
            let (kind, size, modified) = match self.load(entry.inode) {
                Ok(inode) if !matches!(inode.kind, Kind::Free | Kind::Orphan) => {
                    (Some(inode.kind), inode.size, inode.content_changed)
                }
                Ok(_) | Err(Error::Refused(_)) => (None, 0, 0),
                Err(error) => return Err(error),
            };
            Ok(Listed {
                name: entry.name.into(),
                kind,
                size,
                modified,
            })
        });
        listed.collect()
    }

    /// Removes the file or the empty directory at `path`. When its inode is
    /// damaged only the name goes, and the blocks it had stay in use.
    ///
    /// # Errors
    ///
    /// [`Error::NotEmpty`], and those of [`Files::lookup`].
    pub fn remove(&mut self, path: &str, now: u64) -> Result<(), Error> {
        self.remove_at(Place::Path(ROOT, path), now)
    }

    /// Removes what is called `name` in a directory, as [`Files::remove`].
    ///
    /// # Errors
    ///
    /// Those of [`Files::remove`].
    pub fn remove_in(&mut self, directory: Owner, name: &[u8], now: u64) -> Result<(), Error> {
        self.remove_at(Place::In(directory, name), now)
    }

    fn remove_at(&mut self, place: Place<'_>, now: u64) -> Result<(), Error> {
        self.operation(|files| {
            let (parent, name) = files.parent(place)?;
            let found = files.named(parent, name);
            if found == Err(CORRUPT) {
                return files.remove_damaged(parent, name, now);
            }
            let (owner, inode) = found?.ok_or(Error::NotFound)?;
            if inode.kind == Kind::Directory {
                files.check_empty(&inode)?;
            }
            files.unlink(parent, name, owner, now)?;
            files.discard(owner, inode)
        })
    }

    fn remove_damaged(&mut self, parent: Owner, name: &[u8], now: u64) -> Result<(), Error> {
        let directory = self.open_directory(parent)?;
        let inode = self.find_name(&directory, name)?.ok_or(Error::NotFound)?;
        let generation = 0;
        self.unlink(parent, name, Owner { inode, generation }, now)
    }

    /// Moves what is at `from` to `to`, all or nothing. A file there is replaced
    /// by a file; a directory is never replaced nor moved below itself.
    ///
    /// # Errors
    ///
    /// [`Error::Exists`], [`Error::BadName`], and those of [`Files::lookup`].
    pub fn rename(&mut self, from: &str, to: &str, now: u64) -> Result<(), Error> {
        self.rename_below(ROOT, from, to, now)
    }

    /// Moves what is at `from` to `to`, both from the directory `base`, as
    /// [`Files::rename`].
    ///
    /// # Errors
    ///
    /// Those of [`Files::rename`], also for a `base` with a key of its own, whose
    /// names are not in clear.
    pub fn rename_below(
        &mut self,
        base: Owner,
        from: &str,
        to: &str,
        now: u64,
    ) -> Result<(), Error> {
        self.rename_at(Place::Path(base, from), Place::Path(base, to), now)
    }

    /// Moves what has a name in a directory to another name there or in another
    /// directory, as [`Files::rename`]. A directory stays in the one it is in,
    /// since its handle does not tell what is below it.
    ///
    /// # Errors
    ///
    /// Those of [`Files::rename`], and [`Error::BadName`] for a file without a
    /// key into a directory with one.
    pub fn rename_in(
        &mut self,
        from: (Owner, &[u8]),
        to: (Owner, &[u8]),
        now: u64,
    ) -> Result<(), Error> {
        self.rename_at(Place::In(from.0, from.1), Place::In(to.0, to.1), now)
    }

    fn rename_at(&mut self, from: Place<'_>, to: Place<'_>, now: u64) -> Result<(), Error> {
        self.operation(|files| {
            let (source, target) = (files.parent(from)?, files.parent(to)?);
            let (owner, inode) = files.named(source.0, source.1)?.ok_or(Error::NotFound)?;
            if source == target {
                return Ok(());
            }
            if inode.kind == Kind::Directory && source.0 != target.0 && may_go_below(from, to) {
                return Err(Error::BadName);
            }
            files.check_key(target.0, &inode)?;
            let replaced = files.named(target.0, target.1)?;
            files.unlink(source.0, source.1, owner, now)?;
            if let Some((old, replaced)) = replaced {
                if replaced.kind == Kind::Directory || inode.kind == Kind::Directory {
                    return Err(Error::Exists);
                }
                files.unlink(target.0, target.1, old, now)?;
                files.discard(old, replaced)?;
            }
            files.link(target.0, target.1, owner, now)
        })
    }

    /// Runs `change` and commits what it did, or forgets it when it fails. What
    /// it leaves to be freed goes in the same commit if it fits, and otherwise
    /// in the next ones: an error there is for the operation after this one.
    pub(super) fn operation<T>(
        &mut self,
        change: impl Fn(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.finish()?;
        let mut is_changed = false;
        let whole = self.transaction(|files| {
            let value = change(files)?;
            is_changed = true;
            if files.is_unfinished()? {
                files.finish_first()?;
            }
            Ok(value)
        });
        let value = match whole {
            Err(error) if is_changed && error != Error::Device => self.transaction(change)?,
            whole => whole?,
        };
        self.finish_later();
        Ok(value)
    }

    /// Frees what is left to be freed now, or else before the next change.
    pub(super) fn finish_later(&mut self) {
        if self.finish().is_err() {
            self.abort();
        }
    }

    /// Makes `change` in one commit. When the volume has no room for it on top of
    /// what the log has, that goes in a block commit of its own first.
    pub(super) fn transaction<T>(
        &mut self,
        mut change: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let done = self.attempt(&mut change);
        if matches!(done, Err(Error::TooLarge | Error::Full)) && self.volume.is_logged() {
            self.commit_blocks()?;
            return self.attempt(&mut change);
        }
        done
    }

    fn attempt<T>(
        &mut self,
        change: &mut impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.has_taken = false;
        let done = change(self).and_then(|value| {
            self.leaves_room()?;
            self.commit().map(|()| value)
        });
        if done.is_err() {
            self.abort();
        }
        done
    }

    /// Checks that the blocks taken since the last commit leave the files in
    /// memory theirs.
    fn leaves_room(&mut self) -> Result<(), Error> {
        if !self.has_taken || self.has_free(self.drafts.reserved())? {
            return Ok(());
        }
        Err(Error::Full)
    }

    /// Writes `data` to a file without a name, in as many commits as it needs,
    /// and then runs `take` on it in one, which names it or takes its content.
    /// What is left of it is freed.
    fn through_orphan<T>(
        &mut self,
        data: &[u8],
        now: u64,
        take: impl Fn(&mut Self, Owner, Inode) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.finish()?;
        let spare = self.new_orphan(now)?;
        let taken = self.write_parts(spare, 0, data, (now, now)).and_then(|()| {
            self.transaction(|files| {
                let inode = files.load(spare.inode)?;
                take(files, spare, inode)
            })
        });
        self.finish_later();
        taken
    }

    /// Makes an empty file without a name, the first of the unfinished list.
    pub(super) fn new_orphan(&mut self, now: u64) -> Result<Owner, Error> {
        self.transaction(|files| {
            let spare = files.new_inode(new_inode(Kind::Orphan, now))?;
            let orphan = files.load(spare.inode)?;
            files.begin(spare, orphan)?;
            Ok(spare)
        })
    }

    pub(super) fn write_parts(
        &mut self,
        owner: Owner,
        offset: u64,
        data: &[u8],
        (modified, changed): (u64, u64),
    ) -> Result<(), Error> {
        if offset.saturating_add(data.len() as u64) > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let (mut at, mut left, mut part) = (offset, data, PART);
        while !left.is_empty() {
            let len = left.len().min(part.saturating_sub(place(at)));
            let parts = left.split_at_checked(len);
            let (now_written, later) = parts
                .filter(|(now_written, _)| !now_written.is_empty())
                .ok_or(Error::TooLarge)?;
            let written = self.transaction(|files| {
                let mut inode = files.load(owner.inode)?;
                files.write_content(owner, &mut inode, at, now_written)?;
                (inode.content_changed, inode.inode_changed) = (modified, changed);
                files.store(owner.inode, &inode)
            });
            match written {
                Ok(()) => {
                    at = at.saturating_add(len as u64);
                    left = later;
                }
                Err(Error::TooLarge) => part >>= 1,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// The inode of what has content, in clear or not.
    pub(super) fn open_content(&mut self, owner: Owner) -> Result<Inode, Error> {
        let inode = self.open_on_disk(owner)?;
        if inode.kind == Kind::Directory {
            return Err(Error::IsDirectory);
        }
        Ok(inode)
    }

    /// The inode of what has its content in clear.
    fn open_file(&mut self, owner: Owner) -> Result<Inode, Error> {
        let inode = self.open_content(owner)?;
        if inode.has_key() {
            return Err(Error::WrongContent);
        }
        Ok(inode)
    }

    pub(super) fn open_to_write(&mut self, owner: Owner) -> Result<Inode, Error> {
        let inode = self.open_file(owner)?;
        if inode.kind == Kind::GuestLink {
            return Err(Error::ReadOnly);
        }
        Ok(inode)
    }

    fn open_directory(&mut self, owner: Owner) -> Result<Inode, Error> {
        let inode = self.open_on_disk(owner)?;
        if inode.kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        Ok(inode)
    }

    /// The directory that has the name at `place`, and that name. A path only
    /// changes directories without a key, whose names are in clear.
    fn parent<'p>(&mut self, place: Place<'p>) -> Result<(Owner, &'p [u8]), Error> {
        let (owner, name, by_path) = match place {
            Place::Path(base, path) => {
                let path = path.trim_end_matches('/');
                let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
                if !is_name(name.as_bytes()) {
                    return Err(Error::BadName);
                }
                (self.lookup_below(base, directory)?.0, name.as_bytes(), true)
            }
            Place::In(directory, name) => (directory, name, false),
        };
        let directory = self.open_directory(owner)?;
        if !directory.naming().takes(name) || (by_path && directory.has_key()) {
            return Err(Error::BadName);
        }
        Ok((owner, name))
    }

    /// Refuses a file without a key in a directory with one, where it would
    /// pass for a file of the account.
    fn check_key(&mut self, directory: Owner, inode: &Inode) -> Result<(), Error> {
        if self.open_directory(directory)?.has_key() && !inode.has_key() {
            return Err(Error::BadName);
        }
        Ok(())
    }

    /// What `name` is for in the directory `inode`.
    fn child(&mut self, inode: &Inode, name: &[u8]) -> Result<Option<(Owner, Inode)>, Error> {
        if inode.kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        let Some(number) = self.find_name(inode, name)? else {
            return Ok(None);
        };
        let child = self.load(number)?;
        if matches!(child.kind, Kind::Free | Kind::Orphan) {
            return Err(CORRUPT);
        }
        let owner = Owner {
            inode: number,
            generation: child.generation,
        };
        Ok(Some((owner, child)))
    }

    fn named(&mut self, directory: Owner, name: &[u8]) -> Result<Option<(Owner, Inode)>, Error> {
        let inode = self.open_directory(directory)?;
        self.child(&inode, name)
    }

    fn check_absent(&mut self, directory: Owner, name: &[u8]) -> Result<(), Error> {
        match self.named(directory, name)? {
            Some(_) => Err(Error::Exists),
            None => Ok(()),
        }
    }

    pub(super) fn check_empty(&mut self, inode: &Inode) -> Result<(), Error> {
        let mut is_empty = true;
        self.each_name(inode, None, |_| {
            is_empty = false;
            false
        })?;
        if is_empty {
            Ok(())
        } else {
            Err(Error::NotEmpty)
        }
    }

    fn link(&mut self, directory: Owner, name: &[u8], to: Owner, now: u64) -> Result<(), Error> {
        let mut inode = self.open_directory(directory)?;
        self.add_name(directory, &mut inode, name, to.inode)?;
        self.record.add(&Entry::AddName {
            directory: directory.inode,
            name: named(name, to),
        });
        (inode.content_changed, inode.inode_changed) = (now, now);
        self.store(directory.inode, &inode)
    }

    fn unlink(
        &mut self,
        directory: Owner,
        name: &[u8],
        from: Owner,
        now: u64,
    ) -> Result<(), Error> {
        let mut inode = self.open_directory(directory)?;
        self.remove_name(&inode, name)?;
        self.record.add(&Entry::RemoveName {
            directory: directory.inode,
            name: named(name, from),
        });
        (inode.content_changed, inode.inode_changed) = (now, now);
        self.store(directory.inode, &inode)
    }

    /// Leaves a file without a name to be freed.
    fn discard(&mut self, owner: Owner, inode: Inode) -> Result<(), Error> {
        let orphan = Inode {
            kind: Kind::Orphan,
            ..inode
        };
        self.begin(owner, orphan)
    }
}

/// `name` for the file of `owner`, as the log has it.
fn named(name: &[u8], owner: Owner) -> directory::Entry {
    directory::Entry {
        inode: owner.inode,
        name: name.into(),
    }
}

/// An empty inode made `now`.
pub(super) fn new_inode(kind: Kind, now: u64) -> Inode {
    Inode {
        kind,
        created: now,
        content_changed: now,
        inode_changed: now,
        ..Inode::default()
    }
}

/// Whether what is at `from` could go below itself at `to`; two paths are from
/// the same directory.
fn may_go_below(from: Place<'_>, to: Place<'_>) -> bool {
    let (Place::Path(_, from), Place::Path(_, to)) = (from, to) else {
        return true;
    };
    let mut inside = segments(to);
    segments(from).all(|part| inside.next() == Some(part))
}

/// The names a path goes through.
fn segments(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|segment| !segment.is_empty())
}
