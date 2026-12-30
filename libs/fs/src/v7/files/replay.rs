//! The log after a mount: its entries are done again on the files of the block
//! commit in force, in memory, and the next commit takes the result to the disk.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/tree_props.rs::a_power_cut_keeps_whole_operations`

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::super::Refused;
use super::super::crypt::Tag;
use super::super::directory::Entry as Name;
use super::super::extents::Owner;
use super::super::inode::{Extent, Inode, Kind, MAX_FILE_BLOCKS};
use super::super::log::Entry;
use super::super::volume::{Device, Error};
use super::Files;
use super::record::Record;
use super::space::Run;

const CORRUPT: Error = Error::Refused(Refused::Corrupt);

/// What the logical commits left out so far would have changed.
#[derive(Default)]
struct LeftOut {
    /// The files that lack a change.
    files: BTreeSet<u64>,
    /// Whether one would have moved a directory to another.
    directory: bool,
}

impl<D: Device> Files<D> {
    /// Takes the changes that the log of a volume just read from the disk has,
    /// at the mount or after a commit that failed.
    pub(super) fn ready(&mut self) -> Result<(), Error> {
        let Some(log) = self.volume.start_replay()? else {
            return Ok(());
        };
        self.full.clear();
        self.freed.clear();
        self.freed_inodes.clear();
        self.freed_before = 0;
        self.record.refuse();
        let done = self
            .set_aside_named(&log.left_out)
            .and_then(|()| self.replay(&log.commits));
        self.volume.end_replay(done.is_ok());
        self.record = Record::new();
        done
    }

    /// Does each logical commit again, as a whole or not at all. One that meets
    /// damage is left out, with those after it that change the same files, so that
    /// a damaged file never keeps the others from being read. Without some of the
    /// commits before it one may lack a free block, or room in a block commit.
    fn replay(&mut self, commits: &[Vec<Entry>]) -> Result<(), Error> {
        for commit in commits {
            self.set_aside_named(commit)?;
        }
        let mut left_out = LeftOut::default();
        let reserved = self.reserve_inodes(commits, &mut left_out)?;
        for commit in commits {
            self.redo_commit(commit, &mut left_out)?;
        }
        self.free_reserved(reserved)
    }

    /// Takes the number of every inode that the log makes before anything else
    /// may use up the room, so that none that is left out goes to another file
    /// under the same generation. Answers those it took.
    fn reserve_inodes(
        &mut self,
        commits: &[Vec<Entry>],
        left_out: &mut LeftOut,
    ) -> Result<BTreeSet<u64>, Error> {
        let mut reserved = BTreeSet::new();
        for entry in commits.iter().flatten() {
            let Entry::Make { owner, .. } = entry else {
                continue;
            };
            check(!left_out.files.contains(&owner.inode) && reserved.insert(owner.inode))?;
            if let Err(error) = self.reserve_inode(*owner) {
                self.undo_step(error)?;
                self.never_give(*owner)?;
                reserved.remove(&owner.inode);
                left_out.files.insert(owner.inode);
            }
            self.keep_step();
        }
        Ok(reserved)
    }

    /// Frees the numbers that were `reserved` for inodes not made.
    fn free_reserved(&mut self, mut reserved: BTreeSet<u64>) -> Result<(), Error> {
        for number in &self.freed_inodes {
            reserved.remove(number);
        }
        for number in reserved {
            match self.load(number) {
                Ok(inode) if inode.kind == Kind::Free => self.freed_inodes.push(number),
                Ok(_) | Err(Error::Refused(_)) => {}
                Err(error) => return Err(error),
            }
        }
        self.keep_step();
        Ok(())
    }

    /// Does `commit` again, or leaves it out. A damaged file that it removes goes
    /// away all the same: a second try leaves in use the blocks that could not be
    /// freed. No commit removes two files.
    fn redo_commit(&mut self, commit: &[Entry], left_out: &mut LeftOut) -> Result<(), Error> {
        let mut stuck = None;
        for _ in 0..2 {
            let Err((inode, error)) = self.redo_all(commit, left_out, stuck) else {
                self.keep_step();
                return Ok(());
            };
            self.undo_step(error)?;
            self.lost.insert(inode);
            stuck = Some(inode);
        }
        self.leave_out(commit, left_out)
    }

    fn keep_step(&mut self) {
        self.volume.keep();
        self.freed_before = self.freed_inodes.len();
    }

    /// Undoes what met damage or lacked room.
    fn undo_step(&mut self, error: Error) -> Result<(), Error> {
        match error {
            CORRUPT | Error::Full | Error::TooLarge => {
                self.abort();
                Ok(())
            }
            error => Err(error),
        }
    }

    /// Does the entries of `commit` again, up to one that fails, whose inode the
    /// answer has. The blocks of the file `stuck` cannot be freed.
    fn redo_all(
        &mut self,
        commit: &[Entry],
        left_out: &LeftOut,
        stuck: Option<u64>,
    ) -> Result<(), (u64, Error)> {
        for entry in commit {
            let (inode, named) = entry.inodes();
            let is_stuck = stuck == Some(inode);
            let is_damaged = named.is_none() && (is_stuck || left_out.files.contains(&inode));
            self.check_name(entry, commit, left_out)?;
            let done = match entry {
                _ if is_damaged && !removes(commit, inode) => Err(CORRUPT),
                Entry::Free(owner) if is_damaged => self.free_damaged(*owner, is_stuck),
                _ if is_damaged => Ok(()),
                _ => self.redo(entry),
            };
            done.map_err(|error| (inode, error))?;
        }
        Ok(())
    }

    /// Refuses a change of a name that would do harm after what was `left_out`: a
    /// new name of a file that lacks a change, maybe in place of a whole one, a
    /// directory removed with something still in it, and one moved when another
    /// was not, since it could now be below itself.
    fn check_name(
        &mut self,
        entry: &Entry,
        commit: &[Entry],
        left_out: &LeftOut,
    ) -> Result<(), (u64, Error)> {
        let (inode, checked) = match entry {
            Entry::AddName { name, .. } if left_out.files.contains(&name.inode) => {
                (name.inode, Err(CORRUPT))
            }
            Entry::AddName { name, .. } if left_out.directory => {
                let moves = self.moves_directory(entry, commit);
                (name.inode, moves.and_then(|moves| check(!moves)))
            }
            Entry::RemoveName { name, .. } if removes(commit, name.inode) => {
                (name.inode, self.check_removable(name.inode))
            }
            _ => return Ok(()),
        };
        checked.map_err(|error| (inode, error))
    }

    fn check_removable(&mut self, number: u64) -> Result<(), Error> {
        if !self.is_directory(number)? {
            return Ok(());
        }
        let inode = self.load(number)?;
        match self.check_empty(&inode) {
            Err(Error::NotEmpty) => Err(CORRUPT),
            checked => checked,
        }
    }

    /// Whether `entry` puts in a directory one that `commit` takes out of another.
    fn moves_directory(&mut self, entry: &Entry, commit: &[Entry]) -> Result<bool, Error> {
        let Entry::AddName {
            directory: to,
            name,
        } = entry
        else {
            return Ok(false);
        };
        let is_moved = commit.iter().any(|entry| {
            matches!(entry, Entry::RemoveName { directory: from, name: old }
                if from != to && old.inode == name.inode)
        });
        Ok(is_moved && self.is_directory(name.inode)?)
    }

    /// Frees a file whose blocks may not be the ones the log knows, or cannot be
    /// freed when it `is_stuck`. An inode that is damaged itself stays as it is.
    fn free_damaged(&mut self, owner: Owner, is_stuck: bool) -> Result<(), Error> {
        let mut inode = match self.used(owner.inode) {
            Err(Error::Refused(_)) => return Ok(()),
            inode => inode?,
        };
        check(inode.generation == owner.generation)?;
        if !is_stuck {
            self.unmap(owner, &mut inode, 0..MAX_FILE_BLOCKS)?;
        }
        self.free_inode(owner)
    }

    /// Notes what `commit` would have changed. What it says of a directory
    /// besides its names are dates.
    fn leave_out(&mut self, commit: &[Entry], left_out: &mut LeftOut) -> Result<(), Error> {
        for entry in commit {
            left_out.directory |= self.moves_directory(entry, commit)?;
            let (inode, named) = entry.inodes();
            if named.is_none() && !self.is_directory(inode)? {
                left_out.files.insert(inode);
                self.lost.insert(inode);
            }
        }
        Ok(())
    }

    fn is_directory(&mut self, number: u64) -> Result<bool, Error> {
        match self.load(number) {
            Err(Error::Refused(_)) => Ok(false),
            inode => Ok(inode?.kind == Kind::Directory),
        }
    }

    /// Keeps the blocks that `entries` name from being chosen. They are of no
    /// more groups than a commit has room for the bitmaps of.
    fn set_aside_named(&mut self, entries: &[Entry]) -> Result<(), Error> {
        let slots = self.volume.committed().space.journal().slots() as usize;
        for entry in entries {
            if let Entry::AddExtent { extent, .. } = entry {
                self.set_aside(run(*extent));
            }
            check(self.freed.len() <= slots)?;
        }
        Ok(())
    }

    fn redo(&mut self, entry: &Entry) -> Result<(), Error> {
        match entry {
            Entry::Set {
                owner,
                size,
                created,
                content_changed,
                inode_changed,
            } => {
                let mut inode = self.used(owner.inode)?;
                check(inode.generation == owner.generation)?;
                if inode.kind == Kind::Directory {
                    check(*size == 0)?;
                } else {
                    inode.size = *size;
                }
                inode.created = *created;
                inode.content_changed = *content_changed;
                inode.inode_changed = *inode_changed;
                let space = self.volume.committed().space;
                inode.check(space)?;
                self.store(owner.inode, &inode)
            }
            Entry::AddExtent {
                inode,
                extent,
                tags,
            } => self.redo_extent(*inode, *extent, tags),
            Entry::FreeRange {
                inode: number,
                logical,
                blocks,
            } => {
                let mut inode = self.used(*number)?;
                let range = *logical..logical.saturating_add(*blocks);
                self.unmap(owner(*number, &inode), &mut inode, range)?;
                self.store(*number, &inode)
            }
            Entry::Make {
                owner,
                created,
                kind,
                key,
            } => {
                let inode = Inode {
                    kind: *kind,
                    created: *created,
                    key: *key,
                    ..Inode::default()
                };
                self.make_again(*owner, inode)
            }
            Entry::AddName { directory, name } => self.redo_add_name(*directory, name),
            Entry::RemoveName { directory, name } => {
                let inode = self.directory(*directory)?;
                check(self.find_name(&inode, &name.name)? == Some(name.inode))?;
                self.remove_name(&inode, &name.name)
            }
            Entry::Free(owner) => self.redo_free(*owner),
        }
    }

    fn redo_add_name(&mut self, directory: u64, name: &Name) -> Result<(), Error> {
        let mut inode = self.directory(directory)?;
        let named = self.used(name.inode)?;
        check(inode.naming().takes(&name.name))?;
        check(named.has_key() || !inode.has_key())?;
        check(self.find_name(&inode, &name.name)?.is_none())?;
        let directory = owner(directory, &inode);
        self.add_name(directory, &mut inode, &name.name, name.inode)?;
        self.store(directory.inode, &inode)
    }

    fn redo_free(&mut self, owner: Owner) -> Result<(), Error> {
        let inode = self.used(owner.inode)?;
        let is_empty = inode.extent_tree == 0
            && inode.extents == [None; 2]
            && inode.guest_attributes == (0, 0);
        check(inode.generation == owner.generation && is_empty)?;
        self.free_inode(owner)
    }

    fn redo_extent(&mut self, number: u64, extent: Extent, tags: &[Tag]) -> Result<(), Error> {
        let mut inode = self.used(number)?;
        check(inode.kind != Kind::Directory)?;
        self.take(run(extent))?;
        self.volume.adopt(extent, tags)?;
        self.add_extent(owner(number, &inode), &mut inode, extent)?;
        self.store(number, &inode)
    }

    /// The inode `number`, which a name or an entry before is for.
    fn used(&mut self, number: u64) -> Result<Inode, Error> {
        let inode = self.load(number)?;
        check(!matches!(inode.kind, Kind::Free | Kind::Orphan))?;
        Ok(inode)
    }

    fn directory(&mut self, number: u64) -> Result<Inode, Error> {
        let inode = self.used(number)?;
        check(inode.kind == Kind::Directory)?;
        Ok(inode)
    }
}

/// Whether `commit` takes the name of the file or directory `inode` and frees it.
fn removes(commit: &[Entry], inode: u64) -> bool {
    let has_name =
        |entry: &Entry| matches!(entry, Entry::RemoveName { name, .. } if name.inode == inode);
    let is_freed = |entry: &Entry| matches!(entry, Entry::Free(owner) if owner.inode == inode);
    commit.iter().any(has_name) && commit.iter().any(is_freed)
}

const fn owner(number: u64, inode: &Inode) -> Owner {
    Owner {
        inode: number,
        generation: inode.generation,
    }
}

const fn run(extent: Extent) -> Run {
    Run {
        first: extent.physical,
        len: extent.len,
    }
}

fn check(holds: bool) -> Result<(), Error> {
    if holds { Ok(()) } else { Err(CORRUPT) }
}
