//! Encrypted files in memory, for a home without a volume.
//!
//! Attack: `fuzz vault_items`

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use adkos_fs::v7::Block;
use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::inode::FILE_KEY;

use super::{Keyed, MOVED_ON, Store};
use crate::account::{Failure, NOT_FOUND};

/// What holds the directories, which no file made here is.
const NOWHERE: u64 = 0;

/// The files and directories, numbered as they are made.
#[derive(Debug, Default, Clone)]
pub struct Shelf(RefCell<Contents>);

#[derive(Debug, Default, Clone)]
struct Contents {
    made: u64,
    /// By the directory they are in and their name, which for a directory is
    /// its path.
    files: BTreeMap<(u64, Vec<u8>), File>,
}

#[derive(Debug, Clone)]
struct File {
    keyed: Keyed,
    first: Option<Box<Block>>,
    size: u64,
}

impl Contents {
    const fn next(&self) -> Owner {
        Owner {
            inode: self.made.saturating_add(1),
            generation: 1,
        }
    }

    fn add(&mut self, at: (u64, Vec<u8>), keyed: Keyed) -> Result<(), Failure> {
        if keyed.0 != self.next() {
            return Err(MOVED_ON);
        }
        self.made = keyed.0.inode;
        let file = File {
            keyed,
            first: None,
            size: 0,
        };
        self.files.insert(at, file);
        Ok(())
    }

    fn file(&mut self, file: Owner) -> Result<&mut File, Failure> {
        let mut files = self.files.values_mut();
        files.find(|held| held.keyed.0 == file).ok_or(NOT_FOUND)
    }
}

impl Shelf {
    /// Removes all that the directory at `path` holds.
    pub fn empty(&self, path: &str) {
        if let Ok((directory, _)) = self.open(path) {
            let files = &mut self.0.borrow_mut().files;
            files.retain(|(parent, _), _| *parent != directory.inode);
        }
    }

    /// Removes the directory at `path`, which is empty.
    pub fn remove_directory(&self, path: &str) {
        let at = (NOWHERE, Vec::from(path));
        self.0.borrow_mut().files.remove(&at);
    }

    /// The files with content, by number, and their sizes.
    #[must_use]
    pub fn files(&self) -> Vec<(Owner, u64)> {
        let contents = self.0.borrow();
        let files = contents.files.values().filter(|file| file.first.is_some());
        let mut files: Vec<_> = files.map(|file| (file.keyed.0, file.size)).collect();
        files.sort_by_key(|(file, _)| file.inode);
        files
    }

    /// The paths of the directories.
    #[must_use]
    pub fn directories(&self) -> Vec<String> {
        let contents = self.0.borrow();
        let directories = contents.files.keys().filter(|(at, _)| *at == NOWHERE);
        directories
            .map(|(_, path)| String::from_utf8_lossy(path).into_owned())
            .collect()
    }
}

impl Store for Shelf {
    fn open(&self, path: &str) -> Result<Keyed, Failure> {
        let at = (NOWHERE, Vec::from(path));
        let contents = self.0.borrow();
        let found = contents.files.get(&at).ok_or(NOT_FOUND)?;
        Ok(found.keyed)
    }

    fn next(&self) -> Result<Owner, Failure> {
        Ok(self.0.borrow().next())
    }

    fn make(&self, path: &str, file: Owner, key: &[u8; FILE_KEY]) -> Result<(), Failure> {
        let at = (NOWHERE, Vec::from(path));
        self.0.borrow_mut().add(at, (file, *key))
    }

    fn find(&self, directory: Owner, name: &[u8]) -> Result<(Keyed, u64), Failure> {
        let at = (directory.inode, Vec::from(name));
        let contents = self.0.borrow();
        let found = contents.files.get(&at).ok_or(NOT_FOUND)?;
        Ok((found.keyed, found.size))
    }

    fn create(
        &self,
        (directory, name): (Owner, &[u8]),
        file: Owner,
        key: &[u8; FILE_KEY],
    ) -> Result<(), Failure> {
        let at = (directory.inode, Vec::from(name));
        self.0.borrow_mut().add(at, (file, *key))
    }

    fn read(&self, file: Owner, block: &mut Block) -> Result<bool, Failure> {
        let mut contents = self.0.borrow_mut();
        let first = contents.file(file)?.first.as_deref();
        Ok(first.map(|first| *block = *first).is_some())
    }

    fn write(&self, file: Owner, block: &Block, size: u64) -> Result<(), Failure> {
        let mut contents = self.0.borrow_mut();
        let held = contents.file(file)?;
        held.first = Some(Box::new(*block));
        held.size = size;
        Ok(())
    }

    fn remove(&self, directory: Owner, name: &[u8]) -> Result<(), Failure> {
        let at = (directory.inode, Vec::from(name));
        let removed = self.0.borrow_mut().files.remove(&at);
        removed.map(drop).ok_or(NOT_FOUND)
    }

    fn rename(&self, directory: Owner, name: &[u8], new: &[u8]) -> Result<(), Failure> {
        let mut contents = self.0.borrow_mut();
        let at = (directory.inode, Vec::from(name));
        let moved = contents.files.remove(&at).ok_or(NOT_FOUND)?;
        let at = (directory.inode, Vec::from(new));
        contents.files.insert(at, moved);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
