//! An account's items kept as files with a key of their own, in a directory
//! that has one too, so that whoever holds only the key of the volume reads
//! neither their names nor their content. The directory opens once the account
//! was unlocked since boot; each item, while its [`Class`] does.
//!
//! The file of an item holds its text sealed under its name, so another file in
//! its place, or a changed one, opens nothing.
//!
//! An item is replaced whole: a new file, under a new key, is written beside it
//! and then renamed over it. A cut leaves the old item or the new one, and at
//! most an unfinished file, which the next item stored removes.
//!
//! Attack: `mutants libs/vault/src/*.rs`

use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::{TAG, open, seal};
use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::inode::{FILE_KEY, Kind};
use adkos_fs::v7::{BLOCK, Block};

use crate::account::{BAD_NAME, Failure, NOT_FOUND, TAMPERED, path, valid};
use crate::file_key::{Class, ClassKey, FileKey, OWN_KEY, Place, class_of};
use crate::header::Suite;
use crate::keyring::Keyring;
use crate::{NONCE, Secret};

pub mod memory;

/// The longest text an item holds, small enough that one reply carries it.
pub const MAX_ITEM: usize = 256;

/// A text longer than [`MAX_ITEM`].
pub const TOO_LARGE: Failure = "too large";
/// A write that starts after the item's end.
pub const PAST_THE_END: Failure = "past the end";
/// What the store answers when the next file is no longer the one whose key
/// was wrapped.
pub const MOVED_ON: Failure = "moved on";

/// Where an account keeps its items, in its own directory.
pub const DIRECTORY: &str = "home";
/// The name a file has until it is whole, which no item can have.
const UNFINISHED: &str = ".unfinished";
/// How many times a key is wrapped for the next file. Only another program
/// takes the number meanwhile, and `users` makes one file at a time.
const ATTEMPTS: usize = 3;

/// A file or directory, with its key as it is kept.
pub type Keyed = (Owner, [u8; FILE_KEY]);

/// Where the encrypted files live: each call is done whole or not at all.
pub trait Store {
    /// The directory with a key at `path`, or [`NOT_FOUND`].
    fn open(&self, path: &str) -> Result<Keyed, Failure>;
    /// What the next file made will be.
    fn next(&self) -> Result<Owner, Failure>;
    /// Makes the directory that [`Store::open`] finds, or fails with
    /// [`MOVED_ON`] when `file` is not the next one.
    fn make(&self, path: &str, file: Owner, key: &[u8; FILE_KEY]) -> Result<(), Failure>;
    /// The file called `name` in `directory` and its size, or [`NOT_FOUND`].
    fn find(&self, directory: Owner, name: &[u8]) -> Result<(Keyed, u64), Failure>;
    /// Makes an empty file, or fails as [`Store::make`] does.
    fn create(
        &self,
        place: (Owner, &[u8]),
        file: Owner,
        key: &[u8; FILE_KEY],
    ) -> Result<(), Failure>;
    /// Copies the first block of `file` into `block`; false when it has none.
    fn read(&self, file: Owner, block: &mut Block) -> Result<bool, Failure>;
    /// Writes the first block of `file` and gives it `size` bytes, from 1 to
    /// [`BLOCK`].
    fn write(&self, file: Owner, block: &Block, size: u64) -> Result<(), Failure>;
    /// Removes a file, or fails with [`NOT_FOUND`].
    fn remove(&self, directory: Owner, name: &[u8]) -> Result<(), Failure>;
    /// Renames a file of `directory`, over the one called `new` if there is one.
    fn rename(&self, directory: Owner, name: &[u8], new: &[u8]) -> Result<(), Failure>;
}

/// Fills bytes with fresh random ones, or says why there are none.
pub type Random<'r> = &'r mut dyn FnMut(&mut [u8]) -> Result<(), Failure>;

/// The items of the account `name` on the volume `volume`, which open with what
/// `keys` holds of the account.
#[derive(Debug)]
pub struct Home<'a, S> {
    pub store: &'a S,
    pub suite: Suite,
    pub volume: [u8; 32],
    pub name: &'a str,
    pub keys: &'a Keyring,
}

/// A directory and its key.
struct Directory {
    file: Owner,
    key: FileKey,
}

impl Directory {
    fn sealed(&self, name: &str) -> Result<Vec<u8>, Failure> {
        self.key.names().seal(name).ok_or(BAD_NAME)
    }
}

impl<S: Store> Home<'_, S> {
    /// The class and the text of `item`.
    pub fn load(&self, item: &str) -> Result<(Class, Secret<Vec<u8>>), Failure> {
        let directory = self.open(item)?;
        let name = directory.sealed(item)?;
        let (found, size) = self.store.find(directory.file, &name)?;
        let (class, key) = self.unwrapped(Kind::File, &found)?;
        let mut block = Secret::new([0; BLOCK]);
        if !self.store.read(found.0, block.expose_mut())? {
            return Err(TAMPERED);
        }
        key.content().decrypt(0, block.expose_mut());
        let text = opened(&key, item, (block.expose(), size)).ok_or(TAMPERED)?;
        Ok((class, text))
    }

    /// Keeps `text` as `item`, in `class`, making the directory if it is the
    /// first one, and answers the size of its file. `random` is called only once
    /// every check passed.
    pub fn save(
        &self,
        item: &str,
        (text, class): (&[u8], Class),
        random: Random<'_>,
    ) -> Result<u64, Failure> {
        if text.len() > MAX_ITEM {
            return Err(TOO_LARGE);
        }
        self.class_key(class)?;
        let directory = match self.open(item) {
            Err(NOT_FOUND) => self.make(random)?,
            opened => opened?,
        };
        let (unfinished, name) = (directory.sealed(UNFINISHED)?, directory.sealed(item)?);
        self.may_replace(&directory, &name)?;
        match self.store.remove(directory.file, &unfinished) {
            Ok(()) | Err(NOT_FOUND) => {}
            Err(failure) => return Err(failure),
        }
        let at = (directory.file, &unfinished[..]);
        self.write(at, (item, text, class), random)
            .and_then(|size| {
                self.store.rename(directory.file, &unfinished, &name)?;
                Ok(size)
            })
            .inspect_err(|_| {
                self.store
                    .remove(directory.file, &unfinished)
                    .unwrap_or_default();
            })
    }

    /// Fails while an item that is there opens only once the account is
    /// unlocked, and it is not.
    fn may_replace(&self, directory: &Directory, name: &[u8]) -> Result<(), Failure> {
        match self.store.find(directory.file, name) {
            Ok(((_, key), _)) if class_of(&key) == Ok(Some(Class::Unlocked)) => {
                self.class_key(Class::Unlocked).map(drop)
            }
            _ => Ok(()),
        }
    }

    /// Makes the file at `at` with `text` sealed as `item`, and answers its size.
    fn write(
        &self,
        at: (Owner, &[u8]),
        (item, text, class): (&str, &[u8], Class),
        random: Random<'_>,
    ) -> Result<u64, Failure> {
        let (file, key) = self.keyed(Kind::File, class, random, |file, key| {
            self.store.create(at, file, key)
        })?;
        let mut nonce = [0; NONCE];
        random(&mut nonce)?;
        let (mut block, size) = sealed(&key, item, (&nonce, text));
        key.content().encrypt(0, block.expose_mut());
        self.store.write(file, block.expose(), size)?;
        Ok(size)
    }

    /// Writes `bytes` into `item` at `offset`, growing it up to [`MAX_ITEM`],
    /// in its own class, as [`Home::save`] does.
    pub fn write_at(
        &self,
        item: &str,
        (offset, bytes): (usize, &[u8]),
        random: Random<'_>,
    ) -> Result<u64, Failure> {
        let (class, old) = self.load(item)?;
        let old = old.expose();
        if offset > old.len() {
            return Err(PAST_THE_END);
        }
        let end = offset
            .checked_add(bytes.len())
            .filter(|end| *end <= MAX_ITEM)
            .ok_or(TOO_LARGE)?;
        let mut text = Secret::new([0; MAX_ITEM]);
        for (place, byte) in text.expose_mut().iter_mut().zip(old) {
            *place = *byte;
        }
        let written = text.expose_mut().get_mut(offset..end).ok_or(TOO_LARGE)?;
        written.copy_from_slice(bytes);
        let whole = text.expose().get(..end.max(old.len())).ok_or(TOO_LARGE)?;
        self.save(item, (whole, class), random)
    }

    /// Removes `item`, only while the account is unlocked.
    pub fn erase(&self, item: &str) -> Result<(), Failure> {
        self.class_key(Class::Unlocked)?;
        let directory = self.open(item)?;
        let name = directory.sealed(item)?;
        self.store.remove(directory.file, &name)
    }

    fn class_key(&self, class: Class) -> Result<&ClassKey, Failure> {
        self.keys.class_key(self.name, class)
    }

    fn path(&self) -> String {
        path(self.name, DIRECTORY)
    }

    /// The directory that `item` belongs in, once both names are [`valid`].
    fn open(&self, item: &str) -> Result<Directory, Failure> {
        if !valid(self.name) || !valid(item) {
            return Err(BAD_NAME);
        }
        let found = self.store.open(&self.path())?;
        let (_, key) = self.unwrapped(Kind::Directory, &found)?;
        Ok(Directory { file: found.0, key })
    }

    fn make(&self, random: Random<'_>) -> Result<Directory, Failure> {
        let (class, path) = (Class::AfterFirstUnlock, self.path());
        let made = self.keyed(Kind::Directory, class, random, |file, key| {
            self.store.make(&path, file, key)
        });
        made.map(|(file, key)| Directory { file, key })
    }

    /// Has `put` make the next file with a new key of `class`.
    fn keyed(
        &self,
        kind: Kind,
        class: Class,
        random: Random<'_>,
        put: impl Fn(Owner, &[u8; FILE_KEY]) -> Result<(), Failure>,
    ) -> Result<(Owner, FileKey), Failure> {
        let class_key = self.class_key(class)?;
        for _ in 0..ATTEMPTS {
            let file = self.store.next()?;
            let mut own = Secret::<[u8; OWN_KEY]>::unfilled();
            random(own.expose_mut())?;
            let mut nonce = [0; NONCE];
            random(&mut nonce)?;
            let key = FileKey::new(self.place(kind, file), own);
            match put(file, &key.wrapped(class_key, &nonce)) {
                Err(MOVED_ON) => {}
                made => return made.map(|()| (file, key)),
            }
        }
        Err(MOVED_ON)
    }

    /// The class and the key of a `file`, which has to be of `kind`.
    fn unwrapped(&self, kind: Kind, (file, record): &Keyed) -> Result<(Class, FileKey), Failure> {
        let class = class_of(record).ok().flatten().ok_or(TAMPERED)?;
        let class_key = self.class_key(class)?;
        let key = FileKey::open(class_key, self.place(kind, *file), record);
        Ok((class, key.ok_or(TAMPERED)?))
    }

    const fn place(&self, kind: Kind, file: Owner) -> Place {
        Place {
            suite: self.suite,
            volume: self.volume,
            kind,
            inode: file.inode,
            generation: file.generation,
        }
    }
}

/// The block that holds `text` as `item`, not encrypted yet, and the size of
/// the file.
fn sealed(key: &FileKey, item: &str, (nonce, text): (&[u8; NONCE], &[u8])) -> (Secret<Block>, u64) {
    let mut sealed = Secret::new(Vec::from(text));
    let tag = seal(key.item(item).expose(), nonce, sealed.expose_mut());
    let mut block = Secret::new([0; BLOCK]);
    let bytes = nonce.iter().chain(&tag).chain(sealed.expose());
    let mut size = 0_u64;
    for (place, byte) in block.expose_mut().iter_mut().zip(bytes) {
        *place = *byte;
        size = size.saturating_add(1);
    }
    (block, size)
}

/// The text of `item` that a file of `size` bytes holds in its decrypted
/// `block`, or none when it is not what [`sealed`] made for it.
fn opened(key: &FileKey, item: &str, (block, size): (&Block, u64)) -> Option<Secret<Vec<u8>>> {
    let whole = block.get(..usize::try_from(size).ok()?)?;
    let (nonce, rest) = whole.split_first_chunk::<NONCE>()?;
    let (tag, text) = rest.split_first_chunk::<TAG>()?;
    let mut text = Secret::new(Vec::from(text));
    (text.expose().len() <= MAX_ITEM
        && open(key.item(item).expose(), nonce, text.expose_mut(), tag))
    .then_some(text)
}

#[cfg(test)]
mod tests;
