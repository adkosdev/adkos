//! The key of its own that a file or a directory of an account has, and what
//! is encrypted under it: the names of the directory, the content of the file
//! and its guest attributes, as `docs/volume/adkfs.md` fixes them.
//!
//! Attack: `fuzz file_key`, `mutants libs/vault/src/*.rs`

use alloc::vec::Vec;

use adkos_crypto::{TAG, Xts, derive, open, open_alike, seal, seal_alike};
use adkos_fs::v7::BLOCK;
use adkos_fs::v7::directory::is_name;
use adkos_fs::v7::inode::{FILE_KEY, Kind};

use crate::header::Suite;
use crate::{Key, NONCE, Secret};

/// The bytes of the key itself.
pub const OWN_KEY: usize = 32;
/// Names are filled with zeros up to a multiple of this.
pub const NAME_STEP: usize = 32;

/// How the key is wrapped and how names, content and attributes are encrypted
/// under it.
const VERSION: u8 = 1;
const CLASS_LABEL: &[u8] = b"adkos-crypt5 class\0";
const WRAP_LABEL: &[u8] = b"adkos-crypt5 file\0";
const NAMES_LABEL: &[u8] = b"adkos-crypt5 names\0";
const CONTENT_LABEL: &[u8] = b"adkos-crypt5 content\0";
const ATTRIBUTES_LABEL: &[u8] = b"adkos-crypt5 attributes\0";
const ITEM_LABEL: &[u8] = b"adkos-crypt5 item\0";

/// When a key opens, as an inode names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    /// Only while the account is unlocked.
    Unlocked = 1,
    /// Once the account was unlocked since boot.
    AfterFirstUnlock = 2,
}

impl Class {
    fn from_number(number: u8) -> Option<Self> {
        [Self::Unlocked, Self::AfterFirstUnlock]
            .into_iter()
            .find(|class| *class as u8 == number)
    }
}

/// The key of an account for the files of one class, wiped when dropped.
pub struct ClassKey {
    class: Class,
    key: Secret<Key>,
}

impl ClassKey {
    /// The key for `class` of the account whose key is `account`.
    #[must_use]
    pub fn new(account: &Key, class: Class) -> Self {
        let info = [CLASS_LABEL, &[class as u8]].concat();
        Self {
            class,
            key: Secret::new(derive(account, &[], &info)),
        }
    }
}

/// A wrapped key of a class or a version this release does not know, or
/// damaged. Its file is refused, and never read as one without a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unknown;

/// The inode a key belongs to, as `files` numbered it: a key wrapped for
/// another number, generation or kind does not open in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub suite: Suite,
    /// The volume's id.
    pub volume: [u8; 32],
    /// What the inode is.
    pub kind: Kind,
    pub inode: u64,
    pub generation: u64,
}

impl Place {
    /// What binds the wrap to this inode, and to the class.
    fn wrapping(&self, class_key: &ClassKey) -> Secret<Key> {
        let info = [
            WRAP_LABEL,
            &self.volume,
            &[self.kind.code()],
            &self.inode.to_le_bytes(),
            &self.generation.to_le_bytes(),
            &[class_key.class as u8, VERSION],
        ];
        Secret::new(derive(class_key.key.expose(), &[], &info.concat()))
    }
}

/// The class of the wrapped key `record`, or none when the inode has no key.
pub fn class_of(record: &[u8; FILE_KEY]) -> Result<Option<Class>, Unknown> {
    match record {
        [0, rest @ ..] if rest.iter().all(|byte| *byte == 0) => Ok(None),
        [class, VERSION, 0, 0, 0, 0, 0, 0, ..] => {
            Class::from_number(*class).map(Some).ok_or(Unknown)
        }
        _ => Err(Unknown),
    }
}

/// The key of one file or directory, wiped when dropped.
pub struct FileKey {
    key: Secret<[u8; OWN_KEY]>,
    place: Place,
}

impl FileKey {
    /// A new key for the inode at `place`, out of fresh random bytes.
    #[must_use]
    pub const fn new(place: Place, random: Secret<[u8; OWN_KEY]>) -> Self {
        Self { key: random, place }
    }

    /// How the inode keeps this key under `class_key`, with a `nonce` never
    /// used before. A file moves so to a class that stays open longer. To a
    /// stricter one it takes a new key and its content encrypted again, since
    /// what was wrapped before still opens the key it had.
    #[must_use]
    pub fn wrapped(&self, class_key: &ClassKey, nonce: &[u8; NONCE]) -> [u8; FILE_KEY] {
        let class = class_key.class as u8;
        let wrapping = self.place.wrapping(class_key);
        let mut key = *self.key.expose();
        let tag = seal(wrapping.expose(), nonce, &mut key);
        let parts = [&[class, VERSION, 0, 0, 0, 0, 0, 0], &nonce[..], &key, &tag].concat();
        let mut record = [0; FILE_KEY];
        for (place, byte) in record.iter_mut().zip(parts) {
            *place = byte;
        }
        record
    }

    /// The key that the inode at `place` keeps as `record`, or none when it is
    /// not of the class of `class_key` or does not open with it.
    #[must_use]
    pub fn open(class_key: &ClassKey, place: Place, record: &[u8; FILE_KEY]) -> Option<Self> {
        if class_of(record) != Ok(Some(class_key.class)) {
            return None;
        }
        let (nonce, rest) = record.get(8..)?.split_first_chunk::<NONCE>()?;
        let (wrapped, tag) = rest.split_first_chunk::<OWN_KEY>()?;
        let mut key = Secret::new(*wrapped);
        let wrapping = place.wrapping(class_key);
        open(
            wrapping.expose(),
            nonce,
            key.expose_mut(),
            tag.try_into().ok()?,
        )
        .then_some(Self { key, place })
    }

    /// What encrypts the names in this directory.
    #[must_use]
    pub fn names(&self) -> Names {
        Names(self.subkey(NAMES_LABEL))
    }

    /// What encrypts the content of this file, or the target of this link.
    #[must_use]
    pub fn content(&self) -> Blocks {
        Blocks::new(self.place.suite, &self.subkey(CONTENT_LABEL))
    }

    /// What encrypts the guest attributes of this file.
    #[must_use]
    pub fn attributes(&self) -> Blocks {
        Blocks::new(self.place.suite, &self.subkey(ATTRIBUTES_LABEL))
    }

    /// What seals the text of this file when it is the item called `name`.
    #[must_use]
    pub fn item(&self, name: &str) -> Secret<Key> {
        self.subkey(&[ITEM_LABEL, name.as_bytes(), &[0]].concat())
    }

    fn subkey(&self, label: &[u8]) -> Secret<Key> {
        let suite = (self.place.suite as u16).to_le_bytes();
        let info = [label, &suite, &self.place.volume, &[VERSION]].concat();
        Secret::new(derive(self.key.expose(), &[], &info))
    }
}

/// The names of one directory. The same name always gives the same bytes, so
/// it is found by them.
pub struct Names(Secret<Key>);

impl Names {
    /// `name` as the directory keeps it, or none when it is no name. What only
    /// a new name must meet, its form of Unicode and no space at its ends, the
    /// caller checks.
    #[must_use]
    pub fn seal(&self, name: &str) -> Option<Vec<u8>> {
        if !is_name(name.as_bytes()) {
            return None;
        }
        let mut padded = vec![0; name.len().next_multiple_of(NAME_STEP)];
        for (place, byte) in padded.iter_mut().zip(name.bytes()) {
            *place = byte;
        }
        let tag = seal_alike(self.0.expose(), &mut padded);
        Some([&tag[..], &padded].concat())
    }

    /// The name kept as `stored`, in UTF-8, or none when it is damaged, of another
    /// directory, or not what [`Names::seal`] makes.
    #[must_use]
    pub fn open(&self, stored: &[u8]) -> Option<Secret<Vec<u8>>> {
        let (tag, name) = stored.split_first_chunk::<TAG>()?;
        let mut name = Secret::new(Vec::from(name));
        if !open_alike(self.0.expose(), name.expose_mut(), tag) {
            return None;
        }
        let padded = name.expose().len();
        let last = name.expose().iter().rposition(|byte| *byte != 0)?;
        let end = last.checked_add(1)?;
        name.expose_mut().truncate(end);
        (padded == end.next_multiple_of(NAME_STEP) && is_name(name.expose())).then_some(name)
    }
}

impl core::fmt::Debug for ClassKey {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("ClassKey")
            .field("class", &self.class)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for FileKey {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("FileKey").finish_non_exhaustive()
    }
}

impl core::fmt::Debug for Names {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Names").finish_non_exhaustive()
    }
}

/// The blocks of one file, each encrypted for its place in the file. They
/// carry no seal: the volume's tags cover what the disk returns.
#[derive(Debug)]
pub struct Blocks(Xts);

impl Blocks {
    fn new(suite: Suite, key: &Secret<Key>) -> Self {
        match suite {
            Suite::AesXts => Self(Xts::new(key.expose())),
        }
    }

    /// Encrypts `block`, the one numbered `index` in the file.
    pub fn encrypt(&self, index: u64, block: &mut [u8; BLOCK]) {
        self.0.encrypt(index, block);
    }

    /// Decrypts `block`, the one numbered `index` in the file. A block the
    /// file does not have reads as zeros and is never given here.
    pub fn decrypt(&self, index: u64, block: &mut [u8; BLOCK]) {
        self.0.decrypt(index, block);
    }
}

#[cfg(test)]
mod tests;
