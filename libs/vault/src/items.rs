//! An account's items: short texts kept under `/users/<name>/files/<item>`,
//! each sealed with the key of its protection class (see
//! [`Keyring::class_key`]) and stored after one byte that names the class.
//! An item of the unlocked class opens only while its account is unlocked;
//! one of the after-first-unlock class, once the account was unlocked
//! since boot.
//!
//! Attack: `fuzz vault_items`, `mutants libs/vault/src/*.rs`

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::account::{BAD_NAME, Failure, ROOT, Store, TAMPERED, valid};
use crate::keyring::Keyring;
use crate::{FILE_RANDOM, Secret, open_file, seal_file};

/// The longest text an item holds, small enough that one reply carries it.
pub const MAX_ITEM: usize = 256;

/// A text longer than [`MAX_ITEM`].
pub const TOO_LARGE: Failure = "too large";
/// A write that starts after the item's end.
pub const PAST_THE_END: Failure = "past the end";

/// Where account `name` keeps `item`, once both are [`valid`] names.
pub fn path(name: &str, item: &str) -> Result<String, Failure> {
    if !valid(name) || !valid(item) {
        return Err(BAD_NAME);
    }
    Ok(format!("{ROOT}/{name}/files/{item}"))
}

/// Seals `text` as `item` of account `name` in `class` and answers the size
/// stored. `random` is called for fresh bytes only once every check passed.
pub fn store(
    files: &impl Store,
    keys: &Keyring,
    (name, item): (&str, &str),
    (text, class): (&[u8], u8),
    random: impl FnOnce() -> Result<Secret<[u8; FILE_RANDOM]>, Failure>,
) -> Result<usize, Failure> {
    let path = path(name, item)?;
    if text.len() > MAX_ITEM {
        return Err(TOO_LARGE);
    }
    let key = keys.class_key(name, class)?;
    let sealed = [
        &[class][..],
        &seal_file(key.expose(), item, random()?.expose(), text),
    ]
    .concat();
    files.write(&path, &sealed)?;
    Ok(sealed.len())
}

/// Opens `item` of account `name`: its class and its text. A text longer
/// than [`MAX_ITEM`] is refused as [`TOO_LARGE`], since one reply could not
/// carry it.
pub fn load(
    files: &impl Store,
    keys: &Keyring,
    (name, item): (&str, &str),
) -> Result<(u8, Vec<u8>), Failure> {
    let sealed = files.read(&path(name, item)?)?;
    let (&class, sealed) = sealed.split_first().ok_or(TAMPERED)?;
    let key = keys.class_key(name, class)?;
    let text = open_file(key.expose(), item, sealed).ok_or(TAMPERED)?;
    if text.len() > MAX_ITEM {
        return Err(TOO_LARGE);
    }
    Ok((class, text))
}

/// Writes `bytes` into `item` at `offset`, growing it up to [`MAX_ITEM`],
/// and seals it again in its own class, as [`store`] does.
pub fn write_at(
    files: &impl Store,
    keys: &Keyring,
    (name, item): (&str, &str),
    (offset, bytes): (usize, &[u8]),
    random: impl FnOnce() -> Result<Secret<[u8; FILE_RANDOM]>, Failure>,
) -> Result<usize, Failure> {
    let (class, old) = load(files, keys, (name, item))?;
    let old = Secret::new(old);
    if offset > old.expose().len() {
        return Err(PAST_THE_END);
    }
    let end = offset.checked_add(bytes.len()).ok_or(TOO_LARGE)?;
    if end > MAX_ITEM {
        return Err(TOO_LARGE);
    }
    let mut text = Secret::new(alloc::vec![0; old.expose().len().max(end)]);
    for (byte, kept) in text.expose_mut().iter_mut().zip(old.expose()) {
        *byte = *kept;
    }
    text.expose_mut()
        .get_mut(offset..end)
        .ok_or(TOO_LARGE)?
        .copy_from_slice(bytes);
    store(files, keys, (name, item), (text.expose(), class), random)
}

#[cfg(test)]
mod tests;
