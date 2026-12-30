//! The keys of the users service and its sealed items, driven by the
//! fuzzer's bytes as a run of unlocks, locks, removals, writes, reads,
//! erasures and changes to the stored files. Nothing may panic, no more
//! accounts than the limit may hold keys, no write may leave a file behind,
//! and a read must give exactly the class and text last written to that item,
//! while its class allows it and only then, and never after a change on disk that
//! alters what the file decrypts to as the item.
#![no_main]

use std::collections::BTreeMap;

use adkos_fs::v7::BLOCK;
use adkos_fs::v7::extents::Owner;
use adkos_vault::account::path;
use adkos_vault::file_key::Class;
use adkos_vault::header::Suite;
use adkos_vault::home::memory::Shelf;
use adkos_vault::home::{DIRECTORY, Home, MAX_ITEM, Store};
use adkos_vault::keyring::{Keyring, MAX_UNLOCKED};
use adkos_vault::{KEY, Secret};
use libfuzzer_sys::fuzz_target;

const NAMES: &[&str] = &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9"];
const ITEMS: &[&str] = &["note", "mail"];
/// The bytes that AES-256-XTS changes together.
const UNIT: usize = 16;

/// What the service should know: per account, whether it is unlocked, the key
/// it was last unlocked with and the one its directory was made with, and per
/// item what was last written.
#[derive(Default)]
struct Model {
    unlocked: BTreeMap<&'static str, bool>,
    keys: BTreeMap<&'static str, u8>,
    directories: BTreeMap<&'static str, u8>,
    items: BTreeMap<At, Written>,
}

/// An account and one of its items.
type At = (&'static str, &'static str);

/// An item's class and text, and the file it was stored in with its block and
/// its size.
struct Written {
    class: Class,
    text: Vec<u8>,
    file: Owner,
    block: [u8; BLOCK],
    size: u64,
}

impl Model {
    /// Whether account `name` may open an item of `class` now.
    fn may_open(&self, name: &str, class: Class) -> bool {
        match class {
            Class::Unlocked => self.unlocked.get(name) == Some(&true),
            Class::AfterFirstUnlock => self.keys.contains_key(name),
        }
    }

    /// Whether the key `name` was unlocked with opens its directory, or may
    /// make one.
    fn has_directory(&self, name: &str) -> bool {
        let made = self.directories.get(name);
        made.is_none_or(|made| self.keys.get(name) == Some(made))
    }

    /// Whether what is stored at `at`, if anything, may be replaced.
    fn may_replace(&self, at: At) -> bool {
        let kept = self.items.get(&at);
        kept.is_none_or(|kept| self.may_open(at.0, kept.class))
    }

    /// Records that `text` of `class` was just stored at `at`, in the last
    /// file made.
    fn wrote(&mut self, shelf: &Shelf, at: At, class: Class, text: Vec<u8>) {
        let (file, size) = *shelf.files().last().expect("a file was made");
        let written = Written {
            class,
            text,
            file,
            block: stored(shelf, file),
            size,
        };
        self.items.insert(at, written);
        self.directories.entry(at.0).or_insert(self.keys[at.0]);
        assert_eq!(shelf.files().len(), self.items.len(), "a file was left");
    }
}

fn stored(shelf: &Shelf, file: Owner) -> [u8; BLOCK] {
    let mut block = [0; BLOCK];
    assert_eq!(shelf.read(file, &mut block), Ok(true));
    block
}

fn home<'a>(shelf: &'a Shelf, keys: &'a Keyring, name: &'a str) -> Home<'a, Shelf> {
    Home {
        store: shelf,
        suite: Suite::AesXts,
        volume: [1; 32],
        name,
        keys,
    }
}

fuzz_target!(|data: &[u8]| {
    let (shelf, mut keys, mut model) = (Shelf::default(), Keyring::default(), Model::default());
    let mut counter = 0u8;
    for step in data.chunks_exact(3) {
        let [op, who, arg] = [step[0], step[1], step[2]];
        let name = NAMES[usize::from(who) % NAMES.len()];
        let item = ITEMS[usize::from(who >> 4) % ITEMS.len()];
        let at = (name, item);
        counter = counter.wrapping_add(1);
        let mut random = |bytes: &mut [u8]| {
            bytes.fill(counter);
            Ok(())
        };
        match op % 9 {
            0 => {
                let fits = model.keys.contains_key(name) || model.keys.len() < MAX_UNLOCKED;
                let unlocked = keys.unlock(name, &Secret::new([arg; KEY])).is_ok();
                assert_eq!(unlocked, fits);
                if unlocked {
                    model.unlocked.insert(name, true);
                    model.keys.insert(name, arg);
                }
            }
            1 => {
                keys.lock(name);
                model.unlocked.insert(name, false);
            }
            2 => {
                keys.forget(name);
                model.unlocked.remove(name);
                model.keys.remove(name);
            }
            3 | 4 => {
                let class = if op % 9 == 3 {
                    Class::Unlocked
                } else {
                    Class::AfterFirstUnlock
                };
                let text = vec![arg; usize::from(arg) + 1];
                let may = model.may_open(name, class)
                    && model.has_directory(name)
                    && model.may_replace(at);
                let saved = home(&shelf, &keys, name).save(item, (&text, class), &mut random);
                assert_eq!(saved.is_ok(), may, "{saved:?}");
                if may {
                    model.wrote(&shelf, at, class, text);
                }
            }
            5 => {
                let home = home(&shelf, &keys, name);
                let before = home.load(item).ok();
                let offset = usize::from(arg % 8);
                if home
                    .write_at(item, (offset, &[arg; 3]), &mut random)
                    .is_ok()
                {
                    let (class, before) = before.expect("a write opened what a read could not");
                    let mut text = before.expose().clone();
                    let end = offset + 3;
                    text.resize(text.len().max(end), 0);
                    text[offset..end].fill(arg);
                    assert!(text.len() <= MAX_ITEM);
                    model.wrote(&shelf, at, class, text);
                }
            }
            6 => {
                let erased = home(&shelf, &keys, name).erase(item).is_ok();
                let there = model.items.contains_key(&at);
                let may = model.may_open(name, Class::Unlocked) && model.has_directory(name);
                assert_eq!(erased, may && there);
                if erased {
                    model.items.remove(&at);
                }
            }
            7 => {
                shelf.empty(&path(name, DIRECTORY));
                shelf.remove_directory(&path(name, DIRECTORY));
                model.items.retain(|(of, _), _| *of != name);
                model.directories.remove(name);
            }
            _ => {
                if let Some(written) = model.items.get(&at) {
                    let mut block = stored(&shelf, written.file);
                    block[usize::from(arg)] ^= 1 << (counter % 8);
                    shelf.write(written.file, &block, written.size).unwrap();
                }
            }
        }
        for name in NAMES {
            for item in ITEMS {
                check(&shelf, &keys, &model, (name, item));
            }
        }
    }
});

/// A read of `at` gives what was last written there, while its class allows
/// and under the key it was stored with, unless its file was changed. A change to
/// a unit that the item fills only in part may garble only what follows it, and
/// the item then opens as it was: one time in 256 when one byte of it is there.
fn check(shelf: &Shelf, keys: &Keyring, model: &Model, at: At) {
    let read = home(shelf, keys, at.0).load(at.1);
    let Some(expected) = model.items.get(&at) else {
        assert!(read.is_err(), "an item never written opened");
        return;
    };
    let block = stored(shelf, expected.file);
    let whole = usize::try_from(expected.size).unwrap() / UNIT * UNIT;
    let may = model.may_open(at.0, expected.class) && model.has_directory(at.0);
    match read {
        Ok((class, text)) => {
            assert!(may, "an item opened outside its class or under another key");
            assert!(
                block[..whole] == expected.block[..whole],
                "a changed item opened"
            );
            assert_eq!((class, text.expose()), (expected.class, &expected.text));
        }
        Err(failure) => assert!(
            !may || block != expected.block,
            "an item did not open: {failure}"
        ),
    }
}
