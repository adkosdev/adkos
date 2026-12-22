//! The keys of the users service and its sealed items, driven by the
//! fuzzer's bytes as a run of unlocks, locks, removals, writes, reads and
//! changes to the stored files. Nothing may panic, no more accounts than the
//! limit may hold keys, and a read must give exactly the class and text last
//! written to that item, only while its class allows it, and never after the
//! file was changed on disk.
#![no_main]

use std::cell::RefCell;
use std::collections::BTreeMap;

use adkos_vault::account::{Failure, NOT_FOUND, Store};
use adkos_vault::items::{self, MAX_ITEM};
use adkos_vault::keyring::{Keyring, MAX_UNLOCKED};
use adkos_vault::{AFTER_FIRST_UNLOCK, FILE_RANDOM, KEY, Secret, UNLOCKED};
use libfuzzer_sys::fuzz_target;

const NAMES: &[&str] = &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9"];
const ITEMS: &[&str] = &["note", "mail"];

#[derive(Default)]
struct Memory(RefCell<BTreeMap<String, Vec<u8>>>);

impl Store for Memory {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        self.0.borrow().get(path).cloned().ok_or(NOT_FOUND)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        self.0.borrow_mut().insert(path.to_owned(), data.to_vec());
        Ok(())
    }
}

/// What the service should know: per account, whether it is unlocked and
/// the key it was last unlocked with, and per item what was last written.
#[derive(Default)]
struct Model {
    unlocked: BTreeMap<&'static str, bool>,
    keys: BTreeMap<&'static str, u8>,
    items: BTreeMap<(&'static str, &'static str), Written>,
}

/// An item's class and text, the key it was sealed under, and the bytes
/// stored for it.
struct Written {
    class: u8,
    text: Vec<u8>,
    key: u8,
    sealed: Vec<u8>,
}

impl Model {
    /// Whether account `name` may open an item of `class` now.
    fn may_open(&self, name: &str, class: u8) -> bool {
        match class {
            UNLOCKED => self.unlocked.get(name) == Some(&true),
            AFTER_FIRST_UNLOCK => self.keys.contains_key(name),
            _ => false,
        }
    }

    /// Records that `text` of `class` was just stored at `at`.
    fn wrote(
        &mut self,
        files: &Memory,
        at: (&'static str, &'static str),
        class: u8,
        text: Vec<u8>,
    ) {
        let written = Written {
            class,
            text,
            key: self.keys[at.0],
            sealed: stored(files, at),
        };
        self.items.insert(at, written);
    }
}

fn stored(files: &Memory, (name, item): (&str, &str)) -> Vec<u8> {
    files.read(&items::path(name, item).unwrap()).unwrap()
}

fuzz_target!(|data: &[u8]| {
    let (files, mut keys, mut model) = (Memory::default(), Keyring::default(), Model::default());
    let mut counter = 0u8;
    for step in data.chunks_exact(3) {
        let [op, who, arg] = [step[0], step[1], step[2]];
        let name = NAMES[usize::from(who) % NAMES.len()];
        let item = ITEMS[usize::from(who >> 4) % ITEMS.len()];
        let at = (name, item);
        counter = counter.wrapping_add(1);
        let random = [counter; FILE_RANDOM];
        match op % 7 {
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
                let class = if op % 7 == 3 {
                    UNLOCKED
                } else {
                    AFTER_FIRST_UNLOCK
                };
                let text = vec![arg; usize::from(arg) + 1];
                let stored = items::store(&files, &keys, at, (&text, class), || {
                    Ok(Secret::new(random))
                })
                .is_ok();
                assert_eq!(stored, model.may_open(name, class));
                if stored {
                    model.wrote(&files, at, class, text);
                }
            }
            5 => {
                let before = items::load(&files, &keys, at).ok();
                let offset = usize::from(arg % 8);
                if items::write_at(&files, &keys, at, (offset, &[arg; 3]), || {
                    Ok(Secret::new(random))
                })
                .is_ok()
                {
                    let (class, before) = before.expect("a write opened what a read could not");
                    let mut text = before.expose().clone();
                    let end = offset + 3;
                    text.resize(text.len().max(end), 0);
                    text[offset..end].fill(arg);
                    assert!(text.len() <= MAX_ITEM);
                    model.wrote(&files, at, class, text);
                }
            }
            _ => {
                let path = items::path(name, item).unwrap();
                if let Some(file) = files.0.borrow_mut().get_mut(&path) {
                    let place = usize::from(arg) % file.len();
                    file[place] ^= 1 << (counter % 8);
                }
            }
        }
        for name in NAMES {
            for item in ITEMS {
                check(&files, &keys, &model, (name, item));
            }
        }
    }
});

/// A read of `at` gives what was last written there, from the bytes stored
/// then, under the key it was sealed with, and only while its class allows.
fn check(files: &Memory, keys: &Keyring, model: &Model, at: (&'static str, &'static str)) {
    let read = items::load(files, keys, at);
    let Some(expected) = model.items.get(&at) else {
        assert!(read.is_err(), "an item never written opened");
        return;
    };
    let Ok((class, text)) = read else {
        return;
    };
    assert!(
        stored(files, at) == expected.sealed,
        "an item changed on disk opened"
    );
    assert_eq!((class, text.expose()), (expected.class, &expected.text));
    assert!(
        model.may_open(at.0, class),
        "an item opened outside its class"
    );
    assert_eq!(
        model.keys.get(at.0),
        Some(&expected.key),
        "an item opened under another key"
    );
}
