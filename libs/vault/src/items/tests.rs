use core::cell::RefCell;

use alloc::collections::BTreeMap;
use alloc::vec;

use super::*;
use crate::account::NOT_FOUND;
use crate::keyring::{LOCKED, NO_CLASS};
use crate::{AFTER_FIRST_UNLOCK, KEY, Secret, UNLOCKED, seal_file};

const RANDOM: [u8; FILE_RANDOM] = [5; FILE_RANDOM];
const ANA: (&str, &str) = ("ana", "note");

fn no_random() -> Result<Secret<[u8; FILE_RANDOM]>, Failure> {
    Err("no random")
}

#[derive(Default)]
struct Memory(RefCell<BTreeMap<String, Vec<u8>>>);

impl Store for Memory {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        self.0.borrow().get(path).cloned().ok_or(NOT_FOUND)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        self.0
            .borrow_mut()
            .insert(String::from(path), Vec::from(data));
        Ok(())
    }
}

impl Memory {
    fn raw(&self, (name, item): (&str, &str)) -> Vec<u8> {
        self.read(&path(name, item).unwrap()).unwrap()
    }

    fn put(&self, (name, item): (&str, &str), data: &[u8]) {
        self.write(&path(name, item).unwrap(), data).unwrap();
    }
}

/// What [`load`] answers, with its text to compare.
fn opened(files: &Memory, keys: &Keyring, at: (&str, &str)) -> Result<(u8, Vec<u8>), Failure> {
    load(files, keys, at).map(|(class, text)| (class, text.expose().clone()))
}

fn unlocked(names: &[&str]) -> Keyring {
    let mut keys = Keyring::default();
    for (at, name) in (1..).zip(names) {
        keys.unlock(name, &Secret::new([at; KEY])).unwrap();
    }
    keys
}

#[test]
fn an_item_opens_to_what_was_stored() {
    let (files, keys) = (Memory::default(), unlocked(&["ana"]));
    let size = store(&files, &keys, ANA, (b"hello", UNLOCKED), || {
        Ok(Secret::new(RANDOM))
    })
    .unwrap();
    assert_eq!(files.raw(ANA).len(), size);
    assert_eq!(
        opened(&files, &keys, ANA),
        Ok((UNLOCKED, b"hello".to_vec()))
    );
}

#[test]
fn a_locked_account_opens_only_kept_items() {
    let (files, mut keys) = (Memory::default(), unlocked(&["ana"]));
    store(&files, &keys, ANA, (b"open", UNLOCKED), || {
        Ok(Secret::new(RANDOM))
    })
    .unwrap();
    store(
        &files,
        &keys,
        ("ana", "kept"),
        (b"kept", AFTER_FIRST_UNLOCK),
        || Ok(Secret::new(RANDOM)),
    )
    .unwrap();
    keys.lock("ana");
    assert_eq!(opened(&files, &keys, ANA), Err(LOCKED));
    assert_eq!(
        store(&files, &keys, ANA, (b"new", UNLOCKED), || Ok(Secret::new(
            RANDOM
        ))),
        Err(LOCKED)
    );
    assert_eq!(
        opened(&files, &keys, ("ana", "kept")),
        Ok((AFTER_FIRST_UNLOCK, b"kept".to_vec()))
    );
    keys.forget("ana");
    assert_eq!(opened(&files, &keys, ("ana", "kept")), Err(LOCKED));
}

#[test]
fn a_text_past_the_limit_is_not_stored() {
    let (files, keys) = (Memory::default(), unlocked(&["ana"]));
    let long = vec![1; MAX_ITEM + 1];
    assert_eq!(
        store(&files, &keys, ANA, (&long, UNLOCKED), || Ok(Secret::new(
            RANDOM
        ))),
        Err(TOO_LARGE)
    );
    assert_eq!(files.read(&path("ana", "note").unwrap()), Err(NOT_FOUND));
    store(&files, &keys, ANA, (&long[1..], UNLOCKED), || {
        Ok(Secret::new(RANDOM))
    })
    .unwrap();
}

#[test]
fn a_name_that_could_leave_the_directory_is_refused() {
    let (files, keys) = (Memory::default(), unlocked(&["ana"]));
    for pair in [
        ("ana", "../key"),
        ("ana", ""),
        ("../ana", "note"),
        ("ana", "a/b"),
    ] {
        assert_eq!(
            store(&files, &keys, pair, (b"x", UNLOCKED), || Ok(Secret::new(
                RANDOM
            ))),
            Err(BAD_NAME)
        );
        assert_eq!(opened(&files, &keys, pair), Err(BAD_NAME));
    }
    assert!(files.0.borrow().is_empty());
}

#[test]
fn a_changed_class_byte_opens_nothing() {
    let (files, keys) = (Memory::default(), unlocked(&["ana"]));
    store(&files, &keys, ANA, (b"secret", UNLOCKED), || {
        Ok(Secret::new(RANDOM))
    })
    .unwrap();
    let mut raw = files.raw(ANA);
    raw[0] = AFTER_FIRST_UNLOCK;
    files.put(ANA, &raw);
    assert_eq!(opened(&files, &keys, ANA), Err(TAMPERED));
    raw[0] = 9;
    files.put(ANA, &raw);
    assert_eq!(opened(&files, &keys, ANA), Err(NO_CLASS));
    files.put(ANA, &[]);
    assert_eq!(opened(&files, &keys, ANA), Err(TAMPERED));
}

#[test]
fn an_item_moved_to_another_name_or_account_opens_nothing() {
    let (files, keys) = (Memory::default(), unlocked(&["ana", "bo"]));
    store(&files, &keys, ANA, (b"secret", AFTER_FIRST_UNLOCK), || {
        Ok(Secret::new(RANDOM))
    })
    .unwrap();
    let raw = files.raw(ANA);
    files.put(("ana", "other"), &raw);
    files.put(("bo", "note"), &raw);
    assert_eq!(opened(&files, &keys, ("ana", "other")), Err(TAMPERED));
    assert_eq!(opened(&files, &keys, ("bo", "note")), Err(TAMPERED));
}

#[test]
fn a_write_grows_the_item_and_keeps_its_class() {
    let (files, keys) = (Memory::default(), unlocked(&["ana"]));
    store(&files, &keys, ANA, (b"abc", AFTER_FIRST_UNLOCK), || {
        Ok(Secret::new(RANDOM))
    })
    .unwrap();
    write_at(&files, &keys, ANA, (1, b"XYZ"), || Ok(Secret::new(RANDOM))).unwrap();
    assert_eq!(
        opened(&files, &keys, ANA),
        Ok((AFTER_FIRST_UNLOCK, b"aXYZ".to_vec()))
    );
    write_at(&files, &keys, ANA, (4, b"!"), || Ok(Secret::new(RANDOM))).unwrap();
    assert_eq!(opened(&files, &keys, ANA).unwrap().1, b"aXYZ!");
}

#[test]
fn a_write_past_the_end_or_the_limit_changes_nothing() {
    let (files, keys) = (Memory::default(), unlocked(&["ana"]));
    store(&files, &keys, ANA, (b"abc", UNLOCKED), || {
        Ok(Secret::new(RANDOM))
    })
    .unwrap();
    let before = files.raw(ANA);
    assert_eq!(
        write_at(&files, &keys, ANA, (4, b"x"), || Ok(Secret::new(RANDOM))),
        Err(PAST_THE_END)
    );
    assert_eq!(
        write_at(&files, &keys, ANA, (3, &[0; MAX_ITEM]), || Ok(Secret::new(
            RANDOM
        ))),
        Err(TOO_LARGE)
    );
    assert_eq!(
        write_at(&files, &keys, ANA, (usize::MAX, b"x"), || Ok(Secret::new(
            RANDOM
        ))),
        Err(PAST_THE_END)
    );
    assert_eq!(files.raw(ANA), before);
    write_at(&files, &keys, ANA, (3, &[0; MAX_ITEM - 3]), || {
        Ok(Secret::new(RANDOM))
    })
    .unwrap();
}

#[test]
fn a_stored_text_past_the_limit_is_too_large() {
    let (files, keys) = (Memory::default(), unlocked(&["ana"]));
    let key = keys.class_key("ana", UNLOCKED).unwrap();
    for (size, answer) in [(MAX_ITEM, true), (MAX_ITEM + 1, false)] {
        let sealed = seal_file(key.expose(), "note", &RANDOM, &vec![1; size]);
        files.put(ANA, &[&[UNLOCKED][..], &sealed].concat());
        assert_eq!(opened(&files, &keys, ANA).is_ok(), answer);
    }
    assert_eq!(opened(&files, &keys, ANA), Err(TOO_LARGE));
}

#[test]
fn randomness_is_drawn_only_after_every_check() {
    let (files, mut keys) = (Memory::default(), unlocked(&["ana"]));
    let long = vec![1; MAX_ITEM + 1];
    assert_eq!(
        store(
            &files,
            &keys,
            ("ana", "../key"),
            (b"x", UNLOCKED),
            no_random
        ),
        Err(BAD_NAME)
    );
    assert_eq!(
        store(&files, &keys, ANA, (&long, UNLOCKED), no_random),
        Err(TOO_LARGE)
    );
    store(&files, &keys, ANA, (b"abc", UNLOCKED), || {
        Ok(Secret::new(RANDOM))
    })
    .unwrap();
    assert_eq!(
        write_at(&files, &keys, ANA, (4, b"x"), no_random),
        Err(PAST_THE_END)
    );
    keys.lock("ana");
    assert_eq!(
        store(&files, &keys, ANA, (b"x", UNLOCKED), no_random),
        Err(LOCKED)
    );
    assert_eq!(
        write_at(&files, &keys, ANA, (0, b"x"), no_random),
        Err(LOCKED)
    );
}
