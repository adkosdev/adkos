use alloc::format;

use adkos_fs::v7::inode::Kind;

use super::*;
use crate::NONCE;
use crate::file_key::{FileKey, OWN_KEY, Place};
use crate::header::Suite;

fn key(byte: u8) -> Key {
    [byte; crate::KEY]
}

fn secret(byte: u8) -> Secret<Key> {
    Secret::new(key(byte))
}

const PLACE: Place = Place {
    suite: Suite::AesXts,
    volume: [1; 32],
    kind: Kind::File,
    inode: 2,
    generation: 3,
};

/// Whether what the ring holds of `name` for `class` is the key of the account
/// whose key is all `byte`.
fn holds(keys: &Keyring, name: &str, class: Class, byte: u8) -> Result<bool, Failure> {
    let account = ClassKey::new(&key(byte), class);
    let file = FileKey::new(PLACE, Secret::new([4; OWN_KEY]));
    let record = file.wrapped(&account, &[5; NONCE]);
    let held = keys.class_key(name, class)?;
    Ok(FileKey::open(held, PLACE, &record).is_some())
}

#[test]
fn an_unlocked_account_answers_both_class_keys() {
    let mut keys = Keyring::default();
    keys.unlock("ana", &secret(1)).unwrap();
    for class in [Class::Unlocked, Class::AfterFirstUnlock] {
        assert_eq!(holds(&keys, "ana", class, 1), Ok(true));
        assert_eq!(holds(&keys, "ana", class, 2), Ok(false));
        assert_eq!(holds(&keys, "bo", class, 1), Err(LOCKED));
    }
}

#[test]
fn a_locked_account_keeps_only_its_kept_key() {
    let mut keys = Keyring::default();
    keys.unlock("ana", &secret(1)).unwrap();
    keys.lock("ana");
    assert_eq!(holds(&keys, "ana", Class::Unlocked, 1), Err(LOCKED));
    assert_eq!(holds(&keys, "ana", Class::AfterFirstUnlock, 1), Ok(true));
}

#[test]
fn a_forgotten_account_keeps_nothing() {
    let mut keys = Keyring::default();
    keys.unlock("ana", &secret(1)).unwrap();
    keys.forget("ana");
    for class in [Class::Unlocked, Class::AfterFirstUnlock] {
        assert_eq!(holds(&keys, "ana", class, 1), Err(LOCKED));
    }
}

#[test]
fn unlocking_again_replaces_both_keys() {
    let mut keys = Keyring::default();
    keys.unlock("ana", &secret(1)).unwrap();
    keys.unlock("ana", &secret(2)).unwrap();
    for class in [Class::Unlocked, Class::AfterFirstUnlock] {
        assert_eq!(holds(&keys, "ana", class, 2), Ok(true));
    }
}

fn full() -> Keyring {
    let mut keys = Keyring::default();
    for at in 0..MAX_UNLOCKED {
        keys.unlock(&format!("user{at}"), &secret(1)).unwrap();
    }
    keys
}

#[test]
fn no_more_than_the_limit_are_unlocked() {
    let mut keys = full();
    assert_eq!(keys.room_for("other"), Err(FULL));
    assert_eq!(keys.unlock("other", &secret(2)), Err(FULL));
    for class in [Class::Unlocked, Class::AfterFirstUnlock] {
        assert_eq!(holds(&keys, "other", class, 2), Err(LOCKED));
    }
    keys.unlock("user0", &secret(2)).unwrap();
    assert_eq!(holds(&keys, "user0", Class::Unlocked, 2), Ok(true));
}

#[test]
fn no_more_than_the_limit_keep_their_kept_key() {
    let mut keys = full();
    for at in 0..MAX_UNLOCKED {
        keys.lock(&format!("user{at}"));
    }
    assert_eq!(keys.unlock("other", &secret(2)), Err(FULL));
    keys.unlock("user3", &secret(2)).unwrap();
    keys.forget("user0");
    keys.unlock("other", &secret(2)).unwrap();
}

#[test]
fn debug_shows_names_and_hides_keys() {
    let mut keys = Keyring::default();
    keys.unlock("ana", &secret(0xab)).unwrap();
    keys.lock("ana");
    assert_eq!(
        format!("{keys:?}"),
        r#"Keyring { unlocked: [], kept: ["ana"] }"#
    );
}
