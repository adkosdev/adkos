use alloc::format;

use super::*;

fn key(byte: u8) -> Key {
    [byte; crate::KEY]
}

#[test]
fn an_unlocked_account_answers_both_class_keys() {
    let mut keys = Keyring::default();
    keys.unlock("ana", key(1)).unwrap();
    assert_eq!(keys.key("ana"), Ok(&key(1)));
    assert_eq!(
        keys.class_key("ana", UNLOCKED),
        Ok(class_key(&key(1), UNLOCKED))
    );
    assert_eq!(
        keys.class_key("ana", AFTER_FIRST_UNLOCK),
        Ok(class_key(&key(1), AFTER_FIRST_UNLOCK))
    );
    assert_eq!(keys.key("bo"), Err(LOCKED));
}

#[test]
fn a_locked_account_keeps_only_its_kept_key() {
    let mut keys = Keyring::default();
    keys.unlock("ana", key(1)).unwrap();
    keys.lock("ana");
    assert_eq!(keys.key("ana"), Err(LOCKED));
    assert_eq!(keys.class_key("ana", UNLOCKED), Err(LOCKED));
    assert!(keys.class_key("ana", AFTER_FIRST_UNLOCK).is_ok());
}

#[test]
fn a_forgotten_account_keeps_nothing() {
    let mut keys = Keyring::default();
    keys.unlock("ana", key(1)).unwrap();
    keys.forget("ana");
    assert_eq!(keys.key("ana"), Err(LOCKED));
    assert_eq!(keys.class_key("ana", AFTER_FIRST_UNLOCK), Err(LOCKED));
}

#[test]
fn a_class_byte_that_names_no_class_is_tampering() {
    let mut keys = Keyring::default();
    keys.unlock("ana", key(1)).unwrap();
    assert_eq!(keys.class_key("ana", 2), Err(NO_CLASS));
}

#[test]
fn unlocking_again_replaces_both_keys() {
    let mut keys = Keyring::default();
    keys.unlock("ana", key(1)).unwrap();
    keys.unlock("ana", key(2)).unwrap();
    assert_eq!(keys.key("ana"), Ok(&key(2)));
    assert_eq!(
        keys.class_key("ana", AFTER_FIRST_UNLOCK),
        Ok(class_key(&key(2), AFTER_FIRST_UNLOCK))
    );
}

fn full() -> Keyring {
    let mut keys = Keyring::default();
    for at in 0..MAX_UNLOCKED {
        keys.unlock(&format!("user{at}"), key(1)).unwrap();
    }
    keys
}

#[test]
fn no_more_than_the_limit_are_unlocked() {
    let mut keys = full();
    assert_eq!(keys.room_for("other"), Err(FULL));
    assert_eq!(keys.unlock("other", key(2)), Err(FULL));
    assert_eq!(keys.key("other"), Err(LOCKED));
    assert_eq!(keys.class_key("other", AFTER_FIRST_UNLOCK), Err(LOCKED));
    keys.unlock("user0", key(2)).unwrap();
    assert_eq!(keys.key("user0"), Ok(&key(2)));
}

#[test]
fn no_more_than_the_limit_keep_their_kept_key() {
    let mut keys = full();
    for at in 0..MAX_UNLOCKED {
        keys.lock(&format!("user{at}"));
    }
    assert_eq!(keys.unlock("other", key(2)), Err(FULL));
    keys.unlock("user3", key(2)).unwrap();
    keys.forget("user0");
    keys.unlock("other", key(2)).unwrap();
}

#[test]
fn debug_shows_names_and_hides_keys() {
    let mut keys = Keyring::default();
    keys.unlock("ana", key(0xab)).unwrap();
    keys.lock("ana");
    assert_eq!(
        format!("{keys:?}"),
        r#"Keyring { unlocked: [], kept: ["ana"] }"#
    );
}
