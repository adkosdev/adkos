use super::*;
use crate::account::{NOT_FOUND, TAMPERED};
use crate::file_key::Class;
use crate::header::Suite;
use crate::home::{Home, MAX_ITEM};
use crate::keyring::Keyring;
use crate::{KEY, Secret};

const HOME: &str = "/users/ana/home";

fn keys() -> Keyring {
    let mut keys = Keyring::default();
    for name in ["ana", "bo"] {
        keys.unlock(name, &Secret::new([3; KEY])).unwrap();
    }
    keys
}

const fn home<'a>(shelf: &'a Shelf, name: &'a str, keys: &'a Keyring) -> Home<'a, Shelf> {
    Home {
        store: shelf,
        suite: Suite::AesXts,
        volume: [1; 32],
        name,
        keys,
    }
}

fn save(home: &Home<'_, Shelf>, item: &str, text: &[u8]) {
    let mut random = |bytes: &mut [u8]| {
        bytes.fill(7);
        Ok(())
    };
    let class = Class::Unlocked;
    home.save(item, (text, class), &mut random).unwrap();
}

fn text(home: &Home<'_, Shelf>, item: &str) -> Result<Vec<u8>, Failure> {
    home.load(item).map(|(_, text)| text.expose().clone())
}

#[test]
fn it_keeps_the_items_of_each_account_apart() {
    let (shelf, keys) = (Shelf::default(), keys());
    let (ana, bo) = (home(&shelf, "ana", &keys), home(&shelf, "bo", &keys));
    assert_eq!(text(&ana, "note"), Err(NOT_FOUND));
    save(&ana, "note", b"first");
    save(&ana, "note", &[b'x'; MAX_ITEM]);
    save(&ana, "other", b"more");
    save(&bo, "note", b"his");
    assert_eq!(text(&ana, "note"), Ok([b'x'; MAX_ITEM].to_vec()));
    assert_eq!(text(&ana, "other"), Ok(b"more".to_vec()));
    assert_eq!(text(&bo, "note"), Ok(b"his".to_vec()));
    assert_eq!(shelf.directories(), [HOME, "/users/bo/home"]);
    let sizes = shelf.files().into_iter().map(|(_, size)| size);
    let sizes: Vec<_> = sizes.collect();
    assert_eq!(sizes, [304, 52, 51], "in the order they were made");

    ana.erase("other").unwrap();
    assert_eq!(ana.erase("other"), Err(NOT_FOUND));
    shelf.empty(HOME);
    assert_eq!(text(&ana, "note"), Err(NOT_FOUND));
    assert_eq!(shelf.files().len(), 1);
    shelf.remove_directory(HOME);
    assert_eq!(shelf.directories(), ["/users/bo/home"]);
    assert_eq!(text(&bo, "note"), Ok(b"his".to_vec()));
}

#[test]
fn a_file_is_made_only_as_the_next_one_and_changes_in_place() {
    let (shelf, keys) = (Shelf::default(), keys());
    let ana = home(&shelf, "ana", &keys);
    save(&ana, "note", b"text");
    let (directory, key) = shelf.open(HOME).unwrap();
    assert_eq!(shelf.make("/other", directory, &key), Err(MOVED_ON));
    let next = shelf.next().unwrap();
    shelf.create((directory, b"new"), next, &key).unwrap();
    let mut block = [1; adkos_fs::v7::BLOCK];
    assert_eq!(shelf.read(next, &mut block), Ok(false));
    assert_eq!(shelf.rename(directory, b"none", b"new"), Err(NOT_FOUND));

    let (file, size) = shelf.files()[0];
    assert_eq!(shelf.read(file, &mut block), Ok(true));
    block[0] ^= 1;
    shelf.write(file, &block, size).unwrap();
    assert_eq!(text(&ana, "note"), Err(TAMPERED));
}
