//! Items on a volume in memory, which takes many minutes under Miri.
#![cfg(not(miri))]

use alloc::boxed::Box;
use core::cell::{Cell, RefCell};

use adkos_crypto::Xts;
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::{Device, Error, Identity, New, Volume};

use super::*;
use crate::KEY;
use crate::keyring::{Keyring, LOCKED};

const BLOCKS: u64 = 1024;
const ID: Identity = Identity {
    suite: 1,
    volume: [1; 32],
    available: BLOCKS,
};
const BROKEN: Failure = "broken";
const HOME: &str = "/users/ana/home";

fn keys() -> Keys {
    let key = |byte| Secret::new([byte; 32]);
    Keys {
        data: Xts::new(&[1; 64]),
        tag: key(2),
        superblock: key(3),
        digest: key(4),
        log: key(5),
    }
}

/// A disk that loses its power after `left` more writes.
struct Failing<'d> {
    memory: &'d mut Memory,
    left: usize,
}

impl Device for Failing<'_> {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        (&mut *self.memory).read(first, blocks)
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        let Some(left) = self.left.checked_sub(1) else {
            return false;
        };
        self.left = left;
        (&mut *self.memory).write(first, blocks)
    }

    fn flush(&mut self) -> bool {
        self.left > 0
    }

    fn discard(&mut self, first: u64, len: u64) {
        if self.left > 0 {
            (&mut *self.memory).discard(first, len);
        }
    }
}

fn failure(error: Error) -> Failure {
    match error {
        Error::NotFound => NOT_FOUND,
        Error::OtherHandle => MOVED_ON,
        Error::Device => "device",
        Error::Full => "full",
        other => panic!("{other:?}"),
    }
}

/// What `files` serves, and how often it says that the next file moved on.
struct Served<'d> {
    files: RefCell<Files<Failing<'d>>>,
    moves: Cell<usize>,
    /// How many more calls answer before one fails.
    calls: Cell<usize>,
}

fn served(memory: &mut Memory, left: usize) -> Served<'_> {
    let volume = Volume::mount(Failing { memory, left }, keys(), ID).unwrap();
    Served {
        files: RefCell::new(Files::mount(volume).unwrap()),
        moves: Cell::new(0),
        calls: Cell::new(usize::MAX),
    }
}

impl Served<'_> {
    /// Fails once, when its turn comes.
    fn call(&self) -> Result<(), Failure> {
        let left = self.calls.get().checked_sub(1);
        self.calls.set(left.unwrap_or(usize::MAX));
        left.map(drop).ok_or(BROKEN)
    }

    fn moved_on(&self) -> bool {
        let left = self.moves.get().checked_sub(1);
        self.moves.set(left.unwrap_or_default());
        left.is_some()
    }

    fn put(
        &self,
        place: (Owner, &[u8]),
        kind: Kind,
        promised: (Owner, &[u8; FILE_KEY]),
    ) -> Result<(), Failure> {
        self.call()?;
        if self.moved_on() {
            return Err(MOVED_ON);
        }
        let (file, key) = promised;
        let mut files = self.files.borrow_mut();
        files
            .create_with_key(place, kind, (file, *key), 0)
            .map_err(failure)
    }

    fn names(&self) -> Vec<Vec<u8>> {
        let mut files = self.files.borrow_mut();
        let (home, _) = files.lookup(HOME).unwrap();
        let listed = files.list(home, 0, 100).unwrap();
        listed.into_iter().map(|entry| entry.name).collect()
    }
}

impl Store for Served<'_> {
    fn open(&self, path: &str) -> Result<Keyed, Failure> {
        self.call()?;
        let (file, inode) = self.files.borrow_mut().lookup(path).map_err(failure)?;
        Ok((file, inode.key))
    }

    fn next(&self) -> Result<Owner, Failure> {
        self.call()?;
        self.files.borrow_mut().next_owner().map_err(failure)
    }

    fn make(&self, path: &str, file: Owner, key: &[u8; FILE_KEY]) -> Result<(), Failure> {
        assert_eq!(path, HOME);
        let (parent, _) = self
            .files
            .borrow_mut()
            .lookup("/users/ana")
            .map_err(failure)?;
        self.put((parent, b"home"), Kind::Directory, (file, key))
    }

    fn find(&self, directory: Owner, name: &[u8]) -> Result<(Keyed, u64), Failure> {
        self.call()?;
        let found = self.files.borrow_mut().lookup_in(directory, name);
        let (file, inode) = found.map_err(failure)?;
        Ok(((file, inode.key), inode.size))
    }

    fn create(
        &self,
        place: (Owner, &[u8]),
        file: Owner,
        key: &[u8; FILE_KEY],
    ) -> Result<(), Failure> {
        self.put(place, Kind::File, (file, key))
    }

    fn read(&self, file: Owner, block: &mut Block) -> Result<bool, Failure> {
        self.call()?;
        let read = self.files.borrow_mut().read_encrypted(file, 0, 1);
        let first = read.map_err(failure)?.into_iter().next().flatten();
        Ok(first.map(|first| *block = first).is_some())
    }

    fn write(&self, file: Owner, block: &Block, size: u64) -> Result<(), Failure> {
        self.call()?;
        let mut files = self.files.borrow_mut();
        files
            .write_encrypted(file, 0, &[*block], size, 0)
            .map_err(failure)
    }

    fn remove(&self, directory: Owner, name: &[u8]) -> Result<(), Failure> {
        self.call()?;
        let mut files = self.files.borrow_mut();
        files.remove_in(directory, name, 0).map_err(failure)
    }

    fn rename(&self, directory: Owner, name: &[u8], new: &[u8]) -> Result<(), Failure> {
        self.call()?;
        let mut files = self.files.borrow_mut();
        files
            .rename_in((directory, name), (directory, new), 0)
            .map_err(failure)
    }
}

/// A volume with the directories of `ana` and `bo`.
fn disk() -> Memory {
    let mut memory = Memory::new(BLOCKS);
    let new = New {
        name_key: [6; 16],
        epoch: 0,
        header_generation: 1,
        created: 0,
    };
    let volume = Volume::create(&mut memory, keys(), ID, &new).unwrap();
    let mut files = Files::mount(volume).unwrap();
    for path in ["/users", "/users/ana", "/users/bo"] {
        files.create(path, Kind::Directory, 0).unwrap();
    }
    drop(files);
    memory
}

/// The keys of `ana`, `bo` and a name out of place, all with an account key that is all `byte`, of
/// which `held` are open.
fn account(byte: u8, held: &[Class]) -> &'static Keyring {
    let mut keys = Keyring::default();
    for name in ["ana", "bo", "../ana"] {
        keys.unlock(name, &Secret::new([byte; KEY])).unwrap();
        if !held.contains(&Class::Unlocked) {
            keys.lock(name);
        }
        if held.is_empty() {
            keys.forget(name);
        }
    }
    Box::leak(Box::new(keys))
}

const OPEN: &[Class] = &[Class::Unlocked, Class::AfterFirstUnlock];

const fn home<'a, S>(store: &'a S, name: &'a str, keys: &'a Keyring) -> Home<'a, S> {
    Home {
        store,
        suite: Suite::AesXts,
        volume: ID.volume,
        name,
        keys,
    }
}

/// Bytes that differ on each call.
fn fresh() -> impl FnMut(&mut [u8]) -> Result<(), Failure> {
    let mut drawn = 0_u32;
    move |bytes| {
        for byte in bytes {
            drawn = drawn.wrapping_add(1);
            *byte = drawn.to_le_bytes()[0] ^ drawn.to_le_bytes()[1];
        }
        Ok(())
    }
}

fn dry(_: &mut [u8]) -> Result<(), Failure> {
    Err("no random")
}

fn text<S: Store>(home: &Home<'_, S>, item: &str) -> Result<(Class, Vec<u8>), Failure> {
    home.load(item)
        .map(|(class, text)| (class, text.expose().clone()))
}

#[test]
fn an_item_reads_as_it_was_saved_and_shows_nothing_on_the_volume() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    assert_eq!(text(&ana, "note"), Err(NOT_FOUND));
    let (long, mut random) = ([b'x'; MAX_ITEM], fresh());
    for (saved, class) in [
        (&b"hello"[..], Class::Unlocked),
        (b"", Class::AfterFirstUnlock),
        (&long, Class::Unlocked),
        (b"bye", Class::AfterFirstUnlock),
    ] {
        ana.save("note", (saved, class), &mut random).unwrap();
        assert_eq!(text(&ana, "note"), Ok((class, saved.to_vec())));
    }
    ana.save("other", (b"more", Class::Unlocked), &mut random)
        .unwrap();
    let names = store.names();
    assert_eq!(names.len(), 2, "nothing unfinished stays");
    for name in names {
        assert!(!name.windows(4).any(|part| part == b"note"));
    }
    let directory = ana.open("note").unwrap();
    let ((kept, _), _) = store
        .find(directory.file, &directory.sealed("note").unwrap())
        .unwrap();
    let mut block = [0; BLOCK];
    assert_eq!(store.read(kept, &mut block), Ok(true));
    assert!(!block.windows(3).any(|part| part == b"bye"));
}

#[test]
fn an_item_opens_only_while_its_class_does() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    let mut random = fresh();
    ana.save("open", (b"1", Class::Unlocked), &mut random)
        .unwrap();
    ana.save("kept", (b"2", Class::AfterFirstUnlock), &mut random)
        .unwrap();
    let locked = home(&store, "ana", account(1, &[Class::AfterFirstUnlock]));
    assert_eq!(text(&locked, "open"), Err(LOCKED));
    assert_eq!(
        text(&locked, "kept"),
        Ok((Class::AfterFirstUnlock, b"2".to_vec()))
    );
    assert_eq!(locked.erase("kept"), Err(LOCKED));
    assert_eq!(
        locked.save("open", (b"3", Class::Unlocked), &mut dry),
        Err(LOCKED)
    );
    let kept = (&b"3"[..], Class::AfterFirstUnlock);
    assert_eq!(locked.save("open", kept, &mut dry), Err(LOCKED));
    locked.save("kept", kept, &mut random).unwrap();
    assert_eq!(
        text(&ana, "kept"),
        Ok((Class::AfterFirstUnlock, b"3".to_vec()))
    );
    let closed = home(&store, "ana", account(1, &[]));
    assert_eq!(text(&closed, "kept"), Err(LOCKED));
    let other = home(&store, "ana", account(2, OPEN));
    assert_eq!(text(&other, "kept"), Err(TAMPERED));
    assert_eq!(text(&ana, "open"), Ok((Class::Unlocked, b"1".to_vec())));
}

#[test]
fn a_key_kept_by_another_file_does_not_open() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    let mut random = fresh();
    ana.save("note", (b"mine", Class::Unlocked), &mut random)
        .unwrap();
    let directory = ana.open("note").unwrap();
    let name = |item| directory.sealed(item).unwrap();
    let ((file, note), _) = store.find(directory.file, &name("note")).unwrap();
    for (item, key) in [("copy", note), ("unknown", [0xfe; FILE_KEY])] {
        let mut key = key;
        key[2..8].fill(0);
        let next = store.next().unwrap();
        store
            .create((directory.file, &name(item)), next, &key)
            .unwrap();
        assert_eq!(text(&ana, item), Err(TAMPERED));
    }
    let later = Owner {
        generation: file.generation.wrapping_add(1),
        ..file
    };
    let opens = |file| ana.unwrapped(Kind::File, &(file, note)).is_ok();
    assert!(opens(file) && !opens(later));
    let mut elsewhere = home(&store, "ana", account(1, OPEN));
    elsewhere.volume = [2; 32];
    assert_eq!(text(&elsewhere, "note"), Err(TAMPERED));
}

/// Whoever writes the volume can do all this without a key of the account.
#[test]
fn a_changed_file_or_another_in_its_place_opens_nothing() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    let mut random = fresh();
    let mut saved = || {
        ana.save("note", (b"mine", Class::Unlocked), &mut random)
            .unwrap();
        let directory = ana.open("note").unwrap();
        let name = directory.sealed("note").unwrap();
        let ((file, _), size) = store.find(directory.file, &name).unwrap();
        let mut block = [0; BLOCK];
        assert_eq!(store.read(file, &mut block), Ok(true));
        (file, block, size)
    };
    for size in [1, NONCE as u64, 47, 51, 53, 512, BLOCK as u64] {
        let (file, block, _) = saved();
        store.write(file, &block, size).unwrap();
        assert_eq!(text(&ana, "note"), Err(TAMPERED), "{size}");
    }
    for at in [0, 16, 48] {
        let (file, mut block, size) = saved();
        block[at] ^= 1;
        store.write(file, &block, size).unwrap();
        assert_eq!(text(&ana, "note"), Err(TAMPERED), "{at}");
    }
    let (file, ..) = saved();
    let mut files = store.files.borrow_mut();
    files.write_encrypted(file, 0, &[], 0, 0).unwrap();
    drop(files);
    assert_eq!(text(&ana, "note"), Err(TAMPERED));
    saved();
    ana.save("public", (b"other", Class::AfterFirstUnlock), &mut fresh())
        .unwrap();
    let directory = ana.open("note").unwrap();
    let name = |item| directory.sealed(item).unwrap();
    store
        .rename(directory.file, &name("public"), &name("note"))
        .unwrap();
    assert_eq!(text(&ana, "note"), Err(TAMPERED));
    assert_eq!(ana.write_at("note", (0, b"x"), &mut dry), Err(TAMPERED));
}

#[test]
fn a_text_past_the_limit_opens_nothing() {
    let place = Place {
        suite: Suite::AesXts,
        volume: ID.volume,
        kind: Kind::File,
        inode: 9,
        generation: 1,
    };
    let key = FileKey::new(place, Secret::new([4; OWN_KEY]));
    for (len, opens) in [(MAX_ITEM, true), (MAX_ITEM + 1, false)] {
        let (block, size) = sealed(&key, "note", (&[1; NONCE], &vec![1; len]));
        assert_eq!(
            opened(&key, "note", (block.expose(), size)).is_some(),
            opens
        );
    }
}

/// A key or a nonce that did not come from its draw would show here.
#[test]
fn everything_drawn_reaches_the_volume() {
    let mut volumes = Vec::new();
    for other in 0..=5 {
        let mut disk = disk();
        let store = served(&mut disk, usize::MAX);
        let ana = home(&store, "ana", account(1, OPEN));
        let mut draws = 0;
        let mut random = |bytes: &mut [u8]| {
            bytes.fill(if draws == other { 1 } else { 2 });
            draws += 1;
            Ok(())
        };
        ana.save("note", (b"x", Class::Unlocked), &mut random)
            .unwrap();
        assert_eq!(draws, 5);
        drop(store);
        assert!(!volumes.contains(&disk), "{other}");
        volumes.push(disk);
    }
}

#[test]
fn a_call_that_fails_keeps_the_old_item_and_shows_no_text() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    let old = (Class::Unlocked, b"old".to_vec());
    ana.save("note", (b"old", Class::Unlocked), &mut fresh())
        .unwrap();
    for calls in 0..3 {
        store.calls.set(calls);
        assert_eq!(text(&ana, "note"), Err(BROKEN), "{calls}");
    }
    let mut refused = 0;
    for calls in 0.. {
        store.calls.set(calls);
        let saved = ana.save("note", (b"new", Class::Unlocked), &mut fresh());
        let failed = store.calls.replace(usize::MAX) > calls;
        assert_eq!(store.names().len(), 1, "{calls}");
        if !failed {
            assert_eq!(saved, Ok((NONCE + TAG + b"new".len()) as u64));
            break;
        }
        if saved.is_err() {
            refused += 1;
            assert_eq!(text(&ana, "note"), Ok(old.clone()), "{calls}");
        }
        ana.save("note", (b"old", Class::Unlocked), &mut fresh())
            .unwrap();
    }
    assert_eq!(refused, 6, "all but the look at what is replaced");
}

#[test]
fn a_full_volume_keeps_the_old_item() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    ana.save("note", (b"old", Class::Unlocked), &mut fresh())
        .unwrap();
    for (number, len) in (0..).zip([64, 8, 1].map(|len| vec![1; len * BLOCK])) {
        for copy in 0.. {
            let path = format!("/full{number}-{copy}");
            if store
                .files
                .borrow_mut()
                .create_with(&path, &len, 0)
                .is_err()
            {
                break;
            }
        }
    }
    let new = (&b"new"[..], Class::Unlocked);
    assert_eq!(ana.save("note", new, &mut fresh()), Err("full"));
    assert_eq!(text(&ana, "note"), Ok((Class::Unlocked, b"old".to_vec())));
    assert_eq!(store.names().len(), 1);
}

#[test]
fn a_write_grows_the_item_up_to_the_limit_and_keeps_its_class() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    let (class, mut random) = (Class::AfterFirstUnlock, fresh());
    ana.save("note", (b"abcd", class), &mut random).unwrap();
    ana.write_at("note", (1, b"XY"), &mut random).unwrap();
    assert_eq!(text(&ana, "note"), Ok((class, b"aXYd".to_vec())));
    ana.write_at("note", (4, b"!"), &mut random).unwrap();
    assert_eq!(text(&ana, "note"), Ok((class, b"aXYd!".to_vec())));
    for (offset, bytes, answer) in [
        (6, &b"x"[..], PAST_THE_END),
        (usize::MAX, b"x", PAST_THE_END),
        (5, &[0; MAX_ITEM - 4], TOO_LARGE),
        (0, &vec![0; 1_000_000], TOO_LARGE),
    ] {
        assert_eq!(ana.write_at("note", (offset, bytes), &mut dry), Err(answer));
    }
    ana.write_at("note", (5, &[7; MAX_ITEM - 5]), &mut random)
        .unwrap();
    assert_eq!(text(&ana, "note").unwrap().1.len(), MAX_ITEM);
}

#[test]
fn what_cannot_be_kept_is_refused_before_anything_is_drawn() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    let text = (&b"x"[..], Class::Unlocked);
    for item in ["", UNFINISHED, "../key", "a/b", "a b"] {
        assert_eq!(ana.save(item, text, &mut dry), Err(BAD_NAME));
        assert_eq!(ana.load(item).err(), Some(BAD_NAME));
        assert_eq!(ana.erase(item), Err(BAD_NAME));
    }
    let long = (&[1; MAX_ITEM + 1][..], Class::Unlocked);
    assert_eq!(ana.save("note", long, &mut dry), Err(TOO_LARGE));
    let outside = home(&store, "../ana", account(1, OPEN));
    assert_eq!(outside.save("note", text, &mut dry), Err(BAD_NAME));
    assert_eq!(ana.save("note", text, &mut dry), Err("no random"));
    assert_eq!(store.open(HOME).err(), Some(NOT_FOUND));
}

#[test]
fn an_erased_item_is_gone_and_the_others_stay() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    let mut random = fresh();
    for item in ["one", "two"] {
        ana.save(item, (b"x", Class::Unlocked), &mut random)
            .unwrap();
    }
    assert_eq!(ana.erase("one"), Ok(()));
    assert_eq!(ana.erase("one"), Err(NOT_FOUND));
    assert_eq!(text(&ana, "one"), Err(NOT_FOUND));
    assert_eq!(text(&ana, "two"), Ok((Class::Unlocked, b"x".to_vec())));
}

#[test]
fn a_key_is_wrapped_again_when_the_next_file_moves_on() {
    let mut disk = disk();
    let store = served(&mut disk, usize::MAX);
    let ana = home(&store, "ana", account(1, OPEN));
    let mut random = fresh();
    store.moves.set(ATTEMPTS - 1);
    ana.save("note", (b"a", Class::Unlocked), &mut random)
        .unwrap();
    store.moves.set(ATTEMPTS);
    assert_eq!(
        ana.save("note", (b"b", Class::Unlocked), &mut random),
        Err(MOVED_ON)
    );
    assert_eq!(text(&ana, "note"), Ok((Class::Unlocked, b"a".to_vec())));
}

#[test]
fn a_cut_at_any_write_of_the_first_item_leaves_none_or_all_of_it() {
    let before = disk();
    let (mut none, mut new) = (0, 0);
    for writes in 1.. {
        let mut disk = before.clone();
        let done = {
            let store = served(&mut disk, writes);
            let ana = home(&store, "ana", account(1, OPEN));
            ana.save("note", (b"new", Class::Unlocked), &mut fresh())
                .is_ok()
        };
        let store = served(&mut disk, usize::MAX);
        let ana = home(&store, "ana", account(1, OPEN));
        match text(&ana, "note") {
            Err(NOT_FOUND) if !done => none += 1,
            Ok((Class::Unlocked, text)) if text == b"new" => new += 1,
            other => panic!("{writes}: {other:?}"),
        }
        ana.save("note", (b"last", Class::Unlocked), &mut fresh())
            .unwrap();
        assert_eq!(store.names().len(), 1, "{writes}");
        if done {
            break;
        }
    }
    assert!(none > 0 && new > 0, "{none} {new}");
}

/// Cuts the power after each write of the disk while `note` changes, and
/// checks that the old text or the new one is there, and that the next change
/// leaves nothing unfinished.
#[test]
fn a_cut_at_any_write_leaves_the_old_item_or_the_new_one() {
    let mut before = disk();
    {
        let store = served(&mut before, usize::MAX);
        let ana = home(&store, "ana", account(1, OPEN));
        ana.save("note", (b"old", Class::Unlocked), &mut fresh())
            .unwrap();
    }
    let (mut old, mut new, mut unfinished) = (0, 0, 0);
    for writes in 1.. {
        let mut disk = before.clone();
        let done = {
            let store = served(&mut disk, writes);
            let ana = home(&store, "ana", account(1, OPEN));
            ana.save("note", (b"new", Class::AfterFirstUnlock), &mut fresh())
                .is_ok()
        };
        let store = served(&mut disk, usize::MAX);
        let ana = home(&store, "ana", account(1, OPEN));
        match text(&ana, "note").unwrap() {
            (Class::Unlocked, text) if text == b"old" && !done => old += 1,
            (Class::AfterFirstUnlock, text) if text == b"new" => new += 1,
            other => panic!("{writes}: {other:?}"),
        }
        unfinished += usize::from(store.names().len() > 1);
        ana.save("note", (b"last", Class::Unlocked), &mut fresh())
            .unwrap();
        assert_eq!(text(&ana, "note"), Ok((Class::Unlocked, b"last".to_vec())));
        assert_eq!(store.names().len(), 1, "{writes}");
        if done {
            break;
        }
    }
    assert!(
        old > 0 && new > 0 && unfinished > 0,
        "{old} {new} {unfinished}"
    );
}
