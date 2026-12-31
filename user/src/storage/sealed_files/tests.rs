//! The items of an account through the sealed protocol, as `files` serves it
//! from a volume in memory, which takes many minutes under Miri.
#![cfg(not(miri))]

use alloc::string::String;
use alloc::{format, vec};
use core::cell::{Cell, RefCell};

use adkos_crypto::{Secret, Xts};
use adkos_fs::v7::BLOCK;
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::inode::Kind;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::{Identity, New, Volume};
use adkos_serve::sealed::{SealedMemory, answer};
use adkos_vault::KEY;
use adkos_vault::account::manage::Homes;
use adkos_vault::file_key::Class;
use adkos_vault::header::Suite;
use adkos_vault::home::Home;
use adkos_vault::keyring::Keyring;
use adkos_wire::{Header, Wire};

use super::*;
use crate::Error;
use crate::client::{Client, Message};
use crate::files;

const BLOCKS: u64 = 1024;
const ID: Identity = Identity {
    suite: 1,
    volume: [1; 32],
    available: BLOCKS,
};
const HANDLE: u64 = 9;
const HOME: &str = "/users/ana/home";
const SOME: Owner = Owner {
    inode: 1,
    generation: 1,
};
const WRAPPED: [u8; FILE_KEY] = {
    let mut key = [7; FILE_KEY];
    key[0] = 1;
    key[1] = 1;
    let mut at = 2;
    while at < 8 {
        key[at] = 0;
        at += 1;
    }
    key
};

/// The memory behind [`HANDLE`].
struct Lent(Vec<u8>);

impl SealedMemory for Lent {
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool {
        assert_eq!((into, offset, bytes.len()), (HANDLE, 0, BLOCK));
        self.0.copy_from_slice(bytes);
        true
    }

    fn read(&mut self, from: u64, blocks: &mut [Block]) -> bool {
        assert_eq!((from, blocks.len()), (HANDLE, 1));
        blocks.as_flattened_mut().copy_from_slice(&self.0);
        true
    }
}

/// The files service on a volume in memory.
struct Served<'d> {
    files: RefCell<Files<&'d mut Memory>>,
    lent: RefCell<Lent>,
    /// Why it refuses every call.
    fault: Cell<Option<SealedFault>>,
    /// It lists pages without a name for ever.
    endless: bool,
    pages: Cell<u32>,
}

/// An empty disk made into a volume with the directory of `ana`.
fn served(memory: &mut Memory) -> Storage<Served<'_>> {
    let key = |byte| Secret::new([byte; 32]);
    let keys = || Keys {
        data: Xts::new(&[1; 64]),
        tag: key(2),
        superblock: key(3),
        digest: key(4),
        log: key(5),
    };
    let new = New {
        name_key: [6; 16],
        epoch: 0,
        header_generation: 1,
        created: 0,
    };
    let volume = Volume::create(memory, keys(), ID, &new).unwrap();
    let mut files = Files::mount(volume).unwrap();
    for path in ["/users", "/users/ana"] {
        files.create(path, Kind::Directory, 0).unwrap();
    }
    Storage(Served {
        files: RefCell::new(files),
        lent: RefCell::new(Lent(vec![0; BLOCK])),
        fault: Cell::new(None),
        endless: false,
        pages: Cell::new(0),
    })
}

fn decoded<'b, T: Wire<'b>>(message: &'b [u8]) -> Result<T, SealedFault> {
    let (header, body) = Header::decode(message).unwrap();
    if header.kind == adkos_wire::Kind::Error {
        let code = adkos_wire::decode(body, &[], 0).unwrap();
        return Err(Fault::Failed(Refusal::from_value(code).unwrap()));
    }
    Ok(adkos_wire::decode(body, &[], 0).unwrap())
}

impl Service for Served<'_> {
    fn ask<'b, T: Wire<'b>>(
        &self,
        request: &Request<'_>,
        (buffer, _): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    ) -> Result<T, SealedFault> {
        self.fault.get().map_or(Ok(()), Err)?;
        let (mut sent, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
        let (len, count) = request.encode(3, 0, &mut sent, &mut handles).unwrap();
        let (header, body) = Header::decode(&sent[..len]).unwrap();
        let asked = Request::decode(&header, body, &handles[..count], 0).unwrap();
        if self.endless && matches!(asked, Request::List(_)) {
            self.pages.set(self.pages.get().checked_add(1).unwrap());
            let page = ListResponse::default().with_more(true);
            let (len, _) = adkos_wire::answer(&header, Ok(&page), 0, buffer, &mut []).unwrap();
            return decoded(&buffer[..len]);
        }
        let files = &mut *self.files.borrow_mut();
        let lent = &mut *self.lent.borrow_mut();
        let len = answer(files, lent, (&header, &asked, 0), (0, buffer)).unwrap();
        decoded(&buffer[..len])
    }

    fn lend_block<T>(
        &self,
        block: &mut Block,
        ask: impl FnOnce(u64) -> Result<T, SealedFault>,
    ) -> Result<T, SealedFault> {
        self.lent.borrow_mut().0.copy_from_slice(block);
        let answer = ask(HANDLE)?;
        block.copy_from_slice(&self.lent.borrow().0);
        Ok(answer)
    }

    fn remove(&self, path: &str) -> Result<(), files::Fault> {
        self.files.borrow_mut().remove(path, 0).unwrap();
        Ok(())
    }

    fn read(&self, _: &str, _: usize) -> Result<Option<Vec<u8>>, files::Fault> {
        unreachable!()
    }

    fn put(&self, _: &str, _: &[u8]) -> Result<(), files::Fault> {
        unreachable!()
    }

    fn write_over(&self, _: &str, _: &[u8]) -> Result<(), files::Fault> {
        unreachable!()
    }

    fn directories(&self, _: &str, _: usize) -> Result<Vec<String>, files::Fault> {
        unreachable!()
    }

    fn new_directory(&self, _: &str) -> Result<(), files::Fault> {
        unreachable!()
    }

    fn answers(&self) -> Result<(), files::Fault> {
        unreachable!()
    }

    fn wait<'b>(&self, _: &'b mut [u8; MAX_MESSAGE]) -> Result<Message<'b>, Error> {
        unreachable!()
    }

    fn lend(&self, _: [&[u8]; 2]) -> Option<u64> {
        unreachable!()
    }

    fn take(&self, _: u64, _: [u32; 2]) -> Option<[Vec<u8>; 2]> {
        unreachable!()
    }
}

impl Client for Served<'_> {
    fn answer(&self, _: &[u8], _: Option<u64>) -> Result<(), Error> {
        unreachable!()
    }

    fn release(&self, _: u64) {
        unreachable!()
    }
}

fn keys() -> Keyring {
    let mut keys = Keyring::default();
    keys.unlock("ana", &Secret::new([3; KEY])).unwrap();
    keys
}

const fn ana<'a, 'd>(
    store: &'a Storage<Served<'d>>,
    keys: &'a Keyring,
) -> Home<'a, Storage<Served<'d>>> {
    Home {
        store,
        suite: Suite::AesXts,
        volume: ID.volume,
        name: "ana",
        keys,
    }
}

fn fresh() -> impl FnMut(&mut [u8]) -> Result<(), Failure> {
    let mut drawn = 0_u8;
    move |bytes| {
        drawn = drawn.wrapping_add(1);
        bytes.fill(drawn);
        Ok(())
    }
}

#[test]
fn the_items_of_an_account_come_back_as_they_were_kept() {
    let (mut memory, keys, mut random) = (Memory::new(BLOCKS), keys(), fresh());
    let storage = served(&mut memory);
    let home = ana(&storage, &keys);
    let text = |item| home.load(item).map(|(_, text)| text.expose().clone());
    assert_eq!(text("note"), Err(NOT_FOUND));
    home.save("note", (b"words", Class::Unlocked), &mut random)
        .unwrap();
    home.save("other", (b"more", Class::AfterFirstUnlock), &mut random)
        .unwrap();
    home.write_at("note", (4, b"!"), &mut random).unwrap();
    assert_eq!(text("note"), Ok(b"word!".to_vec()));
    home.erase("note").unwrap();
    assert_eq!(home.erase("note"), Err(NOT_FOUND));
    assert_eq!(text("note"), Err(NOT_FOUND));
    assert_eq!(text("other"), Ok(b"more".to_vec()));
}

#[test]
fn the_files_go_without_a_key_and_their_directory_after_them() {
    let (mut memory, keys, mut random) = (Memory::new(BLOCKS), keys(), fresh());
    let storage = served(&mut memory);
    assert_eq!(storage.empty(HOME), Ok(()), "there is none yet");
    let home = ana(&storage, &keys);
    for number in 0..20 {
        let item = format!("item{number}");
        home.save(&item, (b"x", Class::Unlocked), &mut random)
            .unwrap();
    }
    let (directory, _) = storage.open(HOME).unwrap();
    assert_eq!(storage.first_names(directory).unwrap().0.len(), 8);
    assert_eq!(storage.empty(HOME), Ok(()));
    assert_eq!(storage.first_names(directory), Ok((vec![], false)));
    Homes::remove(&storage, HOME).unwrap();
    assert_eq!(storage.open(HOME), Err(NOT_FOUND));
}

#[test]
fn a_listing_that_never_ends_is_left() {
    let mut memory = Memory::new(BLOCKS);
    let mut storage = served(&mut memory);
    let directory = storage.next().unwrap();
    storage.make(HOME, directory, &WRAPPED).unwrap();
    storage.0.endless = true;
    assert_eq!(storage.empty(HOME), Err("storage"));
    assert_eq!(storage.0.pages.get(), 1);
}

#[test]
fn a_block_says_whether_it_is_there_and_a_file_whether_it_is_next() {
    let mut memory = Memory::new(BLOCKS);
    let storage = served(&mut memory);
    let directory = storage.next().unwrap();
    storage.make(HOME, directory, &WRAPPED).unwrap();
    assert_eq!(storage.open(HOME), Ok((directory, WRAPPED)));
    let file = storage.next().unwrap();
    let name = [5; 64];
    assert_eq!(
        storage.create((directory, &name), directory, &WRAPPED),
        Err(MOVED_ON)
    );
    storage.create((directory, &name), file, &WRAPPED).unwrap();
    let mut block = [1; BLOCK];
    assert_eq!(storage.read(file, &mut block), Ok(false));
    storage.write(file, &[2; BLOCK], 9).unwrap();
    assert_eq!(storage.read(file, &mut block), Ok(true));
    assert_eq!(block, [2; BLOCK]);
    assert_eq!(storage.find(directory, &name), Ok(((file, WRAPPED), 9)));
    let new = [6; 64];
    storage.rename(directory, &name, &new).unwrap();
    assert_eq!(storage.find(directory, &name), Err(NOT_FOUND));
    assert_eq!(storage.find(directory, &new), Ok(((file, WRAPPED), 9)));
}

#[test]
fn a_key_of_another_length_is_damage() {
    let file = File::default();
    assert_eq!(keyed(file, &[0; FILE_KEY - 1]), Err("storage corrupt"));
    assert_eq!(keyed(file, &[]), Err("storage corrupt"));
    assert!(keyed(file, &[0; FILE_KEY]).is_ok());
}

#[test]
fn each_fault_has_its_reason_in_every_call() {
    let mut memory = Memory::new(BLOCKS);
    let storage = served(&mut memory);
    for (fault, reason) in [
        (Fault::Failed(Refusal::NotFound), "not found"),
        (Fault::Failed(Refusal::Exists), "exists"),
        (Fault::Failed(Refusal::MovedOn), "moved on"),
        (Fault::Failed(Refusal::Device), "storage device"),
        (Fault::Failed(Refusal::Corrupt), "storage corrupt"),
        (Fault::Failed(Refusal::Full), "storage full"),
        (Fault::Failed(Refusal::TooLarge), "storage full"),
        (Fault::Failed(Refusal::BadMemory), "storage"),
        (Fault::Status(1), "storage"),
        (Fault::Channel(Error::NoMemory), NO_MEMORY),
        (Fault::Channel(Error::PeerClosed), "no storage"),
    ] {
        storage.0.fault.set(Some(fault));
        assert_eq!(storage.open(HOME), Err(reason));
        assert_eq!(storage.next(), Err(reason));
        assert_eq!(storage.make(HOME, SOME, &WRAPPED), Err(reason));
        assert_eq!(storage.find(SOME, b"name"), Err(reason));
        assert_eq!(storage.create((SOME, b"name"), SOME, &WRAPPED), Err(reason));
        assert_eq!(storage.read(SOME, &mut [0; BLOCK]), Err(reason));
        assert_eq!(storage.write(SOME, &[0; BLOCK], 1), Err(reason));
        assert_eq!(Store::remove(&storage, SOME, b"name"), Err(reason));
        assert_eq!(storage.rename(SOME, b"name", b"new"), Err(reason));
        assert_eq!(storage.first_names(SOME), Err(reason));
        let gone = if reason == NOT_FOUND {
            Ok(())
        } else {
            Err(reason)
        };
        assert_eq!(storage.empty(HOME), gone);
    }
}

#[test]
fn the_volume_records_an_epoch_and_says_what_was_written_since() {
    let mut memory = Memory::new(BLOCKS);
    let storage = served(&mut memory);
    assert_eq!(storage.written(), Ok(true));
    assert_eq!(storage.anchor(7), Ok(()));
    assert_eq!(storage.written(), Ok(false));
    assert_eq!(storage.anchor(6), Err("storage"));
    let epoch = storage.0.files.borrow_mut().superblock().unwrap().epoch;
    assert_eq!(epoch, 7);
    storage.0.fault.set(Some(Fault::Channel(Error::PeerClosed)));
    assert_eq!(storage.written(), Err(NO_STORAGE));
    assert_eq!(storage.anchor(8), Err(NO_STORAGE));
}
