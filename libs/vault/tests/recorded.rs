//! A disk that an earlier version of this code wrote, which every later one
//! has to open: its header, with a record of each kind, whose slots give the
//! key of the volume, and a file system with the records and items of two
//! accounts and a file under a key of its own. A change of the format needs a
//! new recording beside the old one, and a way to read both.
//!
//! `cargo test -p adkos-vault --test recorded -- --ignored` writes it, and
//! never over one that is there.
//! Miri would take too long over Argon2id and the volume.
#![cfg(not(miri))]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "sizes and values the test sets itself"
)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use adkos_bytes::le;
use adkos_crypto::Secret;
use adkos_fs::v7::extents::Owner as FileOwner;
use adkos_fs::v7::files::{Files, ROOT};
use adkos_fs::v7::groups::MIN_BLOCKS;
use adkos_fs::v7::inode::{FILE_KEY, Inode, Kind as FileKind};
use adkos_fs::v7::volume::{Device, Error, New, Volume};
use adkos_fs::v7::{BLOCK, Block};
use adkos_vault::account::manage::{self, Accounts, Owner};
use adkos_vault::account::{Attempt, Failure, NOT_FOUND, Record, Store, bound_to, check};
use adkos_vault::attempts::Attempts;
use adkos_vault::file_key::{Class, ClassKey, FileKey, Place, class_of};
use adkos_vault::header::{
    COST_FLOOR, Factor, Header, Kind, NO_ACCOUNT, NewSlot, Password, ReleaseSeen, SLOT_RANDOM,
    Sealed, State, Suite, TpmProfile, hint, phrase_secret, read,
};
use adkos_vault::home::{self, Home, Keyed};
use adkos_vault::keyring::Keyring;
use adkos_vault::{COST, Key};

/// Bytes that are all different, from `first` on, so that none takes the place
/// of another unnoticed.
const fn counting<const N: usize>(first: u8) -> [u8; N] {
    let mut bytes = [0; N];
    let mut at = 0;
    while at < N {
        bytes[at] = first + at as u8;
        at += 1;
    }
    bytes
}

const KEY: Key = counting(7);
const ACCOUNT: Key = counting(8);
const VOLUME: [u8; 32] = counting(9);
const MACHINE: [u8; 32] = counting(3);
const CODE: [u8; 32] = counting(5);
const PHRASE: [u8; 32] = counting(6);
const LOCKOUT: [u8; 32] = counting(4);
const OWNER: &[u8] = b"hunter42";
const SERVER: &[u8] = b"a long server secret";
const LEN: u64 = MIN_BLOCKS * BLOCK as u64;
const TEXT: &[u8] = b"only for Ana";
const RECORD: usize = 8 + BLOCK;
const SEEN: ReleaseSeen = ReleaseSeen {
    key_list: 1,
    floor: 2,
    index_key_list: 3,
    index_floor: 4,
    failed_raises: 5,
};
/// The records of the header that the vault keeps as they come.
const AS_THEY_COME: [(Kind, &[u8]); 4] = [
    (Kind::Boot, b"boot"),
    (Kind::Writer, b"writer"),
    (Kind::Mode, &[2]),
    (Kind::WriterKey, b"key of the writer"),
];
const PASSWORD: &str = "her password";
const RECOVERY_CODE: &str = "4142-4344-4546-4748-494a-4b4c-4d4e-4f50-5152-5354";
const ONE_USE_CODE: &str = "9596-9798-999a-9b9c-9d9e-9fa0-a1a2-a3a4-a5a6-a7a8";
const ROOT_OF_ACCOUNTS: &str = "/users";
/// What each class of items holds.
const ITEMS: &[(&str, Class, &[u8])] = &[
    ("locked", Class::Unlocked, b"while she is in"),
    ("kept", Class::AfterFirstUnlock, b"until it is turned off"),
];

#[derive(Default)]
struct Disk(BTreeMap<u64, Block>);

impl Device for &mut Disk {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        for (number, block) in (first..).zip(blocks) {
            *block = self.0.get(&number).copied().unwrap_or([0; BLOCK]);
        }
        true
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        self.0.extend((first..).zip(blocks.iter().copied()));
        true
    }

    fn flush(&mut self) -> bool {
        true
    }

    fn discard(&mut self, _: u64, _: u64) {}
}

fn password(hint: u16) -> Password {
    Password {
        hint,
        policy: 1,
        cost: COST_FLOOR,
    }
}

fn profile() -> TpmProfile {
    TpmProfile {
        bank: 0xb,
        aes: 256,
        pcrs: 1,
        revocation_index: 0x0180_0001,
        revocation_number: 6,
        revoked: 1 << 5,
        primary: counting::<34>(1).to_vec(),
    }
}

fn sealed() -> Sealed {
    Sealed {
        bit: 3,
        branches: vec![counting::<32>(1).to_vec(), counting::<32>(2).to_vec()],
        object: counting::<8>(2).to_vec(),
    }
}

fn header() -> Header {
    let mut header = Header::new(Suite::AesXts, VOLUME, LEN);
    header.state = State::Ready;
    assert!(header.set_record(Kind::TpmProfile, 0, profile().encode().unwrap()));
    let machine = Secret::new(MACHINE);
    assert!(header.set_record(Kind::ReleaseSeen, 0, SEEN.encode()));
    for (kind, body) in AS_THEY_COME {
        assert!(header.set_record(kind, 0, body.to_vec()));
    }
    header.set_lockout_auth(&Secret::new(LOCKOUT), &machine, &counting(20));
    let with_the_tpm = NewSlot::TpmPassword {
        password: password(NO_ACCOUNT),
        machine: &machine,
        sealed: sealed(),
        auth_nonce: counting(6),
    };
    let phrase = phrase_secret(&PHRASE, &VOLUME);
    let account = password(hint(&VOLUME, "ana"));
    let stretched = |typed, salt| Factor::password(typed, &counting(salt), COST_FLOOR).unwrap();
    let slots = [
        (NewSlot::Recovery, Factor::random(&CODE, &counting(1))),
        (with_the_tpm, stretched(OWNER, 2)),
        (
            NewSlot::Password { password: account },
            stretched(SERVER, 3),
        ),
        (
            NewSlot::Phrase { machine: &machine },
            Factor::random(phrase.expose(), &counting(4)),
        ),
    ];
    for (random, (slot, factor)) in (1..).zip(slots) {
        let random: [u8; SLOT_RANDOM] = counting(random);
        header.wrap_slot(&slot, &factor, &KEY, &random).unwrap();
    }
    header
}

/// The accounts of a volume.
struct Homes<'a>(RefCell<Files<&'a mut Disk>>);

impl Store for Homes<'_> {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        let mut files = self.0.borrow_mut();
        let (owner, inode) = files.lookup(path).map_err(|_| NOT_FOUND)?;
        let mut content = vec![0; usize::try_from(inode.size).unwrap()];
        files.read(owner, 0, &mut content).unwrap();
        Ok(content)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        let mut files = self.0.borrow_mut();
        match files.lookup(path) {
            Ok((owner, _)) => files.replace(owner, data, 5).unwrap(),
            Err(_) => files.create_with(path, data, 5).map(drop).unwrap(),
        }
        Ok(())
    }
}

impl manage::Homes for Homes<'_> {
    fn directory(&self, path: &str) -> Result<(), Failure> {
        let made = self.0.borrow_mut().create(path, FileKind::Directory, 5);
        assert!(matches!(made, Ok(_) | Err(Error::Exists)));
        Ok(())
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        let removed = self.0.borrow_mut().remove(path, 5);
        assert!(matches!(removed, Ok(()) | Err(Error::NotFound)));
        Ok(())
    }

    fn empty(&self, path: &str) -> Result<(), Failure> {
        let found = self.0.borrow_mut().lookup(path);
        assert_eq!(found.err(), Some(Error::NotFound));
        Ok(())
    }
}

impl home::Store for Homes<'_> {
    fn open(&self, path: &str) -> Result<Keyed, Failure> {
        let found = self.0.borrow_mut().lookup(path);
        let (file, inode) = found.map_err(|_| NOT_FOUND)?;
        Ok((file, inode.key))
    }

    fn next(&self) -> Result<FileOwner, Failure> {
        Ok(self.0.borrow_mut().next_owner().unwrap())
    }

    fn make(&self, path: &str, file: FileOwner, key: &[u8; FILE_KEY]) -> Result<(), Failure> {
        let mut files = self.0.borrow_mut();
        let (parent, name) = path.rsplit_once('/').unwrap();
        let (parent, _) = files.lookup(parent).unwrap();
        let place = (parent, name.as_bytes());
        let made = files.create_with_key(place, FileKind::Directory, (file, *key), 5);
        made.unwrap();
        Ok(())
    }

    fn find(&self, directory: FileOwner, name: &[u8]) -> Result<(Keyed, u64), Failure> {
        let found = self.0.borrow_mut().lookup_in(directory, name);
        let (file, inode) = found.map_err(|_| NOT_FOUND)?;
        Ok(((file, inode.key), inode.size))
    }

    fn create(
        &self,
        place: (FileOwner, &[u8]),
        file: FileOwner,
        key: &[u8; FILE_KEY],
    ) -> Result<(), Failure> {
        let mut files = self.0.borrow_mut();
        let made = files.create_with_key(place, FileKind::File, (file, *key), 5);
        made.unwrap();
        Ok(())
    }

    fn read(&self, file: FileOwner, block: &mut Block) -> Result<bool, Failure> {
        let read = self.0.borrow_mut().read_encrypted(file, 0, 1).unwrap();
        let first = read.into_iter().next().flatten();
        Ok(first.map(|first| *block = first).is_some())
    }

    fn write(&self, file: FileOwner, block: &Block, size: u64) -> Result<(), Failure> {
        let mut files = self.0.borrow_mut();
        files.write_encrypted(file, 0, &[*block], size, 5).unwrap();
        Ok(())
    }

    fn remove(&self, directory: FileOwner, name: &[u8]) -> Result<(), Failure> {
        let removed = self.0.borrow_mut().remove_in(directory, name, 5);
        assert_eq!(removed, Err(Error::NotFound));
        Err(NOT_FOUND)
    }

    fn rename(&self, directory: FileOwner, name: &[u8], new: &[u8]) -> Result<(), Failure> {
        let mut files = self.0.borrow_mut();
        let renamed = files.rename_in((directory, name), (directory, new), 5);
        renamed.unwrap();
        Ok(())
    }
}

/// What `keys` open of the account `ana`.
fn ana<'a, 'd>(store: &'a Homes<'d>, keys: &'a Keyring) -> Home<'a, Homes<'d>> {
    Home {
        store,
        suite: Suite::AesXts,
        volume: VOLUME,
        name: "ana",
        keys,
    }
}

/// Makes the account `ana`, with an item of each class, and `eva`, who has not
/// come yet; answers the recovery code and the one-use code.
fn add_accounts(homes: &Homes<'_>) -> [String; 2] {
    let mut next = 0_u8;
    let mut accounts = Accounts {
        store: homes,
        random: |bytes: &mut [u8]| {
            for byte in bytes {
                next = next.wrapping_add(1);
                *byte = next;
            }
            Ok(())
        },
        cost: COST,
    };
    manage::Homes::directory(homes, ROOT_OF_ACCOUNTS).unwrap();
    let owner = Owner {
        name: "ana",
        password: PASSWORD,
        machine: &MACHINE,
    };
    let (recovery, key) = accounts.create(owner).unwrap();
    let pending = accounts.create_pending("eva", &MACHINE).unwrap();
    let mut keys = Keyring::default();
    keys.unlock("ana", &key).unwrap();
    let mut next = 0_u8;
    let mut random = |bytes: &mut [u8]| {
        for byte in bytes {
            next = next.wrapping_add(3);
            *byte = next;
        }
        Ok(())
    };
    for (item, class, text) in ITEMS.iter().copied() {
        ana(homes, &keys)
            .save(item, (text, class), &mut random)
            .unwrap();
    }
    [recovery, pending].map(|code| code.expose().clone())
}

fn check_accounts(homes: &Homes<'_>) {
    let open = |name, record, password: &str| {
        let attempt = Attempt {
            name,
            record,
            password: password.as_bytes(),
            machine: if record == Record::Recovery {
                &[]
            } else {
                &MACHINE
            },
        };
        check(homes, &mut Attempts::new(0), || 0, attempt, COST)
    };
    assert_eq!(bound_to(homes, "ana", &MACHINE), Ok(Some(true)));
    let key = open("ana", Record::Key, PASSWORD).unwrap();
    let recovered = open("ana", Record::Recovery, RECOVERY_CODE).unwrap();
    assert_eq!(recovered.expose(), key.expose());
    assert!(open("eva", Record::Pending, ONE_USE_CODE).is_ok());
    let mut keys = Keyring::default();
    keys.unlock("ana", &key).unwrap();
    for (item, class, text) in ITEMS.iter().copied() {
        let (read_class, read) = ana(homes, &keys).load(item).unwrap();
        assert_eq!((read_class, &read.expose()[..]), (class, text));
    }
}

fn volume(header: &Header) -> Disk {
    let new = New {
        name_key: *b"0123456789abcdef",
        epoch: 5,
        header_generation: 1,
        created: 7,
    };
    let (keys, identity) = header.file_system(&KEY);
    let mut disk = Disk::default();
    let made = Volume::create(&mut disk, keys, identity, &new);
    drop(made.ok().unwrap());
    let (keys, identity) = header.file_system(&KEY);
    let mounted = Volume::mount(&mut disk, keys, identity);
    let mut files = Files::mount(mounted.ok().unwrap()).unwrap();
    files.create_with("clear", b"for all", 1).unwrap();

    let new_key = |files: &mut Files<&mut Disk>, kind, class, random: u8| {
        let owner = files.next_owner().unwrap();
        let place = Place {
            suite: Suite::AesXts,
            volume: VOLUME,
            kind,
            inode: owner.inode,
            generation: owner.generation,
        };
        let key = FileKey::new(place, Secret::new(counting(random)));
        let wrapped = key.wrapped(&ClassKey::new(&ACCOUNT, class), &counting(random + 1));
        (owner, key, wrapped)
    };
    let (directory, names, wrapped) =
        new_key(&mut files, FileKind::Directory, Class::AfterFirstUnlock, 10);
    files
        .create_with_key((ROOT, b"~"), FileKind::Directory, (directory, wrapped), 2)
        .unwrap();
    let (file, key, wrapped) = new_key(&mut files, FileKind::File, Class::Unlocked, 11);
    let name = names.names().seal("diary").unwrap();
    files
        .create_with_key((directory, &name), FileKind::File, (file, wrapped), 3)
        .unwrap();
    let mut block = [0; BLOCK];
    block[..TEXT.len()].copy_from_slice(TEXT);
    key.content().encrypt(1, &mut block);
    let size = (BLOCK + TEXT.len()) as u64;
    files.write_encrypted(file, 1, &[block], size, 4).unwrap();
    let codes = add_accounts(&Homes(RefCell::new(files)));
    assert_eq!(codes, [RECOVERY_CODE, ONE_USE_CODE]);
    disk
}

#[test]
#[ignore = "writes the recording that the other test reads"]
fn record_the_disk() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/recorded");
    let header = header();
    let blocks: Vec<u8> = volume(&header)
        .0
        .iter()
        .flat_map(|(number, block)| number.to_le_bytes().into_iter().chain(*block))
        .collect();
    let stored = header.encode_first(&KEY).unwrap();
    for (name, bytes) in [("volume.bin", blocks), ("header.bin", stored)] {
        let mut file = File::create_new(directory.join(name)).unwrap();
        file.write_all(&bytes).unwrap();
    }
}

/// The header of the recording, whose slots all open.
fn recorded_header() -> Header {
    let bytes = include_bytes!("recorded/header.bin");
    let copies = read([bytes, &[]], u64::MAX).unwrap();
    let claims = copies.claims();
    let machine = Secret::new(MACHINE);
    assert_eq!(claims.recover(&CODE).unwrap().expose(), &KEY);
    for (hint, typed) in [(NO_ACCOUNT, OWNER), (hint(&VOLUME, "ana"), SERVER)] {
        let slot = claims.password_slots(hint).remove(0);
        let factor = slot.stretch(typed).unwrap();
        let machine = slot.needed(&machine);
        assert_eq!(slot.sealed(), machine.map(|_| sealed()).as_ref());
        let key = slot.volume_key(&factor, machine);
        assert_eq!(key.unwrap().expose(), &KEY);
    }
    let slot = claims.slots(Kind::Phrase).remove(0);
    let phrase = phrase_secret(&PHRASE, &VOLUME);
    let factor = Factor::random(phrase.expose(), slot.salt());
    assert_eq!(slot.machine_secret(&factor).unwrap().expose(), &MACHINE);
    let header = copies.prove(&KEY).unwrap().header().clone();
    assert_eq!(header.tpm_profile(), Some(profile()));
    assert_eq!(header.release_seen(), Some(SEEN));
    assert_eq!(header.lockout_auth(&machine).unwrap().expose(), &LOCKOUT);
    let with_the_tpm = header.disk_slot().unwrap();
    let auth = header.slot_auth(with_the_tpm.id(), &machine).unwrap();
    let factor = with_the_tpm.stretch(OWNER).unwrap();
    assert_eq!(auth.expose(), factor.auth().expose());
    for (kind, body) in AS_THEY_COME {
        assert_eq!(header.record(kind, 0), Some(body), "{kind:?}");
    }
    header
}

#[test]
fn a_recorded_disk_opens_down_to_the_file_of_an_account() {
    let header = recorded_header();
    let (records, []) = include_bytes!("recorded/volume.bin").as_chunks::<RECORD>() else {
        panic!("not a recording");
    };
    let mut disk = Disk::default();
    for record in records {
        let (number, block) = record.split_first_chunk().unwrap();
        let block = block.try_into().unwrap();
        disk.0.insert(le::u64(*number), block);
    }
    let (keys, identity) = header.file_system(&KEY);
    let mounted = Volume::mount(&mut disk, keys, identity);
    let mut files = Files::mount(mounted.ok().unwrap()).unwrap();
    let (clear, _) = files.lookup("clear").unwrap();
    let mut text = [0; 8];
    assert_eq!(files.read(clear, 0, &mut text), Ok(7));
    assert_eq!(&text, b"for all\0");

    let open = |owner: FileOwner, inode: Inode, class| {
        assert_eq!(class_of(&inode.key), Ok(Some(class)));
        let place = Place {
            suite: header.suite,
            volume: header.volume,
            kind: inode.kind,
            inode: owner.inode,
            generation: owner.generation,
        };
        FileKey::open(&ClassKey::new(&ACCOUNT, class), place, &inode.key).unwrap()
    };
    let (directory, inode) = files.lookup("~").unwrap();
    let names = open(directory, inode, Class::AfterFirstUnlock).names();
    let listed = files.list(directory, 0, 9).unwrap();
    assert_eq!(listed.len(), 1);
    let name = names.open(&listed[0].name).unwrap();
    assert_eq!(name.expose(), b"diary");
    let (file, inode) = files.lookup_in(directory, &listed[0].name).unwrap();
    assert_eq!(inode.size, (BLOCK + TEXT.len()) as u64);
    let content = open(file, inode, Class::Unlocked).content();
    let blocks = files.read_encrypted(file, 0, 9).unwrap();
    let [None, Some(mut block)] = blocks[..] else {
        panic!("{} blocks", blocks.len());
    };
    content.decrypt(1, &mut block);
    assert_eq!(&block[..TEXT.len()], TEXT);
    assert!(block[TEXT.len()..].iter().all(|byte| *byte == 0));
    check_accounts(&Homes(RefCell::new(files)));
}
