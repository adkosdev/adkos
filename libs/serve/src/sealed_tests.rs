//! What the users service may do through the sealed protocol, and what it is
//! refused. A volume takes many minutes under Miri.
#![cfg(not(miri))]
#![expect(clippy::arithmetic_side_effects, reason = "small numbers of a test")]

extern crate std;

use std::vec;
use std::vec::Vec;

use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::inode::Kind;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::Error;
use adkos_fs::v7::{BLOCK, Block, Refused};
use adkos_protocols::sealed::{
    self, AnchorRequest, CreateRequest, CreateResponse, Failure, File, FindRequest, FindResponse,
    KEY, ListRequest, ListResponse, MAX_BLOCKS, MAX_ENTRIES, MakeRequest, NextRequest,
    NextResponse, OpenRequest, OpenResponse, ReadRequest, ReadResponse, RemoveRequest,
    RenameRequest, Request, WriteRequest, WrittenRequest, WrittenResponse,
};
use adkos_wire::{Bytes, Handle, Header, MAX_MESSAGE, Text, Wire, decode};

use crate::sealed::{SealedMemory, answer};
use crate::tests::new_files;

const HOME: &str = "/users/ana/home";
const LENT: u64 = 1;

/// Shared memory behind the handle [`LENT`].
struct Lent(Vec<u8>);

impl SealedMemory for Lent {
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool {
        let at = usize::try_from(offset).unwrap();
        let target = self.0.get_mut(at..at + bytes.len());
        into == LENT && target.map(|target| target.copy_from_slice(bytes)).is_some()
    }

    fn read(&mut self, from: u64, blocks: &mut [Block]) -> bool {
        let source = self.0.get(..blocks.len() * BLOCK);
        let copied = source.map(|source| blocks.as_flattened_mut().copy_from_slice(source));
        from == LENT && copied.is_some()
    }
}

/// The volume, the memory the users service lends, the date and the last answer.
struct Service<'d> {
    files: Files<&'d mut Memory>,
    lent: Lent,
    now: u64,
    bytes: [u8; MAX_MESSAGE],
}

impl<'d> Service<'d> {
    /// A volume with the directory of `ana` and a file of the shell.
    fn new(disk: &'d mut Memory) -> Self {
        let mut files = new_files(disk);
        files.create("/users", Kind::Directory, 0).unwrap();
        files.create("/users/ana", Kind::Directory, 0).unwrap();
        files.create_with("/notes", b"plain", 0).unwrap();
        Self {
            files,
            lent: Lent(vec![0; MAX_BLOCKS * BLOCK]),
            now: 0,
            bytes: [0; MAX_MESSAGE],
        }
    }

    fn ask<'a, T: Wire<'a>>(&'a mut self, request: &Request<'_>) -> Result<T, Failure> {
        let header = Header {
            kind: adkos_wire::Kind::Request,
            protocol: sealed::PROTOCOL,
            method: request.method(),
            transaction: 9,
        };
        let asked = (&header, request, self.now);
        let len = answer(
            &mut self.files,
            &mut self.lent,
            asked,
            (sealed::SINCE, &mut self.bytes),
        )
        .unwrap();
        let (head, body) = Header::decode(&self.bytes[..len]).unwrap();
        assert_eq!((head.method, head.transaction), (request.method(), 9));
        if head.kind == adkos_wire::Kind::Error {
            let code = decode(body, &[], sealed::SINCE).unwrap();
            return Err(Failure::from_value(code).unwrap());
        }
        Ok(decode(body, &[], sealed::SINCE).unwrap())
    }

    fn done(&mut self, request: &Request<'_>) -> Result<(), Failure> {
        self.ask::<CreateResponse>(request).map(drop)
    }

    fn next(&mut self) -> File {
        let next = Request::Next(NextRequest::default());
        self.ask::<NextResponse>(&next).unwrap().file
    }

    fn make(&mut self, path: &str) -> Result<(), Failure> {
        let make = MakeRequest::default()
            .with_path(Text(path))
            .with_file(self.next())
            .with_key(Bytes(&KEYED));
        self.done(&Request::Make(make))
    }

    fn open(&mut self, path: &str) -> Result<File, Failure> {
        let open = Request::Open(OpenRequest::default().with_path(Text(path)));
        self.ask::<OpenResponse>(&open).map(|open| {
            assert_eq!(open.key.0, KEYED);
            open.directory
        })
    }

    /// A volume whose `ana` has a directory with a key.
    fn home(&mut self) -> File {
        self.make(HOME).unwrap();
        self.open(HOME).unwrap()
    }

    fn create(&mut self, directory: File, name: &[u8]) -> Result<File, Failure> {
        let file = self.next();
        let create = CreateRequest::default()
            .with_directory(directory)
            .with_name(Bytes(name))
            .with_file(file)
            .with_key(Bytes(&KEYED));
        self.done(&Request::Create(create)).map(|()| file)
    }

    fn find(&mut self, directory: File, name: &[u8]) -> Result<(File, u64), Failure> {
        let find = FindRequest::default()
            .with_directory(directory)
            .with_name(Bytes(name));
        let found = self.ask::<FindResponse>(&Request::Find(find))?;
        assert_eq!((found.kind, found.key.0), (sealed::Kind::File, &KEYED[..]));
        Ok((found.file, found.size))
    }

    fn write(&mut self, (file, first): (File, u64), blocks: u32, size: u64) -> Result<(), Failure> {
        let write = WriteRequest::default()
            .with_file(file)
            .with_first(first)
            .with_blocks(blocks)
            .with_from((blocks > 0).then_some(Handle::new(LENT)))
            .with_size(size);
        self.done(&Request::Write(write))
    }

    fn read(&mut self, file: File, first: u64, most: u32) -> Result<(u32, u64), Failure> {
        let read = ReadRequest::default()
            .with_file(file)
            .with_first(first)
            .with_most(most)
            .with_into(Handle::new(LENT));
        let read = self.ask::<ReadResponse>(&Request::Read(read))?;
        Ok((read.blocks, read.there))
    }
}

/// A key as `files` can check it: class and version, then zeros reserved.
const KEYED: [u8; KEY] = {
    let mut key = [7; KEY];
    (key[0], key[1]) = (2, 1);
    let mut at = 2;
    while at < 8 {
        key[at] = 0;
        at += 1;
    }
    key
};

fn name(number: u8) -> [u8; 64] {
    [number; 64]
}

#[test]
fn a_sealed_file_is_made_written_moved_read_and_removed() {
    let mut disk = Memory::new(1024);
    let mut service = Service::new(&mut disk);
    let home = service.home();
    let file = service.create(home, &name(1)).unwrap();
    service.lent.0[..BLOCK].fill(5);
    service.write((file, 2), 1, 3 * BLOCK as u64 - 9).unwrap();
    assert_eq!(
        service.find(home, &name(1)),
        Ok((file, 3 * BLOCK as u64 - 9))
    );
    let old = service.create(home, &name(2)).unwrap();
    let rename = RenameRequest::default()
        .with_directory(home)
        .with_name(Bytes(&[1; 64]))
        .with_to(home)
        .with_new(Bytes(&[2; 64]));
    assert_eq!(service.done(&Request::Rename(rename)), Ok(()));
    assert_eq!(service.find(home, &name(1)), Err(Failure::NotFound));
    assert_eq!(service.read(old, 0, 1), Err(Failure::NotFound));
    service.lent.0.fill(9);
    assert_eq!(service.read(file, 0, u32::MAX), Ok((3, 0b100)));
    let (skipped, rest) = service.lent.0.split_at(2 * BLOCK);
    assert!(
        skipped.iter().all(|byte| *byte == 9),
        "a hole is not copied"
    );
    assert!(rest[..BLOCK].iter().all(|byte| *byte == 5));
    assert!(rest[BLOCK..].iter().all(|byte| *byte == 9));
    let remove = RemoveRequest::default()
        .with_directory(home)
        .with_name(Bytes(&[2; 64]));
    assert_eq!(service.done(&Request::Remove(remove)), Ok(()));
    assert_eq!(
        service.done(&Request::Remove(remove)),
        Err(Failure::NotFound)
    );
}

#[test]
fn each_change_leaves_its_date() {
    let mut disk = Memory::new(1024);
    let mut service = Service::new(&mut disk);
    service.now = 1;
    let home = service.home();
    let owner = |file: File| Owner {
        inode: file.inode,
        generation: file.generation,
    };
    let dates = |service: &mut Service<'_>, file| {
        let inode = service.files.open(owner(file)).unwrap();
        (inode.created, inode.content_changed)
    };
    assert_eq!(dates(&mut service, home), (1, 1));
    service.now = 2;
    let file = service.create(home, &name(1)).unwrap();
    assert_eq!(dates(&mut service, home), (1, 2));
    service.now = 3;
    service.write((file, 0), 1, 10).unwrap();
    assert_eq!(dates(&mut service, file), (2, 3));
    service.now = 4;
    let rename = RenameRequest::default()
        .with_directory(home)
        .with_name(Bytes(&[1; 64]))
        .with_to(home)
        .with_new(Bytes(&[2; 64]));
    service.done(&Request::Rename(rename)).unwrap();
    assert_eq!(dates(&mut service, home), (1, 4));
    service.now = 5;
    let remove = RemoveRequest::default()
        .with_directory(home)
        .with_name(Bytes(&[2; 64]));
    service.done(&Request::Remove(remove)).unwrap();
    assert_eq!(dates(&mut service, home), (1, 5));
}

#[test]
fn no_number_reaches_a_file_without_a_key() {
    let mut disk = Memory::new(1024);
    let mut service = Service::new(&mut disk);
    let home = service.home();
    let kept = service.create(home, &name(1)).unwrap();
    for path in ["/notes", "/", "/users", "/users/ana"] {
        let (owner, _) = service.files.lookup(path).unwrap();
        let file = File::default()
            .with_inode(owner.inode)
            .with_generation(owner.generation);
        let bytes = Bytes(&[1; 64][..]);
        let list = ListRequest::default().with_directory(file);
        let remove = RemoveRequest::default()
            .with_directory(file)
            .with_name(bytes);
        let rename = RenameRequest::default().with_name(bytes).with_new(bytes);
        let out = rename.with_directory(home).with_to(file);
        let within = rename.with_directory(file).with_to(home);
        assert_eq!(service.create(file, &name(1)), Err(Failure::Denied));
        assert_eq!(service.find(file, &name(1)), Err(Failure::Denied));
        assert_eq!(service.write((file, 0), 0, 0), Err(Failure::Denied));
        assert_eq!(service.read(file, 0, 1), Err(Failure::Denied));
        for request in [
            Request::List(list),
            Request::Remove(remove),
            Request::Rename(out),
            Request::Rename(within),
        ] {
            assert_eq!(service.done(&request), Err(Failure::Denied), "{path}");
        }
    }
    assert_eq!(service.find(home, &name(1)), Ok((kept, 0)));
}

#[test]
fn paths_open_and_make_only_below_the_private_tree() {
    let mut disk = Memory::new(1024);
    let mut service = Service::new(&mut disk);
    service.home();
    for path in ["/notes", "/", "", "/users", "/users/ana", "/userss/x"] {
        assert_eq!(service.open(path), Err(Failure::Denied), "{path}");
    }
    assert_eq!(service.open("/users/eva/home"), Err(Failure::NotFound));
    for path in [
        "/new",
        "/",
        "",
        "/users",
        "/notes/users",
        "/users/ana/home/x",
    ] {
        assert_eq!(service.make(path), Err(Failure::Denied), "{path}");
    }
    assert_eq!(service.make(HOME), Err(Failure::Exists));
    assert_eq!(service.make("/users/ana/ x"), Err(Failure::BadName));
    assert_eq!(service.make("/users/eva/home"), Err(Failure::NotFound));
    let mut late = MakeRequest::default()
        .with_path(Text("/users/ana/more"))
        .with_file(service.next())
        .with_key(Bytes(&KEYED[1..]));
    assert_eq!(service.done(&Request::Make(late)), Err(Failure::BadKey));
    let mut reserved = KEYED;
    reserved[7] = 1;
    late.key = Bytes(&reserved);
    assert_eq!(service.done(&Request::Make(late)), Err(Failure::BadKey));
    late.key = Bytes(&KEYED);
    service.files.create("/taken", Kind::File, 0).unwrap();
    assert_eq!(service.done(&Request::Make(late)), Err(Failure::MovedOn));
}

#[test]
fn a_page_lists_max_entries_and_says_whether_more_follow() {
    let mut disk = Memory::new(1024);
    let mut service = Service::new(&mut disk);
    let home = service.home();
    let full = u8::try_from(MAX_ENTRIES).unwrap();
    for number in 0..2 * full {
        service.create(home, &[number; 288]).unwrap();
    }
    let mut page = |start| {
        let list = ListRequest::default()
            .with_directory(home)
            .with_start(start);
        let page = service.ask::<ListResponse>(&Request::List(list)).unwrap();
        (page.entries.as_slice().len(), page.more)
    };
    assert_eq!(page(0), (MAX_ENTRIES, true));
    assert_eq!(page(u32::from(full)), (MAX_ENTRIES, false));
    assert_eq!(page(2 * u32::from(full) - 1), (1, false));
    assert_eq!(page(u32::MAX), (0, false));
}

#[test]
fn a_directory_shows_what_each_entry_is() {
    let mut disk = Memory::new(1024);
    let mut service = Service::new(&mut disk);
    let home = service.home();
    let inner = service.next();
    let create = CreateRequest::default()
        .with_directory(home)
        .with_name(Bytes(&[1; 64]))
        .with_kind(sealed::Kind::Directory)
        .with_file(inner)
        .with_key(Bytes(&KEYED));
    assert_eq!(service.done(&Request::Create(create)), Ok(()));
    let file = service.create(home, &name(2)).unwrap();
    service.write((file, 0), 1, 7).unwrap();
    service.create(inner, &name(3)).unwrap();
    let find = FindRequest::default()
        .with_directory(home)
        .with_name(Bytes(&[1; 64]));
    let found: FindResponse = service.ask(&Request::Find(find)).unwrap();
    assert_eq!((found.file, found.kind), (inner, sealed::Kind::Directory));
    let list = Request::List(ListRequest::default().with_directory(home));
    let page: ListResponse = service.ask(&list).unwrap();
    let mut shown: Vec<_> = page.entries.as_slice().iter().collect();
    shown.sort_by_key(|entry| entry.name.0);
    let [first, second] = shown[..] else {
        panic!("{shown:?}")
    };
    assert_eq!(
        (first.name.0, first.kind),
        (&[1; 64][..], sealed::Kind::Directory)
    );
    assert_eq!(
        (second.name.0, second.kind, second.size),
        (&[2; 64][..], sealed::Kind::File, 7)
    );
}

#[test]
fn a_write_past_its_size_or_a_cut_without_its_block_is_a_bad_range() {
    let mut disk = Memory::new(1024);
    let mut service = Service::new(&mut disk);
    let home = service.home();
    let file = service.create(home, &name(1)).unwrap();
    let block = BLOCK as u64;
    assert_eq!(service.write((file, 0), 2, block), Err(Failure::BadRange));
    assert_eq!(service.write((file, 0), 2, 2 * block), Ok(()));
    assert_eq!(service.write((file, 0), 0, 5), Err(Failure::BadRange));
    assert_eq!(service.write((file, 0), 1, 5), Ok(()));
    let without = WriteRequest::default()
        .with_file(file)
        .with_blocks(1)
        .with_size(block);
    let done = service.done(&Request::Write(without));
    assert_eq!(done, Err(Failure::BadMemory));
    assert_eq!(service.write((file, 0), 0, 0), Ok(()));
    assert_eq!(service.find(home, &name(1)), Ok((file, 0)));
}

#[test]
fn a_call_moves_at_most_max_blocks_and_only_what_the_memory_holds() {
    let mut disk = Memory::new(1024);
    let mut service = Service::new(&mut disk);
    let home = service.home();
    let file = service.create(home, &name(1)).unwrap();
    let most = u32::try_from(MAX_BLOCKS).unwrap();
    let size = (MAX_BLOCKS * BLOCK) as u64;
    for blocks in [most + 1, 10 * most, 1_000_000, u32::MAX] {
        assert_eq!(
            service.write((file, 0), blocks, size),
            Err(Failure::TooLarge)
        );
    }
    assert_eq!(
        service.write((file, u64::MAX), 1, size),
        Err(Failure::TooLarge)
    );
    assert_eq!(service.write((file, 0), most, size), Ok(()));
    assert_eq!(service.read(file, 0, u32::MAX), Ok((most, u64::MAX)));
    assert_eq!(service.read(file, u64::MAX, most), Ok((0, 0)));
    service.lent.0.pop();
    assert_eq!(service.read(file, 0, most), Err(Failure::BadMemory));
    assert_eq!(
        service.write((file, 0), most, size),
        Err(Failure::BadMemory)
    );
    service.lent.0.clear();
    assert_eq!(service.write((file, 0), 0, size), Ok(()), "nothing to copy");
    assert_eq!(service.read(file, 0, 0), Ok((0, 0)));
}

#[test]
fn an_anchor_records_an_epoch_that_never_goes_back() {
    let mut disk = Memory::new(1024);
    let mut service = Service::new(&mut disk);
    let written = |service: &mut Service<'_>| {
        let request = Request::Written(WrittenRequest::default());
        let answer: WrittenResponse = service.ask(&request).unwrap();
        answer.written
    };
    let anchor = |service: &mut Service<'_>, epoch| {
        service.done(&Request::Anchor(AnchorRequest::default().with_epoch(epoch)))
    };
    assert!(written(&mut service));
    let kept = service.files.superblock().unwrap().header_generation;
    for epoch in [7, 8, 8, u64::MAX] {
        assert_eq!(anchor(&mut service, epoch), Ok(()));
        let recorded = service.files.superblock().unwrap();
        assert_eq!((recorded.epoch, recorded.header_generation), (epoch, kept));
        assert!(!written(&mut service));
    }
    for epoch in [0, 8, u64::MAX - 1] {
        assert_eq!(anchor(&mut service, epoch), Err(Failure::BadEpoch));
    }
    service.home();
    assert!(written(&mut service));
}

#[test]
fn a_sealed_file_says_why_the_file_system_refused() {
    for (error, told) in [
        (Error::Device, Failure::Device),
        (Error::Refused(Refused::Corrupt), Failure::Corrupt),
        (Error::NotFound, Failure::NotFound),
        (Error::Exists, Failure::Exists),
        (Error::NotEmpty, Failure::NotEmpty),
        (Error::Full, Failure::Full),
        (Error::ReadOnly, Failure::Denied),
        (Error::OtherHandle, Failure::MovedOn),
    ] {
        assert_eq!(crate::sealed::failure(error), told);
    }
}
