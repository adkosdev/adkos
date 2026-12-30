extern crate std;

use core::cell::RefCell;
use std::string::String;
use std::vec;
use std::vec::Vec;

use adkos_abi::Error;
use adkos_crypto::{Secret, Xts};
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::inode::Kind;
use adkos_fs::v7::memory::Memory as RamDisk;
use adkos_fs::v7::volume::{Device, Identity, New, Volume};
use adkos_fs::v7::{BLOCK, Block, KEY, Refused};
use adkos_net::{FRAME, Limit, Stack};
use adkos_protocols::{block, file, socket};
use adkos_wire::{Bytes, Handle, Header, Text, decode};

use crate::block::{Answer, Disk, MAX_BYTES, Page};
use crate::file::{LentMemory, Reply};
use crate::socket::{Outcome, encode, handle, patience, ready};

struct Memory(Vec<u8>, bool);

impl Disk for Memory {
    fn sectors(&self) -> u64 {
        (self.0.len() / block::SECTOR) as u64
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        if self.1 {
            return Err(Error::BadCall);
        }
        let at = usize::try_from(sector)
            .unwrap()
            .checked_mul(block::SECTOR)
            .unwrap();
        let stored = &mut self.0[at..][..data.len()];
        if write {
            stored.copy_from_slice(data);
        } else {
            data.copy_from_slice(stored);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.1 { Err(Error::BadCall) } else { Ok(()) }
    }
}

struct Lent(RefCell<Vec<u8>>);

impl Page for Lent {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        let page = self.0.borrow();
        let len = out.len().min(page.len().saturating_sub(offset));
        out[..len].copy_from_slice(&page[offset..][..len]);
        len
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        let mut page = self.0.borrow_mut();
        let len = bytes.len().min(page.len().saturating_sub(offset));
        page[offset..][..len].copy_from_slice(&bytes[..len]);
        len
    }
}

fn read(sector: u64, count: u8) -> block::Request<'static> {
    block::Request::Read(
        block::ReadRequest::default()
            .with_sector(sector)
            .with_count(count),
    )
}

fn write(sector: u64, count: u8, data: &[u8]) -> block::Request<'_> {
    block::Request::Write(
        block::WriteRequest::default()
            .with_sector(sector)
            .with_count(count)
            .with_data(Bytes(data)),
    )
}

#[test]
fn blocks_move_inline_or_through_the_page_and_only_inside_the_disk() {
    let mut disk = Memory(vec![0; 16 * block::SECTOR], false);
    let none: Option<&Lent> = None;
    let mut data = [0; MAX_BYTES];
    let sector = [7; block::SECTOR];
    let answer = crate::block::answer(&mut disk, none, false, write(3, 1, &sector), &mut data);
    assert_eq!(answer, Answer::Written);
    let answer = crate::block::answer(&mut disk, none, true, read(3, 1), &mut data);
    assert_eq!(answer, Answer::Read(&sector[..]));
    let size = block::Request::Size(block::SizeRequest::default());
    assert_eq!(
        crate::block::answer(&mut disk, none, true, size, &mut data),
        Answer::Size(16)
    );
    let flush = block::Request::Flush(block::FlushRequest::default());
    assert_eq!(
        crate::block::answer(&mut disk, none, true, flush, &mut data),
        Answer::Flushed
    );
    let lend = block::Request::Buffer(block::BufferRequest::default().with_memory(Handle::new(9)));
    assert_eq!(
        crate::block::answer(&mut disk, none, false, lend, &mut data),
        Answer::Lend(9)
    );
    let refused = Answer::Failed(block::Failure::Refused);
    for request in [
        lend,
        read(15, 2),
        read(0, 0),
        read(0, 8),
        write(0, 2, &sector),
        read(u64::MAX, 1),
    ] {
        let carried = matches!(request, block::Request::Buffer(_));
        assert_eq!(
            crate::block::answer(&mut disk, none, carried, request, &mut data),
            refused
        );
    }
    let page = Lent(RefCell::new(vec![5; 4096]));
    let answer = crate::block::answer(&mut disk, Some(&page), false, write(8, 8, &[]), &mut data);
    assert_eq!(answer, Answer::Written);
    page.0.borrow_mut().fill(0);
    let answer = crate::block::answer(&mut disk, Some(&page), false, read(7, 2), &mut data);
    assert_eq!(answer, Answer::Read(&[]));
    assert_eq!(page.0.borrow()[..1024], [[0; 512], [5; 512]].concat());
    let answer = crate::block::answer(
        &mut disk,
        Some(&page),
        false,
        write(0, 1, &sector),
        &mut data,
    );
    assert_eq!(answer, refused);
    let small = Lent(RefCell::new(vec![0; 100]));
    assert_eq!(
        crate::block::answer(&mut disk, Some(&small), false, read(0, 1), &mut data),
        refused
    );
    assert_eq!(
        crate::block::answer(&mut disk, Some(&small), false, write(0, 1, &[]), &mut data),
        refused
    );
    disk.1 = true;
    let failed = Answer::Failed(block::Failure::Failed);
    assert_eq!(
        crate::block::answer(&mut disk, none, false, read(0, 1), &mut data),
        failed
    );
    assert_eq!(
        crate::block::answer(&mut disk, none, false, flush, &mut data),
        failed
    );
}

/// The files of a new volume in `memory`.
pub(crate) fn new_files(memory: &mut RamDisk) -> Files<&mut RamDisk> {
    let len = memory.len;
    files_on(memory, len)
}

fn keys() -> Keys {
    let key = || Secret::new([7; KEY]);
    Keys {
        data: Xts::new(&[7; 64]),
        tag: key(),
        superblock: key(),
        digest: key(),
        log: key(),
    }
}

/// The files of a volume that [`new_files`] made.
pub(crate) fn mounted<D: Device>(device: D, len: u64) -> Files<D> {
    Files::mount(Volume::mount(device, keys(), identity(len)).unwrap()).unwrap()
}

const fn identity(len: u64) -> Identity {
    Identity {
        suite: 1,
        volume: [1; 32],
        available: len,
    }
}

pub(crate) fn files_on<D: Device>(device: D, len: u64) -> Files<D> {
    let new = New {
        name_key: [3; 16],
        epoch: 0,
        header_generation: 1,
        created: 0,
    };
    Files::mount(Volume::create(device, keys(), identity(len), &new).unwrap()).unwrap()
}

/// Lent memory of a fixed size that records what lands in it.
#[derive(Default)]
struct Window(Vec<u8>);

impl LentMemory for Window {
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool {
        let at = usize::try_from(offset).unwrap();
        let fits = into == 1 && bytes.len() <= self.0.len().saturating_sub(at);
        if fits {
            self.0[at..][..bytes.len()].copy_from_slice(bytes);
        }
        fits
    }
}

fn path(path: &str) -> Text<'_, { file::MAX_PATH }> {
    Text(path)
}

fn new(at: &str) -> file::Request<'_> {
    file::Request::New(file::NewRequest::default().with_path(path(at)))
}

fn new_dir(at: &str) -> file::Request<'_> {
    file::Request::NewDirectory(file::NewDirectoryRequest::default().with_path(path(at)))
}

fn set<'a>(at: &'a str, data: &'a [u8]) -> file::Request<'a> {
    file::Request::Set(
        file::SetRequest::default()
            .with_path(path(at))
            .with_data(Bytes(data)),
    )
}

fn rename<'a>(from: &'a str, to: &'a str) -> file::Request<'a> {
    file::Request::Rename(
        file::RenameRequest::default()
            .with_path(path(from))
            .with_to(path(to)),
    )
}

/// What the shell is answered to `request`.
fn asked<D: Device>(files: &mut Files<D>, request: file::Request<'_>) -> String {
    let (mut data, mut listed) = ([0; file::MAX_DATA], Vec::new());
    let lent = &mut Window::default();
    let reply = crate::file::answer(files, lent, false, &request, &mut data, &mut listed);
    std::format!("{reply:?}")
}

#[test]
#[cfg_attr(miri, ignore = "a volume takes many minutes under Miri")]
fn a_new_name_is_only_taken_in_normalization_form_c() {
    let mut disk = RamDisk::new(1024);
    let files = &mut new_files(&mut disk);
    let old = "/u\u{308}";
    files.create(old, Kind::Directory, 0).unwrap();
    for name in ["\u{e9}", "\u{d55c}", "\u{915}\u{301}\u{1f600}", "K"] {
        let path = std::format!("{old}/{name}");
        assert_eq!(asked(files, new(&path)), "Done", "{name:?}");
        assert_eq!(asked(files, set(&path, b"1")), "Done", "{name:?}");
    }
    assert_eq!(asked(files, new("/x")), "Done");
    for bad in [
        "/e\u{301}",
        "/e\u{301}/",
        "/\u{1112}\u{1161}",
        "/\u{212a}",
        "/\u{958}",
    ] {
        for request in [new(bad), new_dir(bad), set(bad, b""), rename("/x", bad)] {
            assert_eq!(asked(files, request), "Failed(BadName)", "{bad:?}");
        }
    }
    let kept = "/d/u\u{308}/";
    assert_eq!(asked(files, new_dir("/d")), "Done");
    assert_eq!(asked(files, rename(old, kept)), "Done");
    assert_eq!(asked(files, rename(kept, "/a\u{308}")), "Failed(BadName)");
    assert_eq!(asked(files, rename(kept, "/\u{fc}")), "Done");
}

#[test]
#[cfg_attr(miri, ignore = "a volume takes many minutes under Miri")]
fn no_new_name_starts_or_ends_with_white_space() {
    let mut disk = RamDisk::new(1024);
    let mut files = new_files(&mut disk);
    let mut ask = |request| asked(&mut files, request);
    assert_eq!(ask(new_dir("/docs")), "Done");
    assert_eq!(ask(new("/docs/x y")), "Done");
    for bad in ["/docs/ x", "/docs/x /", "/docs/\u{3000}x", "/docs/x\n", " "] {
        for request in [
            new(bad),
            new_dir(bad),
            set(bad, b""),
            rename("/docs/x y", bad),
        ] {
            assert_eq!(ask(request), "Failed(BadName)", "{bad:?}");
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "a volume takes many minutes under Miri")]
fn files_keep_the_private_tree_to_its_owner_and_answer_every_call() {
    let mut disk = RamDisk::new(1024);
    let mut files = new_files(&mut disk);
    let mut lent = Window::default();
    let mut data = [0; file::MAX_DATA];
    let mut listed = Vec::new();
    let mut ask = |owner: bool, request: file::Request<'_>| {
        let reply = crate::file::answer(
            &mut files,
            &mut lent,
            owner,
            &request,
            &mut data,
            &mut listed,
        );
        std::format!("{reply:?}")
    };
    let denied = std::format!("{:?}", Reply::Failed(file::Failure::Denied));
    assert_eq!(ask(false, new_dir("/users")), denied);
    assert_eq!(ask(true, new_dir("/users")), "Done");
    assert_eq!(ask(true, new_dir("/docs")), denied);
    assert_eq!(ask(false, new_dir("/docs")), "Done");
    assert_eq!(ask(false, set("/docs/a", b"hello")), "Done");
    assert_eq!(ask(false, rename("/docs/a", "/users/a")), denied);
    let write = |at, offset, data| {
        file::Request::Write(
            file::WriteRequest::default()
                .with_path(path(at))
                .with_offset(offset)
                .with_data(Bytes(data)),
        )
    };
    assert_eq!(ask(false, write("/docs/a", 5, b" world")), "Done");
    assert_eq!(ask(false, write("/docs/a", 99, b"!")), "Failed(TooLarge)");
    assert_eq!(ask(false, write("/docs", 0, b"!")), "Failed(IsDirectory)");
    assert_eq!(ask(false, write("/docs/b", 0, b"!")), "Failed(NotFound)");
    let get = |at, offset| {
        file::Request::Get(
            file::GetRequest::default()
                .with_path(path(at))
                .with_offset(offset),
        )
    };
    assert_eq!(
        ask(false, get("/docs/a", 6)),
        "Get([119, 111, 114, 108, 100])"
    );
    assert_eq!(ask(false, get("/docs/a", 12)), "Failed(TooLarge)");
    assert_eq!(ask(false, get("/docs", 0)), "Failed(IsDirectory)");
    for at in 0..14 {
        let name = std::format!("/docs/{at:02}");
        assert_eq!(ask(false, new(&name)), "Done");
    }
    let list = |at, start| {
        file::Request::List(
            file::ListRequest::default()
                .with_path(path(at))
                .with_start(start),
        )
    };
    assert_eq!(
        ask(false, list("/", 0)),
        "List([(\"users\", Directory, 0), (\"docs\", Directory, 4096)], false)"
    );
    assert!(ask(false, list("/docs", 0)).ends_with(", true)"));
    assert!(ask(false, list("/docs", 12)).ends_with(", false)"));
    assert_eq!(
        ask(false, list("/docs/a", 0)),
        "List([(\"a\", File, 11)], false)"
    );
    assert_eq!(ask(false, list("/nowhere", 0)), "Failed(NotFound)");
    assert_eq!(ask(false, rename("/docs/a", "/docs/c")), "Done");
    let remove = |at| file::Request::Remove(file::RemoveRequest::default().with_path(path(at)));
    assert_eq!(ask(false, remove("/docs")), "Failed(NotEmpty)");
    assert_eq!(ask(false, set("/docs/00/x", b"")), "Failed(NotDirectory)");
    assert_eq!(ask(false, new_dir("/docs/c")), "Failed(Exists)");
    assert_eq!(ask(false, set("/docs/big", &[1; 3000])), "Done");
    let (_, inode) = files.lookup("/docs/c").unwrap();
    assert_eq!((inode.kind, inode.size), (Kind::File, 11));
}

#[test]
#[cfg_attr(miri, ignore = "a volume takes many minutes under Miri")]
fn map_copies_a_file_into_lent_memory_as_far_as_it_fits() {
    let mut disk = RamDisk::new(1024);
    let mut files = new_files(&mut disk);
    let mut lent = Window(vec![0; 16]);
    let (mut data, mut listed) = ([0; file::MAX_DATA], Vec::new());
    let mut ask = |request: file::Request<'_>| {
        let reply = crate::file::answer(
            &mut files,
            &mut lent,
            false,
            &request,
            &mut data,
            &mut listed,
        );
        std::format!("{reply:?}")
    };
    let new_dir = file::NewDirectoryRequest::default().with_path(path("/docs"));
    assert_eq!(ask(file::Request::NewDirectory(new_dir)), "Done");
    for (at, bytes) in [("/docs/a", &b"hello world"[..]), ("/docs/big", &[1; 3000])] {
        let set = file::SetRequest::default()
            .with_path(path(at))
            .with_data(Bytes(bytes));
        assert_eq!(ask(file::Request::Set(set)), "Done");
    }
    let map = |at, into| {
        file::Request::Map(
            file::MapRequest::default()
                .with_path(path(at))
                .with_into(Handle::new(into)),
        )
    };
    assert_eq!(ask(map("/docs/big", 1)), "Map(3000)");
    assert_eq!(ask(map("/docs/a", 2)), "Map(11)");
    assert_eq!(ask(map("/docs", 1)), "Failed(IsDirectory)");
    assert_eq!(ask(map("/docs/a", 1)), "Map(11)");
    assert_eq!(lent.0, b"hello world\0\0\0\0\0");
}

#[test]
#[cfg_attr(miri, ignore = "a volume takes many minutes under Miri")]
fn map_copies_a_file_longer_than_a_message_whole() {
    let mut disk = RamDisk::new(1024);
    let mut files = new_files(&mut disk);
    let content: Vec<u8> = (0..=u8::MAX).cycle().take(2 * file::MAX_DATA + 1).collect();
    files.create_with("/long", &content, 0).unwrap();
    let mut lent = Window(vec![0; content.len()]);
    let map = file::MapRequest::default()
        .with_path(path("/long"))
        .with_into(Handle::new(1));
    let (mut data, mut listed) = ([0; file::MAX_DATA], Vec::new());
    let request = file::Request::Map(map);
    let reply = crate::file::answer(
        &mut files,
        &mut lent,
        false,
        &request,
        &mut data,
        &mut listed,
    );
    assert_eq!(std::format!("{reply:?}"), "Map(6145)");
    assert!(lent.0 == content);
}

/// A disk that counts the blocks read from it.
struct Counted<'a>(&'a mut RamDisk, usize);

impl Device for Counted<'_> {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        self.1 = self.1.saturating_add(blocks.len());
        self.0.read(first, blocks)
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        self.0.write(first, blocks)
    }

    fn flush(&mut self) -> bool {
        self.0.flush()
    }

    fn discard(&mut self, first: u64, len: u64) {
        self.0.discard(first, len);
    }
}

#[test]
#[cfg_attr(miri, ignore = "a volume takes many minutes under Miri")]
fn map_reads_each_block_of_a_file_once() {
    let mut disk = RamDisk::new(1024);
    let mut files = files_on(Counted(&mut disk, 0), 1024);
    let content = vec![7; 256 * BLOCK];
    files.create_with("/large", &content, 0).unwrap();
    let mut lent = Window(vec![0; content.len()]);
    let map = file::MapRequest::default()
        .with_path(path("/large"))
        .with_into(Handle::new(1));
    let (mut data, mut listed) = ([0; file::MAX_DATA], Vec::new());
    files.device().1 = 0;
    crate::file::answer(
        &mut files,
        &mut lent,
        false,
        &file::Request::Map(map),
        &mut data,
        &mut listed,
    );
    assert!(lent.0 == content);
    let read = files.device().1;
    assert!((256..=288).contains(&read), "{read}");
}

/// The reply to a `map` of `/file`, with the memory it was copied into.
fn mapped(files: &mut Files<&mut RamDisk>, room: usize) -> (String, Vec<u8>) {
    let mut lent = Window(vec![0; room]);
    let map = file::MapRequest::default()
        .with_path(path("/file"))
        .with_into(Handle::new(1));
    let (mut data, mut listed) = ([0; file::MAX_DATA], Vec::new());
    let request = file::Request::Map(map);
    let reply = crate::file::answer(files, &mut lent, false, &request, &mut data, &mut listed);
    (std::format!("{reply:?}"), lent.0)
}

#[test]
#[cfg_attr(miri, ignore = "a volume takes many minutes under Miri")]
fn map_fails_only_for_damage_up_to_the_first_block_that_does_not_fit() {
    let mut disk = RamDisk::new(1024);
    let content = vec![7; 16 * BLOCK];
    let room = 2 * BLOCK;
    let mut files = new_files(&mut disk);
    files.create_with("/file", &content, 0).unwrap();
    files.record_boot(1, 1).unwrap();
    drop(files);
    let mut harmless = 0;
    for number in disk.blocks.keys() {
        let mut damaged = disk.clone();
        damaged.blocks.get_mut(number).unwrap()[9] ^= 1;
        let Ok(volume) = Volume::mount(&mut damaged, keys(), identity(1024)) else {
            continue;
        };
        let Ok(mut files) = Files::mount(volume) else {
            continue;
        };
        let mut start = vec![0; room + BLOCK];
        let is_readable = files
            .lookup("/file")
            .and_then(|(owner, _)| files.read(owner, 0, &mut start))
            .is_ok();
        let (reply, copied) = mapped(&mut files, room);
        assert_eq!(reply == "Map(65536)", is_readable, "{number}: {reply}");
        if is_readable {
            assert!(copied == content[..room]);
            harmless += 1;
        }
    }
    assert!(harmless >= 13, "{harmless}");
}

#[test]
#[cfg_attr(miri, ignore = "a volume takes many minutes under Miri")]
fn pages_of_a_large_directory_list_each_entry_once() {
    let mut disk = RamDisk::new(1024);
    let mut files = new_files(&mut disk);
    files.create("/many", Kind::Directory, 0).unwrap();
    let mut expected: Vec<String> = (0..3 * file::MAX_ENTRIES)
        .map(|at| std::format!("{at:02}{}", "x".repeat(100)))
        .collect();
    for name in &expected {
        files
            .create(&std::format!("/many/{name}"), Kind::File, 0)
            .unwrap();
    }
    let (mut data, mut listed, mut pages) = ([0; file::MAX_DATA], Vec::new(), Vec::new());
    for start in (0..).step_by(file::MAX_ENTRIES) {
        let request = file::Request::List(
            file::ListRequest::default()
                .with_path(path("/many"))
                .with_start(u32::try_from(start).unwrap()),
        );
        let reply = crate::file::answer(
            &mut files,
            &mut Window(Vec::new()),
            false,
            &request,
            &mut data,
            &mut listed,
        );
        let Reply::List(page, more) = reply else {
            panic!("{reply:?}");
        };
        assert!(!page.is_empty());
        pages.extend(page.iter().map(|(name, _, _)| name.clone()));
        if !more {
            break;
        }
    }
    pages.sort();
    expected.sort();
    assert_eq!(pages, expected);
}

#[test]
fn file_system_errors_become_file_failures() {
    for (error, failure) in [
        (adkos_fs::v7::volume::Error::Device, file::Failure::Device),
        (
            adkos_fs::v7::volume::Error::Refused(Refused::Corrupt),
            file::Failure::Corrupt,
        ),
        (adkos_fs::v7::volume::Error::Full, file::Failure::Full),
        (
            adkos_fs::v7::volume::Error::ReadOnly,
            file::Failure::OnlyRead,
        ),
    ] {
        assert_eq!(crate::file::failure(error), failure);
    }
}

#[test]
fn sockets_answer_on_the_stack_and_encode_every_outcome() {
    let mut stack = Stack::new([2, 0, 0, 0, 0, 1], 1);
    stack.grant(1, Limit::new(2, 2));
    let mut out = [0; FRAME];
    let mut data = [0; socket::MAX_DATA];
    let mut frame = 0;
    let mut ask = |request: socket::Request<'_>| {
        let answer = handle((&mut stack, 1), &request, &mut data, (&mut out, &mut frame));
        std::format!("{answer:?}")
    };
    assert_eq!(
        ask(socket::Request::Bind(
            socket::BindRequest::default().with_port(53)
        )),
        "Ok(Done)"
    );
    assert_eq!(
        ask(socket::Request::Listen(
            socket::ListenRequest::default().with_port(80)
        )),
        "Ok(Done)"
    );
    assert_eq!(
        ask(socket::Request::Accept(
            socket::AcceptRequest::default().with_port(80)
        )),
        "Ok(Accepted(None))"
    );
    let read = socket::Request::Read(socket::ReadRequest::default().with_id(9).with_patience(5));
    assert_eq!(ask(read), "Err(Closed)");
    assert_eq!(
        ask(socket::Request::Writable(
            socket::WritableRequest::default()
                .with_id(9)
                .with_patience(0)
        )),
        "Err(Closed)"
    );
    let write = socket::Request::Write(
        socket::WriteRequest::default()
            .with_id(9)
            .with_data(Bytes(b"x")),
    );
    assert_eq!(ask(write), "Err(Closed)");
    assert_eq!(
        ask(socket::Request::Close(
            socket::CloseRequest::default().with_id(9)
        )),
        "Ok(Done)"
    );
    let receive = socket::Request::ReceiveFrom(socket::ReceiveFromRequest::default().with_port(53));
    assert_eq!(ask(receive), "Ok(Datagram(None))");
    let send = socket::Request::SendTo(
        socket::SendToRequest::default()
            .with_port(53)
            .with_address(0x0100_007f)
            .with_remote(53)
            .with_data(Bytes(b"x")),
    );
    assert_eq!(ask(send), "Err(Refused)");
    let connect = socket::Request::Connect(
        socket::ConnectRequest::default()
            .with_address(0x0100_007f)
            .with_port(80)
            .with_patience(7),
    );
    assert_eq!(ask(connect), "Err(Unreachable)");
    assert_eq!(patience(&connect), 7);
    assert_eq!(patience(&read), 5);
    assert_eq!(
        ask(socket::Request::Network(socket::NetworkRequest::default())),
        "Err(Refused)"
    );
}

#[test]
fn every_socket_outcome_encodes() {
    let header = Header {
        kind: adkos_wire::Kind::Request,
        protocol: socket::PROTOCOL,
        method: 0,
        transaction: 1,
    };
    let address = [127, 0, 0, 1];
    let outcomes = [
        Ok(Outcome::Done),
        Ok(Outcome::Id(3)),
        Ok(Outcome::Accepted(Some((3, address, 80)))),
        Ok(Outcome::Data(b"data")),
        Ok(Outcome::Written(4)),
        Ok(Outcome::Room(9)),
        Ok(Outcome::Datagram(Some((address, 53, b"d")))),
        Ok(Outcome::Address(address)),
        Err(socket::Failure::Closed.value()),
    ];
    let mut bytes = [0; adkos_wire::MAX_MESSAGE];
    for outcome in outcomes {
        let len = encode(&header, outcome, &mut bytes).unwrap();
        let (replied, body) = Header::decode(&bytes[..len]).unwrap();
        assert_eq!(replied.transaction, 1);
        if let Err(code) = outcome {
            assert_eq!(decode::<u32>(body, &[], socket::SINCE), Ok(code));
        }
    }
    assert!(ready(&Ok(Outcome::Done)));
    assert!(!ready(&Ok(Outcome::Data(&[]))));
    assert!(!ready(&Err(socket::Failure::TimedOut)));
}

#[test]
fn a_window_reaches_only_its_own_sectors() {
    use crate::block::Window;
    let mut window = Window {
        disk: Memory(vec![0; 16 * block::SECTOR], false),
        first: 10,
        sectors: 4,
    };
    let mut data = [3; 2 * block::SECTOR];
    assert_eq!(window.sectors(), 4);
    assert_eq!(window.transfer(true, 2, &mut data), Ok(()));
    let mut expected = vec![0; 16 * block::SECTOR];
    expected[12 * block::SECTOR..14 * block::SECTOR].fill(3);
    assert_eq!(window.disk.0, expected);
    assert_eq!(window.transfer(false, 3, &mut data), Err(Error::BadAddress));
    assert_eq!(
        window.transfer(false, u64::MAX, &mut data),
        Err(Error::BadAddress)
    );
    window.first = u64::MAX;
    assert_eq!(window.transfer(false, 0, &mut data), Err(Error::BadAddress));
}

#[test]
fn identity_is_trimmed_printable_ascii() {
    use crate::block::Identity;
    use block::Bus;
    let identity = Identity::new(Bus::Nvme, b"  QEMU NVMe Ctrl \0\0", b"ad\xffkos    ");
    assert_eq!(identity.model(), b"QEMU NVMe Ctrl");
    assert_eq!(identity.serial(), b"ad?kos");
    let long = Identity::new(Bus::Nvme, &[b'm'; 50], &[b's'; 30]);
    assert_eq!(long.model().len(), block::MODEL);
    assert_eq!(long.serial().len(), block::SERIAL);
    assert_eq!(Identity::new(Bus::Nvme, b"   ", b"\0\0").serial(), b"");
    let escape = Identity::new(Bus::Nvme, b"x\x1b[2J\ny", b"\x07\x9b1234");
    assert_eq!(escape.model(), b"x?[2J?y");
    assert_eq!(escape.serial(), b"??1234");
    let mut padded = [b' '; 50];
    padded[..39].fill(b'm');
    padded[45] = b'x';
    assert_eq!(Identity::new(Bus::Nvme, &padded, b"").model(), &[b'm'; 39]);
}

#[test]
fn only_the_end_of_a_serial_number_is_shown() {
    use crate::block::Identity;
    use block::Bus;
    assert_eq!(
        Identity::new(Bus::Nvme, b"", b"S4EWNX0R123456").serial_end(),
        b"3456"
    );
    assert_eq!(
        Identity::new(Bus::Nvme, b"", b"adkos").serial_end(),
        b"dkos"
    );
    assert_eq!(Identity::new(Bus::Nvme, b"", b"1234").serial_end(), b"");
    assert_eq!(Identity::new(Bus::Nvme, b"", b"").serial_end(), b"");
    let shown = alloc::format!("{:?}", Identity::new(Bus::Nvme, b"Disk", b"S4EWNX0R123456"));
    assert!(
        shown.contains("3456") && !shown.contains("S4EWNX0R"),
        "{shown}"
    );
}

#[test]
fn identity_stays_off_the_lane() {
    let mut disk = Memory(vec![0; block::SECTOR], false);
    let none: Option<&Lent> = None;
    let mut data = [0; MAX_BYTES];
    let request = block::Request::Identity(block::IdentityRequest::default());
    assert_eq!(
        crate::block::answer(&mut disk, none, false, request, &mut data),
        Answer::Failed(block::Failure::Failed)
    );
    assert_eq!(
        crate::block::answer(&mut disk, none, true, request, &mut data),
        Answer::Failed(block::Failure::Refused)
    );
}

#[test]
fn a_telling_end_shows_enough_to_tell_disks_apart() {
    use crate::block::Identity;
    use block::Bus;
    let disk = |serial: &[u8]| Identity::new(Bus::Nvme, b"", serial);
    let [one, two, three] = [
        disk(b"S4EWNX0R123456"),
        disk(b"S4EWNX0R923456"),
        disk(b"X0001"),
    ];
    assert_eq!(one.telling_end([&three]), b"3456");
    assert_eq!(one.telling_end([&two, &three]), b"123456");
    assert_eq!(one.telling_end([]), b"3456");
    let same = disk(b"S4EWNX0R123456");
    assert_eq!(one.telling_end([&same]), b"");
    assert_eq!(disk(b"").telling_end([&one]), b"");
    assert_eq!(disk(b"0R123456").telling_end([&one]), b"");
}
