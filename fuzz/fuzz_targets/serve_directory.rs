//! A run of requests built by the IDL's generated code and by hand, on channels
//! to a directory and to the directories and files below it, answered by the
//! code `files` runs over an `adkfs` volume in memory. Every answer must encode,
//! no channel may get more than the one it came from, a write must read back,
//! what is beside the directory must stay as it was, and the volume must mount
//! again.
#![no_main]

use adkos_crypto::{Secret, Xts};
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::files::{Files, ROOT};
use adkos_fs::v7::inode::Kind;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::{Identity, New, Volume};
use adkos_protocols::directory::{
    self, AboutRequest, EnterRequest, How, ListRequest, MakeRequest, MoveToRequest, OpenRequest,
    RemoveRequest, Request, Rights, SINCE,
};
use adkos_protocols::open_file::{
    self, AsideRequest, LendMemoryRequest, PlaceRequest, ReadIntoRequest, ReadRequest,
    WriteFromRequest, WriteRequest,
};
use adkos_serve::channels::{Aside, Channels, Directory};
use adkos_serve::directory::{Pairs, Service};
use adkos_serve::open_file::Memories;
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Bytes, Handle, Header, Kind as Sort, MAX_HANDLES, MAX_MESSAGE, Text};
use libfuzzer_sys::fuzz_target;

const BLOCKS: u64 = 1024;
const IDENTITY: Identity = Identity {
    suite: 1,
    volume: [1; 32],
    available: BLOCKS,
};
const BESIDE: &[u8] = b"not lent";
/// The first channel, and how many may come from it.
const HOME: u64 = 1;
const MOST: u32 = 20;
const PATHS: &[&str] = &[
    "",
    "a",
    "b",
    "users",
    "a/a",
    "a/b",
    "b/a",
    "a/b/a",
    "../beside",
    "/beside",
];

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

/// Channels by number: the end kept is odd and the one given is the next.
struct Ends(u64);

impl Pairs for Ends {
    fn pair(&mut self) -> Option<[u64; 2]> {
        self.0 += 2;
        Some([self.0, self.0 + 1])
    }

    fn close(&mut self, _: u64) {}
}

/// Each memory lent has as many bytes as its handle says, up to a few blocks.
impl Memories for Ends {
    fn size(&mut self, memory: u64) -> Option<u64> {
        (memory > 0).then_some(memory % 9000)
    }

    fn read(&mut self, memory: u64, at: u64, bytes: &mut [u8]) -> bool {
        bytes.fill(memory as u8);
        assert!(at + bytes.len() as u64 <= memory % 9000);
        true
    }

    fn write(&mut self, memory: u64, at: u64, bytes: &[u8]) -> bool {
        assert!(at + bytes.len() as u64 <= memory % 9000);
        true
    }

    fn end(&mut self, _: u64) {}
}

fn request<'a>(source: &mut Source<'a>) -> Request<'a> {
    let path = Text(PATHS[source.below(PATHS.len())]);
    let to = Text(PATHS[source.below(PATHS.len())]);
    match source.below(9) {
        7 => Request::List(ListRequest::default().with_after(Text(path.0))),
        0 | 1 => Request::Open(
            OpenRequest::default()
                .with_path(path)
                .with_how(How(source.below(32) as u16))
                .with_rights(Rights(source.below(4) as u16)),
        ),
        2 => Request::Enter(
            EnterRequest::default()
                .with_path(path)
                .with_rights(Rights(source.below(8) as u16))
                .with_most((source.below(2) == 0).then(|| source.below(8) as u32)),
        ),
        3 => Request::Make(MakeRequest::default().with_path(path)),
        4 => Request::MoveTo(
            MoveToRequest::default()
                .with_path(path)
                .with_to(to)
                .with_replace(source.below(2) == 0),
        ),
        5 => Request::Remove(
            RemoveRequest::default()
                .with_path(path)
                .with_kind(directory::Kind::arbitrary(source, SINCE)),
        ),
        6 => Request::About(AboutRequest::default().with_path(path)),
        _ => Request::arbitrary(source, SINCE),
    }
}

fn file_request<'a>(source: &mut Source<'a>) -> open_file::Request<'a> {
    let offset = source.below(9000) as u64;
    let (region, at) = (source.below(3) as u32, source.below(5000) as u64);
    let length = source.below(9000) as u32;
    match source.below(8) {
        6 => open_file::Request::Aside(AsideRequest::default()),
        7 => open_file::Request::Place(PlaceRequest::default()),
        0 => open_file::Request::LendMemory(
            LendMemoryRequest::default().with_memory(Handle::new(source.below(20_000) as u64)),
        ),
        1 => open_file::Request::ReadInto(
            ReadIntoRequest::default()
                .with_offset(offset)
                .with_region(region)
                .with_at(at)
                .with_most(length),
        ),
        2 => open_file::Request::WriteFrom(
            WriteFromRequest::default()
                .with_offset((source.below(2) == 0).then_some(offset))
                .with_region(region)
                .with_at(at)
                .with_length(length),
        ),
        3 => open_file::Request::Write(
            WriteRequest::default()
                .with_offset(Some(offset))
                .with_data(Bytes(source.bytes(open_file::MAX_DATA))),
        ),
        _ => open_file::Request::arbitrary(source, open_file::SINCE),
    }
}

/// Asks what a program may of the file of `on`; the end of a channel it got.
fn ask_file(
    service: &mut Service<'_, &mut Memory, Ends>,
    on: u64,
    request: &open_file::Request<'_>,
) -> Option<u64> {
    let ask = |service: &mut Service<'_, &mut Memory, Ends>,
               request: &open_file::Request<'_>,
               bytes: &mut [u8]| {
        let header = Header {
            kind: Sort::Request,
            protocol: open_file::PROTOCOL,
            method: request.method(),
            transaction: 1,
        };
        let mut handles = [0; MAX_HANDLES];
        let answered = service.answer_file(
            (on, &header),
            request,
            (open_file::SINCE, bytes, &mut handles),
        );
        let (len, count) = answered.expect("every answer fits");
        let (header, _) = Header::decode(bytes).expect("the answer has a header");
        let is_done = header.kind == Sort::Response;
        (is_done, len, handles[..count].first().copied())
    };
    let file = service.channels.file(on).expect("it is a file");
    let rights = file.rights;
    let mut bytes = [0; MAX_MESSAGE];
    let (is_done, _, given) = ask(service, request, &mut bytes);
    if let (open_file::Request::Write(write), true) = (request, is_done)
        && let Some(offset) = write.offset
    {
        assert!(rights.contains(open_file::Rights::WRITE));
        let read = ReadRequest::default()
            .with_offset(offset)
            .with_most(write.data.0.len() as u32);
        let (is_done, len, _) = ask(service, &open_file::Request::Read(read), &mut bytes);
        assert_eq!(is_done, rights.contains(open_file::Rights::READ));
        assert!(!is_done || bytes[..len].ends_with(write.data.0));
    }
    if let (open_file::Request::Place(_), true) = (request, is_done) {
        assert!(matches!(file.aside, Some(Aside::For(_))));
        assert!(service.files.open(file.owner).is_err());
    }
    let kept = given? - 1;
    let lent = service.channels.file(kept).expect("a file gives files");
    assert!(rights.contains(lent.rights));
    Some(kept)
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let mut memory = Memory::new(BLOCKS);
    let new = New {
        name_key: [6; 16],
        epoch: 0,
        header_generation: 1,
        created: 0,
    };
    let volume = Volume::create(&mut memory, keys(), IDENTITY, &new).expect("a volume is made");
    let mut files = Files::mount(volume).expect("a new volume mounts");
    let beside = files.create_with("/beside", BESIDE, 0).expect("it is made");
    let owner = files
        .create("/home", Kind::Directory, 0)
        .expect("so is this");
    let mut channels = Channels::default();
    let home = Directory {
        channel: HOME,
        owner,
        rights: Rights::ALL,
        is_users: false,
    };
    channels.lend(home, MOST);
    let mut ends = Ends(HOME);
    let mut open = vec![HOME];
    while !source.is_empty() {
        let on = source.below(open.len());
        let mut service = Service {
            files: &mut files,
            channels: &mut channels,
            pairs: &mut ends,
            now: 1,
        };
        if source.below(8) == 0 && on > 0 {
            service.close(open.swap_remove(on));
            continue;
        }
        let on = open[on];
        if service.channels.file(on).is_some() {
            open.extend(ask_file(&mut service, on, &file_request(&mut source)));
            continue;
        }
        let request = request(&mut source);
        let before = service.channels.directory(on);
        let header = Header {
            kind: Sort::Request,
            protocol: directory::PROTOCOL,
            method: request.method(),
            transaction: 1,
        };
        let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; MAX_HANDLES]);
        let answered = service.answer(
            (on, &header),
            &request,
            (directory::SINCE, &mut bytes, &mut handles),
        );
        let (len, count) = answered.expect("every answer fits");
        let (header, _) = Header::decode(&bytes[..len]).expect("the answer has a header");
        assert!(count == 0 || header.kind == Sort::Response);
        channels.tell(|due| {
            assert!(open.contains(&due));
            source.below(2) == 0
        });
        for given in &handles[..count] {
            let kept = given - 1;
            let from = before.expect("only a directory gives channels");
            if let Some(entered) = channels.directory(kept) {
                assert!(from.rights.contains(entered.rights));
            }
            open.push(kept);
        }
        assert!(open.len() <= MOST as usize + 1);
    }
    for on in open {
        let _ = channels.close(on);
    }
    assert!(!channels.has_room(HOME, None));
    drop(files);
    let volume = Volume::mount(&mut memory, keys(), IDENTITY).expect("the volume mounts again");
    let mut files = Files::mount(volume).expect("its files too");
    let mut content = [0; 64];
    assert_eq!(files.read(beside, 0, &mut content), Ok(BESIDE.len()));
    assert_eq!(&content[..BESIDE.len()], BESIDE);
    let names = files.list(ROOT, 0, 9).expect("the root lists");
    assert_eq!(names.len(), 2);
});
