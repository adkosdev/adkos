//! What a program may do through a channel to a directory, and what it is
//! refused. A volume takes many minutes under Miri.
#![cfg(not(miri))]
#![expect(clippy::arithmetic_side_effects, reason = "small numbers of a test")]

extern crate std;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::format;
use std::rc::Rc;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::files::{Files, ROOT};
use adkos_fs::v7::inode::{FILE_KEY, Kind as Made};
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::{Device, Error};
use adkos_fs::v7::{Block, Refused};
use adkos_protocols::directory::{
    self, About, AboutRequest, AboutResponse, ChangesRequest, ChangesResponse, EnterRequest,
    EnterResponse, Failure, How, Kind, ListRequest, ListResponse, MAX_ENTRIES, MakeRequest,
    MakeResponse, MoveToRequest, MoveToResponse, OpenRequest, OpenResponse, RemoveRequest,
    RemoveResponse, Request, Rights, SyncRequest, SyncResponse, WatchRequest, WatchResponse,
};
use adkos_wire::{Header, MAX_HANDLES, MAX_MESSAGE, Text, Wire, reply};

use crate::channels::{Channels, Directory, MAX_CHANGED, MAX_CHANNELS, MAX_FROM_ONE, MAX_OF_USERS};
use crate::directory::{self as service, Pairs, Service};
use crate::open_file::Memories;
use crate::tests::{files_on, mounted, new_files};

pub(crate) const HOME: u64 = 1;
pub(crate) const NOW: u64 = 77;
const NONE: How = How(0);
const READ: Rights = Rights::READ;
const WRITE: Rights = Rights::WRITE;
const ARRANGE: Rights = Rights::ARRANGE;

/// Channels by number: the end kept is even and the one given is the next.
#[derive(Default)]
pub(crate) struct Ends {
    pub made: u64,
    pub closed: Vec<u64>,
    pub is_out: bool,
    /// The memory lent, by its handle.
    pub lent: BTreeMap<u64, Vec<u8>>,
}

impl Pairs for Ends {
    fn pair(&mut self) -> Option<[u64; 2]> {
        self.made += 2;
        (!self.is_out).then_some([self.made, self.made + 1])
    }

    fn close(&mut self, end: u64) {
        self.closed.push(end);
    }
}

impl Memories for Ends {
    fn size(&mut self, memory: u64) -> Option<u64> {
        self.lent.get(&memory).map(|lent| lent.len() as u64)
    }

    fn read(&mut self, memory: u64, at: u64, bytes: &mut [u8]) -> bool {
        let at = usize::try_from(at).unwrap();
        bytes.copy_from_slice(&self.lent[&memory][at..at + bytes.len()]);
        true
    }

    /// Memory of an odd length takes nothing, as if it was cut meanwhile.
    fn write(&mut self, memory: u64, at: u64, bytes: &[u8]) -> bool {
        let at = usize::try_from(at).unwrap();
        let lent = self.lent.get_mut(&memory).unwrap();
        let is_writable = lent.len().is_multiple_of(2);
        if is_writable {
            lent[at..at + bytes.len()].copy_from_slice(bytes);
        }
        is_writable
    }

    fn end(&mut self, memory: u64) {
        self.lent.remove(&memory);
    }
}

/// A disk that counts the blocks read from it, and no longer flushes once it is
/// told so.
pub(crate) struct Flushing<'d> {
    disk: &'d mut Memory,
    fails: Rc<Cell<bool>>,
    pub read: usize,
    /// Whether nothing more can be read from it.
    pub is_unreadable: bool,
}

impl Device for Flushing<'_> {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        self.read += blocks.len();
        !self.is_unreadable && self.disk.read(first, blocks)
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        self.disk.write(first, blocks)
    }

    fn flush(&mut self) -> bool {
        !self.fails.get()
    }

    fn discard(&mut self, first: u64, len: u64) {
        self.disk.discard(first, len);
    }
}

pub(crate) struct Served<'d> {
    pub files: Files<Flushing<'d>>,
    /// Whether the disk fails to flush.
    pub fails: Rc<Cell<bool>>,
    pub channels: Channels,
    pub ends: Ends,
    pub bytes: [u8; MAX_MESSAGE],
    pub handles: [u64; MAX_HANDLES],
}

impl<'d> Served<'d> {
    /// A volume whose directory `home` is lent as [`HOME`], beside a file and
    /// the tree of the users service.
    pub fn new(disk: &'d mut Memory) -> Self {
        let (len, fails) = (disk.len, Rc::new(Cell::new(false)));
        let disk = Flushing {
            disk,
            fails: Rc::clone(&fails),
            read: 0,
            is_unreadable: false,
        };
        let mut files = files_on(disk, len);
        files.create("/users", Made::Directory, 0).unwrap();
        files.create_with("/beside", b"not lent", 0).unwrap();
        let owner = files.create("/home", Made::Directory, 0).unwrap();
        let mut served = Self {
            files,
            fails,
            channels: Channels::default(),
            ends: Ends {
                made: 100,
                ..Ends::default()
            },
            bytes: [0; MAX_MESSAGE],
            handles: [0; MAX_HANDLES],
        };
        served.lend(HOME, owner, 256);
        served
    }

    fn lend(&mut self, channel: u64, owner: Owner, most: usize) {
        self.lend_to((channel, false), owner, most);
    }

    fn lend_to(&mut self, (channel, is_users): (u64, bool), owner: Owner, most: usize) {
        let rights = Rights::ALL;
        let directory = Directory {
            channel,
            owner,
            rights,
            is_users,
        };
        let most = u32::try_from(most).unwrap();
        self.channels.lend(directory, most);
    }

    /// The clients that are told that something changed.
    pub fn due(&mut self) -> Vec<u64> {
        let mut due = Vec::new();
        assert!(self.channels.tell(|channel| {
            due.push(channel);
            true
        }));
        due
    }

    fn ask<'a, T: Wire<'a>>(&'a mut self, on: u64, request: &Request<'_>) -> Result<T, u32> {
        let header = Header {
            kind: adkos_wire::Kind::Request,
            protocol: directory::PROTOCOL,
            method: request.method(),
            transaction: 9,
        };
        let mut service = Service {
            files: &mut self.files,
            channels: &mut self.channels,
            pairs: &mut self.ends,
            now: NOW,
        };
        let answer = (directory::SINCE, &mut self.bytes[..], &mut self.handles[..]);
        let (len, count) = service.answer((on, &header), request, answer).unwrap();
        let (head, body) = Header::decode(&self.bytes[..len]).unwrap();
        assert_eq!((head.method, head.transaction), (request.method(), 9));
        reply(&head, body, &self.handles[..count], directory::SINCE).unwrap()
    }

    pub fn open(&mut self, on: u64, path: &str, how: How, rights: Rights) -> Result<u64, Failure> {
        let open = OpenRequest::default()
            .with_path(Text(path))
            .with_how(how)
            .with_rights(rights);
        let answer: Result<OpenResponse, _> = self.ask(on, &Request::Open(open));
        answer.map(|open| open.file.raw() - 1).map_err(failure)
    }

    pub fn enter(
        &mut self,
        on: u64,
        path: &str,
        rights: Rights,
        most: Option<u32>,
    ) -> Result<u64, Failure> {
        let enter = EnterRequest::default()
            .with_path(Text(path))
            .with_rights(rights)
            .with_most(most);
        let answer: Result<EnterResponse, _> = self.ask(on, &Request::Enter(enter));
        answer
            .map(|entered| entered.directory.raw() - 1)
            .map_err(failure)
    }

    pub fn about(&mut self, on: u64, path: &str) -> Result<AboutResponse, Failure> {
        let about = AboutRequest::default().with_path(Text(path));
        self.ask(on, &Request::About(about)).map_err(failure)
    }

    /// The names that follow `after`, with what is told of each, and whether
    /// more do.
    fn list(&mut self, on: u64, after: &str) -> Result<(Vec<(String, About)>, bool), Failure> {
        let list = Request::List(ListRequest::default().with_after(Text(after)));
        let answer: ListResponse<'_> = self.ask(on, &list).map_err(failure)?;
        let entries = answer.entries.as_slice().iter();
        let entries = entries.map(|entry| (entry.name.0.to_string(), entry.about));
        Ok((entries.collect(), answer.more))
    }

    /// Every name of a directory, asked for until no more follow.
    fn names(&mut self, on: u64) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        loop {
            let after = names.last().cloned().unwrap_or_default();
            let (told, more) = self.list(on, &after).unwrap();
            assert!(told.len() <= MAX_ENTRIES && (!more || !told.is_empty()));
            names.extend(told.into_iter().map(|(name, _)| name));
            if !more {
                return names;
            }
        }
    }

    pub fn make(&mut self, on: u64, path: &str) -> Result<(), Failure> {
        let make = MakeRequest::default().with_path(Text(path));
        let answer: Result<MakeResponse, _> = self.ask(on, &Request::Make(make));
        answer.map(drop).map_err(failure)
    }

    pub fn remove(&mut self, on: u64, path: &str, kind: Kind) -> Result<(), Failure> {
        let remove = RemoveRequest::default()
            .with_path(Text(path))
            .with_kind(kind);
        let answer: Result<RemoveResponse, _> = self.ask(on, &Request::Remove(remove));
        answer.map(drop).map_err(failure)
    }

    pub fn move_to(&mut self, on: u64, path: &str, to: &str, replace: bool) -> Result<(), Failure> {
        let moved = MoveToRequest::default()
            .with_path(Text(path))
            .with_to(Text(to))
            .with_replace(replace);
        let answer: Result<MoveToResponse, _> = self.ask(on, &Request::MoveTo(moved));
        answer.map(drop).map_err(failure)
    }

    pub fn watch(&mut self, on: u64, watch: bool) -> Result<(), Failure> {
        let watch = WatchRequest::default().with_on(watch);
        let answer: Result<WatchResponse, _> = self.ask(on, &Request::Watch(watch));
        answer.map(drop).map_err(failure)
    }

    pub fn changes(&mut self, on: u64) -> Result<(Vec<String>, bool, bool), Failure> {
        let changes = Request::Changes(ChangesRequest::default());
        let answer: ChangesResponse<'_> = self.ask(on, &changes).map_err(failure)?;
        let names = answer.names.as_slice().iter();
        let names = names.map(|name| name.name.0.to_string()).collect();
        Ok((names, answer.more, answer.lost))
    }

    /// Makes the file `path` with `data`, as if it was written through a channel.
    pub fn put(&mut self, path: &str, data: &[u8]) {
        let made = self.open(HOME, path, How::MAKE, WRITE).unwrap();
        self.channels.close(made);
        let (file, _) = self.files.lookup(&format!("/home/{path}")).unwrap();
        self.files.write(file, 0, data, NOW).unwrap();
    }
}

fn failure(code: u32) -> Failure {
    Failure::from_value(code).unwrap()
}

fn names(names: &[&str]) -> (Vec<String>, bool, bool) {
    let names = names.iter().map(ToString::to_string).collect();
    (names, false, false)
}

#[test]
fn a_path_goes_down_from_what_was_lent_and_nowhere_else() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.make(HOME, "a").unwrap();
    served.put("a/b", b"12345");
    let about = served.about(HOME, "a/b").unwrap();
    assert_eq!((about.about.kind, about.about.size), (Kind::File, 5));
    assert_eq!(about.about.modified, NOW);
    assert_eq!(about.rights, READ.union(WRITE));
    let here = served.about(HOME, "").unwrap();
    assert_eq!((here.about.kind, here.about.size), (Kind::Directory, 0));
    assert_eq!(here.rights, Rights::ALL);
    let bad = [
        "/a",
        "a/",
        "a//b",
        ".",
        "..",
        "a/..",
        "../beside",
        "a/../a",
        "./a",
        "a/./b",
        "/",
    ];
    for path in bad {
        let no = Err(Failure::BadName);
        assert_eq!(served.about(HOME, path).map(drop), no, "{path}");
        assert_eq!(served.open(HOME, path, NONE, READ).map(drop), no, "{path}");
        assert_eq!(served.enter(HOME, path, READ, None).map(drop), no, "{path}");
        assert_eq!(served.make(HOME, path), no, "{path}");
        assert_eq!(served.remove(HOME, path, Kind::File), no, "{path}");
        assert_eq!(served.move_to(HOME, path, "c", false), no, "{path}");
        assert_eq!(served.move_to(HOME, "a/b", path, true), no, "{path}");
    }
    for ask in [Served::make, |served: &mut Served<'_>, on, path: &str| {
        served.open(on, path, How::MAKE, READ).map(drop)
    }] {
        assert_eq!(ask(&mut served, HOME, ""), Err(Failure::BadName));
        assert_eq!(ask(&mut served, HOME, " c"), Err(Failure::BadName));
        assert_eq!(ask(&mut served, HOME, "e\u{301}"), Err(Failure::BadName));
        assert_eq!(ask(&mut served, HOME, "no/c"), Err(Failure::NotFound));
        assert_eq!(ask(&mut served, HOME, "a/b/c"), Err(Failure::NotDirectory));
    }
    assert_eq!(
        served.about(HOME, "beside").map(drop),
        Err(Failure::NotFound)
    );
}

#[test]
fn a_new_name_is_only_taken_in_normalization_form_c() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let old = "u\u{308}";
    let path = format!("/home/{old}");
    served.files.create(&path, Made::Directory, 0).unwrap();
    for name in ["\u{e9}", "\u{d55c}", "\u{915}\u{301}\u{1f600}", "K"] {
        served.put(&format!("{old}/{name}"), b"1");
    }
    served.put("x", b"1");
    let no = Err(Failure::BadName);
    for bad in ["e\u{301}", "\u{1112}\u{1161}", "\u{212a}", "\u{958}"] {
        assert_eq!(served.make(HOME, bad), no, "{bad:?}");
        assert_eq!(served.move_to(HOME, "x", bad, true), no, "{bad:?}");
        let opened = served.open(HOME, bad, How::MAKE, WRITE);
        assert_eq!(opened.map(drop), no, "{bad:?}");
    }
    served.make(HOME, "d").unwrap();
    let kept = format!("d/{old}");
    assert_eq!(served.move_to(HOME, old, &kept, false), Ok(()));
    assert_eq!(served.move_to(HOME, &kept, "a\u{308}", false), no);
    assert_eq!(served.move_to(HOME, &kept, "\u{fc}", false), Ok(()));
}

#[test]
fn no_new_name_starts_or_ends_with_white_space() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.make(HOME, "docs").unwrap();
    served.put("docs/x y", b"1");
    let no = Err(Failure::BadName);
    for bad in ["docs/ x", "docs/x ", "docs/\u{3000}x", "docs/x\n", " "] {
        assert_eq!(served.make(HOME, bad), no, "{bad:?}");
        assert_eq!(served.move_to(HOME, "docs/x y", bad, true), no, "{bad:?}");
        let opened = served.open(HOME, bad, How::MAKE, WRITE);
        assert_eq!(opened.map(drop), no, "{bad:?}");
    }
}

#[test]
fn nobody_reaches_the_tree_of_the_users_service() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.lend(2, ROOT, 256);
    let no = Err(Failure::Refused);
    for path in ["users", "users/ana"] {
        assert_eq!(served.about(2, path).map(drop), no);
        assert_eq!(served.enter(2, path, READ, None).map(drop), no);
        assert_eq!(served.open(2, path, How::MAKE, READ).map(drop), no);
        assert_eq!(served.remove(2, path, Kind::Directory), no);
        assert_eq!(served.move_to(2, path, "mine", true), no);
        assert_eq!(served.move_to(2, "beside", path, true), no);
    }
    assert_eq!(served.make(2, "users/ana"), no);
    assert_eq!(served.make(2, "users"), no);
    assert_eq!(served.make(HOME, "users"), Ok(()));
    assert_eq!(served.make(2, "home/users/ana"), Ok(()));

    let (home, _) = served.files.lookup("/home").unwrap();
    let next = served.files.next_owner().unwrap();
    let mut key = [0; FILE_KEY];
    (key[0], key[1]) = (2, 1);
    let locked = (home, &b"locked"[..]);
    let made = served
        .files
        .create_with_key(locked, Made::File, (next, key), 0);
    made.unwrap();
    assert_eq!(served.about(HOME, "locked").map(drop), no);
    assert_eq!(served.open(HOME, "locked", NONE, READ).map(drop), no);
}

#[test]
fn a_name_outside_the_channel_answers_alike_whether_it_is_there_or_not() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.lend(2, ROOT, 256);
    served
        .files
        .create("/users/ana", Made::Directory, 0)
        .unwrap();
    for (on, there, none) in [
        (HOME, "../beside", "../nothing"),
        (HOME, "/beside", "/nothing"),
        (2, "users/ana", "users/eva"),
        (2, "users/ana/key", "users/eva/key"),
    ] {
        let answers = [there, none].map(|path| {
            (
                served.about(on, path).map(drop),
                served.open(on, path, NONE, READ).map(drop),
                served.enter(on, path, READ, None).map(drop),
                served.remove(on, path, Kind::File),
                served.make(on, path),
            )
        });
        assert_eq!(answers[0], answers[1], "{there}");
        assert!(answers[0].0.is_err(), "{there}");
    }
}

#[test]
fn the_users_service_reaches_its_tree_and_nothing_beside_it() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.lend_to((2, true), ROOT, 256);
    let no = Err(Failure::Refused);
    for path in ["home", "home/a", "new"] {
        assert_eq!(served.about(2, path).map(drop), no);
        assert_eq!(served.enter(2, path, READ, None).map(drop), no);
        assert_eq!(served.open(2, path, How::MAKE, READ).map(drop), no);
        assert_eq!(served.make(2, path), no);
        assert_eq!(served.remove(2, path, Kind::Directory), no);
    }
    assert_eq!(served.list(2, "").map(drop), no);
    assert_eq!(served.watch(2, true), no);
    let same = served.enter(2, "", READ, None).unwrap();
    assert_eq!(served.about(same, "home").map(drop), no);
    assert_eq!(served.list(same, "").map(drop), no);

    assert_eq!(served.make(2, "users"), Err(Failure::Exists));
    served.make(2, "users/ana").unwrap();
    assert_eq!(served.move_to(2, "users/ana", "ana", false), no);
    assert_eq!(served.move_to(2, "home", "users/home", false), no);
    let below = served.enter(2, "users", READ, None).unwrap();
    assert_eq!(served.names(below), ["ana"]);
    assert!(served.about(below, "ana").is_ok());

    let (ana, _) = served.files.lookup("/users/ana").unwrap();
    let next = served.files.next_owner().unwrap();
    let mut key = [0; FILE_KEY];
    (key[0], key[1]) = (2, 1);
    let locked = (ana, &b"key"[..]);
    let made = served
        .files
        .create_with_key(locked, Made::File, (next, key), 0);
    made.unwrap();
    let read = served.open(2, "users/ana/key", NONE, READ);
    assert_eq!(read.map(drop), no);
    assert_eq!(served.remove(2, "users/ana/key", Kind::File), Ok(()));
}

#[test]
fn programs_that_take_every_channel_leave_max_of_users_for_the_users_service() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.channels = Channels::of_volume(1, 2);
    let full = Err(Failure::Full);
    for (channel, path, most) in [
        (1, "home", MAX_CHANNELS - MAX_OF_USERS),
        (2, "users", MAX_OF_USERS),
    ] {
        for _ in 0..most {
            served.enter(channel, path, READ, None).unwrap();
        }
        for _ in 0..MAX_CHANNELS * 10 {
            assert_eq!(served.enter(channel, path, READ, None), full);
        }
        for most in [0, 1, u32::MAX] {
            assert_eq!(served.enter(channel, path, READ, Some(most)), full);
        }
    }
}

#[test]
fn nothing_is_done_without_its_right() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.put("a", b"1");
    let no = Err(Failure::Refused);
    let all = [READ, WRITE, ARRANGE];
    for has in 0..8 {
        let has = Rights(has);
        let on = served.enter(HOME, "", has, Some(20)).unwrap();
        for asked in all {
            let entered = served.enter(on, "", asked, None);
            assert_eq!(entered.is_ok(), has.contains(asked));
            assert!(entered.is_ok() || entered.map(drop) == no);
        }
        for asked in [READ, WRITE, READ.union(WRITE)] {
            let opened = served.open(on, "a", NONE, asked);
            assert_eq!(opened.is_ok(), has.contains(asked));
            assert!(opened.is_ok() || opened.map(drop) == no);
        }
        let reads = if has.contains(READ) { Ok(()) } else { no };
        assert_eq!(served.about(on, "a").map(drop), reads);
        assert_eq!(served.list(on, "").map(drop), reads);
        assert_eq!(served.watch(on, true), reads);
        assert_eq!(served.changes(on).map(drop), reads);
        let arranges = if has.contains(ARRANGE) { Ok(()) } else { no };
        assert_eq!(served.make(on, "d"), arranges);
        assert_eq!(served.move_to(on, "d", "e", false), arranges);
        assert_eq!(served.remove(on, "e", Kind::Directory), arranges);
        let made = served.make(on, "new");
        assert_eq!(made, arranges);
        let removed = served.remove(HOME, "new", Kind::Directory);
        let none = served.open(on, "a", NONE, Rights(0));
        assert_eq!(none.map(drop), Err(Failure::BadValue));
        assert_eq!(removed.is_ok(), arranges.is_ok());
        let sync = Request::Sync(SyncRequest::default());
        assert!(served.ask::<SyncResponse>(on, &sync).is_ok());
    }
}

#[test]
fn a_file_opens_as_it_was_asked_to() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let fresh = How::MAKE.union(How::FRESH);
    let mut open = |path: &str, how, rights| served.open(HOME, path, how, rights).map(drop);
    assert_eq!(open("a", NONE, READ), Err(Failure::NotFound));
    assert_eq!(open("a", How::FRESH, READ), Err(Failure::BadValue));
    assert_eq!(open("a", How::MAKE, ARRANGE), Err(Failure::BadValue));
    assert_eq!(open("a", fresh, READ), Ok(()));
    assert_eq!(open("a", fresh, READ), Err(Failure::Exists));
    assert_eq!(open("a", How::MAKE, READ), Ok(()));
    assert_eq!(open("a", How::EMPTY, READ), Err(Failure::Refused));
    assert_eq!(open("a", How::ALONE, READ), Err(Failure::Refused));
    assert_eq!(served.make(HOME, "d"), Ok(()));
    let mut open = |path: &str, how, rights| served.open(HOME, path, how, rights).map(drop);
    assert_eq!(open("d", NONE, READ), Err(Failure::IsDirectory));
    assert_eq!(open("d", How::MAKE, READ), Err(Failure::IsDirectory));
    assert_eq!(open("d", fresh, READ), Err(Failure::Exists));
    served.put("a", b"12345");
    served.open(HOME, "a", NONE, WRITE).unwrap();
    assert_eq!(served.about(HOME, "a").unwrap().about.size, 5);
    served.open(HOME, "a", How::EMPTY, WRITE).unwrap();
    assert_eq!(served.about(HOME, "a").unwrap().about.size, 0);
    let enter = served.enter(HOME, "a", READ, None);
    assert_eq!(enter, Err(Failure::NotDirectory));
}

#[test]
fn a_file_open_alone_is_opened_by_nobody_else() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.put("a", b"12345");
    let alone = How::ALONE.union(How::EMPTY);
    let shared = served.open(HOME, "a", NONE, READ).unwrap();
    let busy = Err(Failure::Busy);
    assert_eq!(served.open(HOME, "a", alone, WRITE), busy);
    assert_eq!(served.about(HOME, "a").unwrap().about.size, 5);
    served.channels.close(shared);
    let held = served.open(HOME, "a", How::ALONE, WRITE).unwrap();
    assert_eq!(served.open(HOME, "a", NONE, READ), busy);
    assert_eq!(served.open(HOME, "a", How::EMPTY, WRITE), busy);
    served.put("b", b"");
    served.move_to(HOME, "a", "c", false).unwrap();
    assert_eq!(served.open(HOME, "c", NONE, READ), busy);
    served.remove(HOME, "c", Kind::File).unwrap();
    assert!(served.open(HOME, "c", How::MAKE, READ).is_ok());
    served.channels.close(held);
}

#[test]
fn a_removal_takes_only_the_kind_that_was_asked_for() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.make(HOME, "d").unwrap();
    served.put("d/a", b"1");
    let mut remove = |path: &str, kind| served.remove(HOME, path, kind);
    assert_eq!(remove("d", Kind::File), Err(Failure::IsDirectory));
    assert_eq!(remove("d/a", Kind::Directory), Err(Failure::NotDirectory));
    assert_eq!(remove("d", Kind::Directory), Err(Failure::NotEmpty));
    assert_eq!(remove("d/a", Kind::File), Ok(()));
    assert_eq!(remove("d/a", Kind::File), Err(Failure::NotFound));
    assert_eq!(remove("d", Kind::Directory), Ok(()));
}

/// A disk with one read that goes wrong, after some that do not.
struct Failing<'d> {
    disk: &'d mut Memory,
    left: &'d Cell<Option<u32>>,
    /// Whether that read gives other bytes instead of an error.
    is_damage: bool,
}

impl Device for Failing<'_> {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        let read = self.disk.read(first, blocks);
        let left = self.left.get();
        self.left.set(left.and_then(|left| left.checked_sub(1)));
        if left != Some(0) {
            return read;
        }
        blocks.as_flattened_mut().fill(9);
        self.is_damage
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        self.disk.write(first, blocks)
    }

    fn flush(&mut self) -> bool {
        true
    }

    fn discard(&mut self, first: u64, len: u64) {
        self.disk.discard(first, len);
    }
}

/// Asks to remove the directory `d` as a file while the read `at` goes wrong,
/// if there are as many, and gives whether it was and whether it is gone.
fn removed_while(at: u32, is_damage: bool) -> (bool, bool) {
    let (mut disk, left) = (Memory::new(2048), Cell::new(None));
    let mut files = new_files(&mut disk);
    files.create("/d", Made::Directory, 0).unwrap();
    for other in 0..600 {
        let name = format!("/{other}");
        files.create(&name, Made::Directory, 0).unwrap();
    }
    drop(files);
    let failing = Failing {
        disk: &mut disk,
        left: &left,
        is_damage,
    };
    let mut files = mounted(failing, 2048);
    let mut channels = Channels::default();
    let whole = Directory {
        channel: HOME,
        owner: ROOT,
        rights: Rights::ALL,
        is_users: false,
    };
    channels.lend(whole, 1);
    let remove = RemoveRequest::default().with_path(Text("d"));
    let request = Request::Remove(remove.with_kind(Kind::File));
    let header = Header {
        kind: adkos_wire::Kind::Request,
        protocol: directory::PROTOCOL,
        method: request.method(),
        transaction: 9,
    };
    left.set(Some(at));
    let mut service = Service {
        files: &mut files,
        channels: &mut channels,
        pairs: &mut Ends::default(),
        now: NOW,
    };
    let mut bytes = [0; MAX_MESSAGE];
    let answer = (directory::SINCE, &mut bytes[..], &mut [0; MAX_HANDLES][..]);
    service.answer((HOME, &header), &request, answer).unwrap();
    let is_reached = left.replace(None).is_none();
    (is_reached, files.lookup("/d").is_err())
}

#[test]
fn only_what_is_damaged_goes_whichever_kind_was_asked_for() {
    for (is_damage, is_ever_gone) in [(false, false), (true, true)] {
        let tried = (0..).map(|at| removed_while(at, is_damage));
        let reached: Vec<_> = tried.take_while(|(is_reached, _)| *is_reached).collect();
        assert!(!reached.is_empty());
        assert_eq!(reached.iter().any(|(_, is_gone)| *is_gone), is_ever_gone);
    }
}

#[test]
fn a_list_tells_each_name_once_whatever_changes_meanwhile() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    assert_eq!(served.list(HOME, ""), Ok((Vec::new(), false)));
    served.make(HOME, "d").unwrap();
    served.put("f", b"123");
    let (told, more) = served.list(HOME, "").unwrap();
    assert!(!more);
    for (name, about) in told {
        assert_eq!(served.about(HOME, &name).unwrap().about, about);
    }
    for count in 2..=2 * MAX_ENTRIES + 1 {
        let mut names = served.names(HOME);
        assert_eq!(names.len(), count);
        names.sort();
        names.dedup();
        assert_eq!(names.len(), count);
        assert_eq!(served.list(HOME, "").unwrap().1, count > MAX_ENTRIES);
        served.make(HOME, &format!("n{count}")).unwrap();
    }

    let (first, more) = served.list(HOME, "").unwrap();
    assert!(more && first.len() == MAX_ENTRIES);
    let last = &first.last().unwrap().0;
    let rest = served.list(HOME, last).unwrap();
    served.remove(HOME, last, Kind::Directory).unwrap();
    assert_eq!(served.list(HOME, last), Ok(rest));
}

#[test]
fn a_list_of_the_whole_volume_leaves_the_tree_of_the_users_service_out() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.lend(2, ROOT, 256);
    for count in 2..=MAX_ENTRIES + 3 {
        let names = served.names(2);
        assert_eq!(names.len(), count);
        assert!(!names.iter().any(|name| name == "users"));
        served.make(2, &format!("n{count}")).unwrap();
    }
    served.make(HOME, "users").unwrap();
    assert_eq!(served.names(HOME), ["users"]);
}

#[test]
fn a_list_goes_on_past_a_page_that_the_tree_of_the_users_service_is_in() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.lend(2, ROOT, 256);
    let mut made = 0;
    for count in 0.. {
        let name = format!("n{count}");
        served.make(2, &name).unwrap();
        let after = served.files.list_after(ROOT, b"users", 99).unwrap();
        if !after.iter().any(|entry| entry.name == name.as_bytes()) {
            served.remove(2, &name, Kind::Directory).unwrap();
        } else if made == MAX_ENTRIES {
            break;
        } else {
            made += 1;
        }
    }
    let all = served.files.list_after(ROOT, b"", 99).unwrap();
    assert_eq!(served.names(2).len(), all.len() - 1);
}

#[test]
fn a_move_replaces_only_a_file_and_only_if_asked() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    for directory in ["d", "e"] {
        served.make(HOME, directory).unwrap();
    }
    served.put("a", b"1");
    served.put("b", b"22");
    let mut moved = |from: &str, to: &str, replace| served.move_to(HOME, from, to, replace);
    let exists = Err(Failure::Exists);
    assert_eq!(moved("a", "b", false), exists);
    assert_eq!(moved("a", "a", false), Ok(()));
    assert_eq!(moved("no", "no", true), Err(Failure::NotFound));
    for (from, to) in [("a", "d"), ("d", "a"), ("d", "e")] {
        assert_eq!(moved(from, to, true), exists);
    }
    assert_eq!(moved("d", "d/x", true), Err(Failure::BadName));
    assert_eq!(moved("a", " a", true), Err(Failure::BadName));
    assert_eq!(moved("a", "b", true), Ok(()));
    assert_eq!(moved("b", "d/b", false), Ok(()));
    assert_eq!(moved("d", "f", false), Ok(()));
    assert_eq!(moved("f", "e/g", false), Ok(()));
    assert_eq!(moved("e", "e/g/h", false), Err(Failure::BadName));
    assert_eq!(moved("no/a", "a", false), Err(Failure::NotFound));
    assert_eq!(served.about(HOME, "e/g/b").unwrap().about.size, 1);
    assert_eq!(served.names(HOME), ["e"]);
}

#[test]
fn a_channel_follows_its_directory_until_that_is_removed() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.make(HOME, "d").unwrap();
    let inside = served.enter(HOME, "d", Rights::ALL, None).unwrap();
    served.move_to(HOME, "d", "e", false).unwrap();
    served.make(inside, "x").unwrap();
    assert!(served.about(HOME, "e/x").is_ok());
    served.remove(inside, "x", Kind::Directory).unwrap();
    served.watch(inside, true).unwrap();
    served.remove(HOME, "e", Kind::Directory).unwrap();
    assert_eq!(served.due(), [inside]);
    served.make(HOME, "e").unwrap();
    let gone = Err(Failure::Gone);
    assert_eq!(served.about(inside, "").map(drop), gone);
    assert_eq!(served.make(inside, "x"), gone);
    assert_eq!(served.changes(inside).map(drop), gone);
    assert_eq!(served.about(9999, "").map(drop), gone);
}

#[test]
fn a_watch_tells_what_changed_there_and_not_below() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.make(HOME, "d").unwrap();
    served.open(HOME, "other", How::MAKE, WRITE).unwrap();
    served.watch(HOME, true).unwrap();
    assert!(served.due().is_empty());
    served.make(HOME, "d/below").unwrap();
    assert_eq!(served.changes(HOME), Ok(names(&[])));
    let file = served.open(HOME, "a", How::MAKE, WRITE).unwrap();
    assert_eq!(served.due(), [HOME]);
    served.open(HOME, "a", How::MAKE, WRITE).unwrap();
    assert_eq!(served.make(HOME, "a"), Err(Failure::Exists));
    served.make(HOME, "b").unwrap();
    served.open(HOME, "a", How::EMPTY, WRITE).unwrap();
    assert!(served.due().is_empty());
    assert_eq!(served.changes(HOME), Ok(names(&["a", "b"])));
    assert_eq!(served.changes(HOME), Ok(names(&[])));

    served.move_to(HOME, "a", "c", false).unwrap();
    let (owner, _) = served.files.lookup("/home/c").unwrap();
    assert_eq!(served.changes(HOME), Ok(names(&["a", "c"])));
    served.channels.written(owner);
    assert_eq!(served.due(), [HOME]);
    assert_eq!(served.changes(HOME), Ok(names(&["c"])));
    served.remove(HOME, "c", Kind::File).unwrap();
    assert_eq!(served.changes(HOME), Ok(names(&["c"])));

    served.watch(HOME, true).unwrap();
    served.make(HOME, "x").unwrap();
    served.watch(HOME, true).unwrap();
    assert_eq!(served.changes(HOME), Ok(names(&["x"])));
    served.watch(HOME, false).unwrap();
    served.make(HOME, "y").unwrap();
    assert_eq!(served.changes(HOME), Ok(names(&[])));
    assert_eq!(served.due(), vec![file; 0]);
}

#[test]
fn a_watch_keeps_max_changed_names_and_then_says_that_it_lost_them() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let (home, _) = served.files.lookup("/home").unwrap();
    served.watch(HOME, true).unwrap();
    for count in 0..MAX_CHANGED {
        served.channels.changed((home, &count.to_string()));
    }
    let mut taken = Vec::new();
    loop {
        let (names, more, lost) = served.changes(HOME).unwrap();
        assert!(names.len() == MAX_ENTRIES || !more);
        assert!(!lost);
        taken.extend(names);
        if !more {
            break;
        }
    }
    let all: Vec<_> = (0..MAX_CHANGED).map(|count| count.to_string()).collect();
    assert_eq!(taken, all);
    for many in [MAX_CHANGED + 1, MAX_CHANGED * 10, 1_000_000] {
        for count in 0..many {
            served.channels.changed((home, &count.to_string()));
        }
        assert_eq!(served.changes(HOME), Ok((vec![], false, true)));
    }
    assert_eq!(served.changes(HOME), Ok(names(&[])));
}

/// `home` lent again, now with [`MAX_CHANNELS`] to come from it.
fn few(served: &mut Served<'_>) -> u64 {
    let (home, _) = served.files.lookup("/home").unwrap();
    served.lend(2, home, MAX_CHANNELS);
    2
}

#[test]
fn at_most_max_channels_are_lent_and_each_that_closes_leaves_room() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let few = few(&mut served);
    let opened: Vec<_> = (0..MAX_CHANNELS)
        .map(|_| served.open(few, "a", How::MAKE, READ).unwrap())
        .collect();
    let full = Err(Failure::Full);
    for _ in 0..MAX_CHANNELS * 10 {
        assert_eq!(served.open(few, "b", How::MAKE, READ), full);
    }
    assert_eq!(served.enter(few, "", READ, None), full);
    assert_eq!(served.about(few, "b").map(drop), Err(Failure::NotFound));
    served.channels.close(opened[0]);
    served.channels.close(opened[0]);
    assert!(served.enter(few, "", READ, None).is_ok());
    assert_eq!(served.enter(few, "", READ, None), full);
}

#[test]
fn channels_set_apart_come_back_once_the_last_of_them_closes() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let few = few(&mut served);
    let full = Err(Failure::Full);
    let max = u32::try_from(MAX_CHANNELS).unwrap();
    for most in [max, max * 10, u32::MAX] {
        assert_eq!(served.enter(few, "", READ, Some(most)), full);
    }
    let all = Some(max - 1);
    let apart = served.enter(few, "", Rights::ALL, all).unwrap();
    assert_eq!(served.enter(few, "", READ, None), full);
    let inner = served.enter(apart, "", READ, Some(1)).unwrap();
    let last = served.enter(inner, "", READ, None).unwrap();
    assert_eq!(served.enter(inner, "", READ, None), full);
    served.channels.close(apart);
    served.channels.close(inner);
    assert_eq!(served.enter(few, "", READ, None), full);
    served.channels.close(last);
    let again = served.enter(few, "", READ, all).unwrap();
    assert!(!served.channels.has_room(again, all));
    assert!(served.channels.has_room(again, Some(max - 2)));
}

#[test]
fn one_that_was_entered_never_takes_every_channel() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let all = few(&mut served);
    let full = Err(Failure::Full);
    let one = served.enter(all, "", Rights::ALL, None).unwrap();
    let inner = served.enter(one, "", Rights::ALL, None).unwrap();
    let mut opened: Vec<_> = (2..=MAX_FROM_ONE)
        .map(|_| served.open(inner, "a", How::MAKE, READ).unwrap())
        .collect();
    for _ in 0..MAX_FROM_ONE * 10 {
        assert_eq!(served.open(one, "a", How::MAKE, READ), full);
        assert_eq!(served.enter(inner, "", READ, None), full);
    }
    assert_eq!(served.enter(one, "", READ, Some(u32::MAX)), full);
    served.channels.close(opened.pop().unwrap());
    opened.push(served.enter(one, "", READ, Some(0)).unwrap());
    assert_eq!(served.open(one, "a", How::MAKE, READ), full);

    let rest = MAX_CHANNELS - MAX_FROM_ONE - 2;
    let most = u32::try_from(rest).unwrap();
    let other = served.enter(all, "", READ, Some(most)).unwrap();
    for _ in 0..rest {
        opened.push(served.open(other, "a", How::MAKE, READ).unwrap());
    }
    assert_eq!(served.open(other, "a", How::MAKE, READ), full);

    for channel in opened.into_iter().chain([one, other, inner]) {
        served.channels.close(channel);
    }
    let max = u32::try_from(MAX_CHANNELS).unwrap();
    assert!(served.channels.has_room(all, Some(max - 1)));
    assert!(!served.channels.has_room(all, Some(max)));
}

#[test]
fn a_client_that_takes_no_messages_is_told_once_when_it_does() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.watch(HOME, true).unwrap();
    for name in ["a", "b", "c"] {
        served.make(HOME, name).unwrap();
        assert!(!served.channels.tell(|_| false));
    }
    assert_eq!(served.due(), [HOME]);
    assert_eq!(served.due(), []);
    served.make(HOME, "d").unwrap();
    assert_eq!(served.changes(HOME), Ok(names(&["a", "b", "c", "d"])));
    assert_eq!(served.due(), []);
    served.make(HOME, "e").unwrap();
    served.watch(HOME, false).unwrap();
    assert_eq!(served.due(), []);
}

#[test]
fn a_call_that_fails_leaves_no_channel_and_no_file() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.ends.is_out = true;
    let full = Err(Failure::Full);
    assert_eq!(served.open(HOME, "a", How::MAKE, READ), full);
    assert_eq!(served.enter(HOME, "", READ, None), full);
    served.ends.is_out = false;
    assert_eq!(served.about(HOME, "a").map(drop), Err(Failure::NotFound));
    let long = "n".repeat(300);
    let bad = served.open(HOME, &long, How::MAKE, READ);
    assert_eq!(bad, Err(Failure::BadName));
    let mut count = 0;
    let failed = loop {
        count += 1;
        let made = served.open(HOME, &format!("{count:0>250}"), How::MAKE, READ);
        match made {
            Ok(made) => drop(served.channels.close(made)),
            Err(failed) => break failed,
        }
    };
    assert_eq!(failed, Failure::NoRoom);
    let last = served.ends.made;
    assert_eq!(served.ends.closed, [last, last + 1]);
    assert!(served.channels.has_room(HOME, Some(255)));
}

#[test]
fn a_directory_says_why_the_file_system_refused() {
    for (error, told) in [
        (Error::NotFound, Failure::NotFound),
        (Error::Exists, Failure::Exists),
        (Error::NotEmpty, Failure::NotEmpty),
        (Error::Full, Failure::NoRoom),
        (Error::TooManyAside, Failure::Full),
        (Error::NotDirectory, Failure::NotDirectory),
        (Error::IsDirectory, Failure::IsDirectory),
        (Error::ReadOnly, Failure::ReadOnly),
        (Error::WrongContent, Failure::Refused),
        (Error::Device, Failure::Failed),
        (Error::Refused(Refused::Corrupt), Failure::Failed),
    ] {
        assert_eq!(service::failure(error), told);
    }
}
