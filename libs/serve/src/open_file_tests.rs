//! What a program may do through a channel to a file, and what it is refused. A
//! volume takes many minutes under Miri.
#![cfg(not(miri))]
#![expect(clippy::arithmetic_side_effects, reason = "small numbers of a test")]

extern crate std;

use std::format;
use std::vec;
use std::vec::Vec;

use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::Error;
use adkos_fs::v7::{BLOCK, MAX_FILE};
use adkos_protocols::directory::{How, Kind, Rights as Asked};
use adkos_protocols::open_file::{
    self, AboutRequest, AboutResponse, AsideRequest, DateRequest, DateResponse, Failure,
    LendMemoryRequest, LendMemoryResponse, LendRequest, LendResponse, MAX_DATA, PlaceRequest,
    ReadIntoRequest, ReadIntoResponse, ReadRequest, ReadResponse, Request, ResizeRequest,
    ResizeResponse, Rights, StreamRequest, SyncRequest, SyncResponse, TakeBackRequest,
    TakeBackResponse, WriteFromRequest, WriteFromResponse, WriteRequest, WriteResponse,
};
use adkos_wire::{Bytes, Handle, Header, Wire, reply, status};

use crate::channels::{MAX_FROM_ONE, MAX_REGIONS};
use crate::directory::Service;
use crate::directory_tests::{HOME, NOW, Served};
use crate::open_file::{self as service, MAX_MOVED};

const READ: Rights = Rights::READ;
const WRITE: Rights = Rights::WRITE;
const MEMORY: u64 = 7;

impl Served<'_> {
    /// Opens the file `a`, made if it was not there.
    fn file(&mut self, rights: Rights) -> u64 {
        self.open(HOME, "a", How::MAKE, Asked(rights.0)).unwrap()
    }

    fn ask_file<'a, T: Wire<'a>>(&'a mut self, on: u64, request: &Request<'_>) -> Result<T, u32> {
        let header = Header {
            kind: adkos_wire::Kind::Request,
            protocol: open_file::PROTOCOL,
            method: request.method(),
            transaction: 9,
        };
        let mut service = Service {
            files: &mut self.files,
            channels: &mut self.channels,
            pairs: &mut self.ends,
            now: NOW,
        };
        let answer = (&mut self.bytes[..], &mut self.handles[..]);
        let (len, count) = service.answer_file((on, &header), request, answer).unwrap();
        let (head, body) = Header::decode(&self.bytes[..len]).unwrap();
        assert_eq!((head.method, head.transaction), (request.method(), 9));
        reply(&head, body, &self.handles[..count], open_file::SINCE).unwrap()
    }

    fn close(&mut self, channel: u64) {
        let mut service = Service {
            files: &mut self.files,
            channels: &mut self.channels,
            pairs: &mut self.ends,
            now: NOW,
        };
        service.close(channel);
    }

    fn told(&mut self, on: u64) -> Result<AboutResponse, Failure> {
        let about = Request::About(AboutRequest::default());
        self.ask_file(on, &about).map_err(failure)
    }

    fn size(&mut self, on: u64) -> u64 {
        self.told(on).unwrap().size
    }

    fn read(&mut self, on: u64, offset: u64, most: u32) -> Result<Vec<u8>, Failure> {
        let read = ReadRequest::default().with_offset(offset).with_most(most);
        let answer: Result<ReadResponse<'_>, _> = self.ask_file(on, &Request::Read(read));
        answer.map(|read| read.data.0.to_vec()).map_err(failure)
    }

    fn write(&mut self, on: u64, offset: Option<u64>, data: &[u8]) -> Result<u64, Failure> {
        let write = WriteRequest::default()
            .with_offset(offset)
            .with_data(Bytes(data));
        let answer: Result<WriteResponse, _> = self.ask_file(on, &Request::Write(write));
        answer.map(|written| written.offset).map_err(failure)
    }

    fn resize(&mut self, on: u64, size: u64) -> Result<(), Failure> {
        let resize = Request::Resize(ResizeRequest::default().with_size(size));
        let answer: Result<ResizeResponse, _> = self.ask_file(on, &resize);
        answer.map(drop).map_err(failure)
    }

    /// Lends `lent` as the memory `memory`.
    fn lend_memory(&mut self, on: u64, memory: u64, lent: Vec<u8>) -> Result<u32, Failure> {
        self.ends.lent.insert(memory, lent);
        self.lend_again(on, memory)
    }

    fn lend_again(&mut self, on: u64, memory: u64) -> Result<u32, Failure> {
        let lend = LendMemoryRequest::default().with_memory(Handle::new(memory));
        let answer: Result<LendMemoryResponse, _> = self.ask_file(on, &Request::LendMemory(lend));
        answer.map(|lent| lent.region).map_err(failure)
    }

    fn take_back(&mut self, on: u64, region: u32) -> Result<(), Failure> {
        let take = Request::TakeBack(TakeBackRequest::default().with_region(region));
        let answer: Result<TakeBackResponse, _> = self.ask_file(on, &take);
        answer.map(drop).map_err(failure)
    }

    fn read_into(
        &mut self,
        on: u64,
        offset: u64,
        (region, at): (u32, u64),
        most: u32,
    ) -> Result<u32, Failure> {
        let read = ReadIntoRequest::default()
            .with_offset(offset)
            .with_region(region)
            .with_at(at)
            .with_most(most);
        let answer: Result<ReadIntoResponse, _> = self.ask_file(on, &Request::ReadInto(read));
        answer.map(|read| read.read).map_err(failure)
    }

    fn write_from(
        &mut self,
        on: u64,
        offset: Option<u64>,
        (region, at): (u32, u64),
        length: u32,
    ) -> Result<u64, Failure> {
        let write = WriteFromRequest::default()
            .with_offset(offset)
            .with_region(region)
            .with_at(at)
            .with_length(length);
        let answer: Result<WriteFromResponse, _> = self.ask_file(on, &Request::WriteFrom(write));
        answer.map(|written| written.offset).map_err(failure)
    }

    fn lend_file(&mut self, on: u64, rights: Rights) -> Result<u64, Failure> {
        let lend = Request::Lend(LendRequest::default().with_rights(rights));
        let answer: Result<LendResponse, _> = self.ask_file(on, &lend);
        answer.map(|lent| lent.file.raw() - 1).map_err(failure)
    }
}

fn failure(code: u32) -> Failure {
    Failure::from_value(code).unwrap()
}

/// Bytes that differ from one block to the next.
fn content(len: usize) -> Vec<u8> {
    let block = |at: usize| u8::try_from(at % 251).unwrap();
    (0..len).map(|at| block(at) ^ block(at / BLOCK)).collect()
}

#[test]
fn what_is_written_reads_back_from_any_channel() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let (one, other) = (served.file(READ.union(WRITE)), served.file(READ));
    assert_eq!(served.write(one, Some(0), b"abc"), Ok(0));
    assert_eq!(served.write(one, None, b"de"), Ok(3));
    assert_eq!(served.write(one, Some(7), b"f"), Ok(7));
    assert_eq!(served.read(other, 0, 99), Ok(b"abcde\0\0f".to_vec()));
    assert_eq!(served.read(other, 1, 2), Ok(b"bc".to_vec()));
    assert_eq!(served.read(other, 8, 9), Ok(vec![]));
    assert_eq!(served.read(other, u64::MAX, u32::MAX), Ok(vec![]));
    let told = served.told(other).unwrap();
    assert_eq!((told.size, told.modified, told.rights), (8, NOW, READ));
    served.resize(one, 2).unwrap();
    served.resize(one, 4).unwrap();
    assert_eq!(served.read(other, 0, 99), Ok(b"ab\0\0".to_vec()));
    let long = content(MAX_DATA);
    assert_eq!(served.write(one, Some(0), &long), Ok(0));
    assert_eq!(served.write(one, None, &long), Ok(MAX_DATA as u64));
    assert_eq!(served.read(other, 0, u32::MAX), Ok(long));
    let sync = Request::Sync(SyncRequest::default());
    assert!(served.ask_file::<SyncResponse>(other, &sync).is_ok());
}

#[test]
fn nothing_goes_past_the_largest_file() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(WRITE);
    let region = served.lend_memory(file, MEMORY, vec![0; 8]).unwrap();
    let large = Err(Failure::TooLarge);
    for offset in [MAX_FILE, u64::MAX] {
        assert_eq!(served.write(file, Some(offset), b"a"), large);
        assert_eq!(served.write_from(file, Some(offset), (region, 0), 8), large);
        assert_eq!(
            served.resize(file, offset.saturating_add(1)),
            Err(Failure::TooLarge)
        );
    }
    assert_eq!(served.size(file), 0);
}

#[test]
fn each_call_needs_its_right() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let (reads, writes) = (served.file(READ), served.file(WRITE));
    let no = Failure::Refused;
    let to_read = served.lend_memory(reads, MEMORY, vec![0; 8]).unwrap();
    let to_write = served.lend_memory(writes, 8, vec![0; 8]).unwrap();
    assert_eq!(served.write(reads, None, b"a"), Err(no));
    assert_eq!(served.resize(reads, 9), Err(no));
    assert_eq!(served.write_from(reads, None, (to_read, 0), 1), Err(no));
    assert_eq!(served.lend_file(reads, WRITE), Err(no));
    assert_eq!(served.read(writes, 0, 1), Err(no));
    assert_eq!(served.read_into(writes, 0, (to_write, 0), 1), Err(no));
    assert_eq!(served.lend_file(writes, READ.union(WRITE)), Err(no));
    assert_eq!(served.size(writes), 0);
}

#[test]
fn one_lent_file_never_takes_every_channel() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ);
    let mut last = file;
    for _ in 0..MAX_FROM_ONE {
        last = served.lend_file(last, READ).unwrap();
    }
    for lender in [file, last] {
        assert_eq!(served.lend_file(lender, READ), Err(Failure::Full));
    }
    let other = served.file(READ);
    served.lend_file(other, READ).unwrap();
}

#[test]
fn a_file_that_was_removed_is_gone_for_all() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ.union(WRITE));
    let region = served.lend_memory(file, MEMORY, vec![0; 8]).unwrap();
    served.move_to(HOME, "a", "b", false).unwrap();
    assert_eq!(served.write(file, None, b"1"), Ok(0));
    served.remove(HOME, "b", Kind::File).unwrap();
    let again = served.file(READ);
    assert_eq!(served.size(again), 0);
    let gone = Err(Failure::Gone);
    assert_eq!(served.told(file).map(drop), gone);
    assert_eq!(served.write(file, None, b"1").map(drop), gone);
    assert_eq!(served.take_back(file, region), gone);
    assert_eq!(served.lend_memory(file, 8, vec![0; 8]).map(drop), gone);
    assert_eq!(served.ends.lent.keys().collect::<Vec<_>>(), [&MEMORY]);
    assert_eq!(served.told(HOME).map(drop), gone);
}

#[test]
fn memory_that_was_lent_is_read_and_written_in_place() {
    let mut disk = Memory::new(4096);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ.union(WRITE));
    let len = 40 * BLOCK;
    let whole = u32::try_from(len).unwrap();
    let data = content(len);
    let from = served.lend_memory(file, MEMORY, data.clone()).unwrap();
    let into = served.lend_memory(file, 8, vec![9; len]).unwrap();
    assert_eq!(served.write_from(file, None, (from, 0), whole), Ok(0));
    assert_eq!(served.read_into(file, 0, (into, 0), whole), Ok(whole));
    assert_eq!(served.ends.lent[&8], data);

    assert_eq!(served.write_from(file, None, (from, 5), 9), Ok(len as u64));
    assert_eq!(served.read(file, len as u64, 99), Ok(data[5..14].to_vec()));
    served.ends.lent.insert(8, vec![9; len]);
    let near_end = len as u64 + 4;
    assert_eq!(served.read_into(file, near_end, (into, 3), 90), Ok(5));
    assert_eq!(served.ends.lent[&8][..3], [9; 3]);
    assert_eq!(served.ends.lent[&8][3..8], data[9..14]);
    assert_eq!(served.ends.lent[&8][8..], vec![9; len - 8]);
    assert_eq!(served.read_into(file, u64::MAX, (into, 0), 90), Ok(0));
}

#[test]
fn memory_is_used_only_where_it_reaches() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ.union(WRITE));
    served.write(file, None, b"12345678").unwrap();
    let region = served.lend_memory(file, MEMORY, vec![0; 8]).unwrap();
    let no = Failure::BadValue;
    for (at, len) in [(0, 9), (8, 1), (9, 0), (u64::MAX, 1), (0, u32::MAX)] {
        let place = (region, at);
        assert_eq!(served.read_into(file, 0, place, len), Err(no));
        assert_eq!(served.write_from(file, None, place, len), Err(no));
    }
    assert_eq!(served.read_into(file, 0, (region, 8), 0), Ok(0));
    assert_eq!(served.read_into(file, 0, (region + 1, 0), 1), Err(no));
    let other = served.file(READ);
    assert_eq!(served.read_into(other, 0, (region, 0), 1), Err(no));
    let odd = served.lend_memory(file, 8, vec![1; 7]).unwrap();
    assert_eq!(served.read_into(file, 0, (odd, 0), 1), Err(no));
    assert_eq!(served.write_from(file, None, (odd, 0), 7), Ok(8));
    assert_eq!(served.lend_again(file, 99), Err(Failure::Refused));
}

#[test]
fn a_call_moves_max_moved_bytes_at_most() {
    let mut disk = Memory::new(8192);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ.union(WRITE));
    let size = MAX_MOVED as usize * 2;
    let region = served.lend_memory(file, MEMORY, vec![1; size]).unwrap();
    let place = (region, 0);
    for most in [MAX_MOVED + 1, MAX_MOVED * 10, u32::MAX] {
        assert_eq!(
            served.write_from(file, None, place, most),
            Err(Failure::BadValue)
        );
    }
    assert_eq!(served.size(file), 0);
    assert_eq!(served.write_from(file, None, place, MAX_MOVED), Ok(0));
    assert_eq!(served.write(file, None, b"more"), Ok(MAX_MOVED.into()));
    let read = served.read_into(file, 0, place, MAX_MOVED * 2);
    assert_eq!(read, Ok(MAX_MOVED));
}

#[test]
fn a_channel_lends_max_regions_and_each_taken_back_leaves_room() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ);
    let regions: Vec<_> = (0..MAX_REGIONS as u64)
        .map(|memory| served.lend_memory(file, memory, vec![0; 8]).unwrap())
        .collect();
    for memory in [100, 1_000_000, u64::MAX] {
        let lent = served.lend_memory(file, memory, vec![0; 8]);
        assert_eq!(lent, Err(Failure::Full));
    }
    assert_eq!(served.ends.lent.len(), MAX_REGIONS);
    served.take_back(file, regions[3]).unwrap();
    assert!(!served.ends.lent.contains_key(&3));
    assert_eq!(served.take_back(file, regions[3]), Err(Failure::BadValue));
    let new = served.lend_memory(file, 100, vec![0; 8]).unwrap();
    assert!(!regions.contains(&new));
    let other = served.file(READ);
    assert!(served.lend_memory(other, 200, vec![0; 8]).is_ok());
    served.close(file);
    assert_eq!(served.ends.lent.keys().collect::<Vec<_>>(), [&200]);
    assert_eq!(served.ends.closed, [file]);
}

#[test]
fn another_channel_to_a_file_has_at_most_its_rights_and_counts_as_one() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let alone = How::MAKE.union(How::ALONE);
    let file = served.open(HOME, "a", alone, Asked(3)).unwrap();
    let lent = served.lend_file(file, READ).unwrap();
    assert_eq!(served.told(lent).unwrap().rights, READ);
    assert_eq!(served.write(lent, None, b"1"), Err(Failure::Refused));
    served.write(file, None, b"1").unwrap();
    assert_eq!(served.read(lent, 0, 9), Ok(b"1".to_vec()));
    served.close(file);
    let busy = served.open(HOME, "a", How(0), Asked::READ);
    assert!(busy.is_err());
    for _ in 0..MAX_FROM_ONE {
        served.lend_file(lent, READ).unwrap();
    }
    assert_eq!(served.lend_file(lent, READ), Err(Failure::Full));
}

#[test]
fn who_watches_a_directory_is_told_of_each_write() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(WRITE);
    let region = served.lend_memory(file, MEMORY, vec![0; 8]).unwrap();
    served.watch(HOME, true).unwrap();
    let is_told = |served: &mut Served<'_>| {
        let due = served.due();
        let (names, ..) = served.changes(HOME).unwrap();
        due == [HOME] && names == ["a"]
    };
    served.write(file, None, b"1").unwrap();
    assert!(is_told(&mut served));
    served.resize(file, 5).unwrap();
    assert!(is_told(&mut served));
    served.write_from(file, None, (region, 0), 1).unwrap();
    assert!(is_told(&mut served));
    assert_eq!(served.size(file), 6);
    assert!(!is_told(&mut served));
}

#[test]
fn a_full_disk_tells_no_room() {
    let mut disk = Memory::new(1024);
    let mut served = Served::new(&mut disk);
    let file = served.file(WRITE);
    let region = served.lend_memory(file, MEMORY, vec![1; MAX_MOVED as usize]);
    let place = (region.unwrap(), 0);
    let failed = loop {
        if let Err(failed) = served.write_from(file, None, place, MAX_MOVED) {
            break failed;
        }
    };
    assert_eq!(failed, Failure::NoRoom);
}

#[test]
fn a_date_stays_until_the_file_changes_again() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let (reads, writes) = (served.file(READ), served.file(READ.union(WRITE)));
    let date = Request::Date(DateRequest::default().with_modified(5));
    let dated = served.ask_file::<DateResponse>(reads, &date);
    assert_eq!(dated.map(drop), Err(Failure::Refused.value()));
    served.watch(HOME, true).unwrap();
    for asked in [5, 0, u64::MAX] {
        let date = Request::Date(DateRequest::default().with_modified(asked));
        served.ask_file::<DateResponse>(writes, &date).unwrap();
        assert_eq!(modified(&mut served, reads), asked);
        assert_eq!(served.changes(HOME).unwrap().0, ["a"]);
    }
    let resize = Request::Resize(ResizeRequest::default().with_size(3));
    served.ask_file::<ResizeResponse>(writes, &resize).unwrap();
    assert_eq!(modified(&mut served, reads), NOW);
}

fn modified(served: &mut Served<'_>, file: u64) -> u64 {
    let about = Request::About(AboutRequest::default());
    let about: AboutResponse = served.ask_file(file, &about).unwrap();
    about.modified
}

#[test]
fn a_file_moved_to_another_directory_is_told_of_there() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let mut inside = Vec::new();
    for directory in ["d", "e"] {
        served.make(HOME, directory).unwrap();
        served.put(&format!("{directory}/a"), b"1");
        let lent = served.enter(HOME, directory, Asked::ALL, None);
        inside.push(lent.unwrap());
    }
    let [from, to] = [inside[0], inside[1]];
    let replaced = served.open(to, "a", How(0), Asked::READ).unwrap();
    let file = served.open(from, "a", How(0), Asked(3)).unwrap();
    for directory in [from, to] {
        served.watch(directory, true).unwrap();
    }
    served.move_to(HOME, "d/a", "e/a", true).unwrap();
    assert_eq!(served.told(replaced).map(drop), Err(Failure::Gone));
    for directory in [from, to] {
        assert_eq!(served.changes(directory).unwrap().0, ["a"]);
    }
    served.write(file, None, b"2").unwrap();
    assert!(served.changes(from).unwrap().0.is_empty());
    assert_eq!(served.changes(to).unwrap().0, ["a"]);
}

#[test]
fn what_is_not_served_yet_is_told_as_unknown() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(WRITE);
    for request in [
        Request::Aside(AsideRequest::default()),
        Request::Place(PlaceRequest::default()),
        Request::Stream(StreamRequest::default()),
    ] {
        let answer = served.ask_file::<SyncResponse>(file, &request);
        assert_eq!(answer, Err(status::UNKNOWN_METHOD));
    }
}

#[test]
fn a_file_says_why_the_file_system_refused() {
    for (error, told) in [
        (Error::NotFound, Failure::Gone),
        (Error::Full, Failure::NoRoom),
        (Error::ReadOnly, Failure::ReadOnly),
        (Error::TooLarge, Failure::TooLarge),
        (Error::WrongContent, Failure::Refused),
        (Error::Device, Failure::Failed),
    ] {
        assert_eq!(service::failure(error), told);
    }
}
