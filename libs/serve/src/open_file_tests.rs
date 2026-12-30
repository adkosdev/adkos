//! What a program may do through a channel to a file, and what it is refused. A
//! volume takes many minutes under Miri.
#![cfg(not(miri))]
#![expect(clippy::arithmetic_side_effects, reason = "small numbers of a test")]

extern crate std;

use std::format;
use std::vec;
use std::vec::Vec;

use adkos_fs::v7::files::MAX_ASIDE;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::Error;
use adkos_fs::v7::{BLOCK, MAX_FILE};
use adkos_protocols::directory::{Failure as Refusal, How, Kind, Rights as Asked};
use adkos_protocols::open_file::{
    self, AboutRequest, AboutResponse, AsideRequest, AsideResponse, DateRequest, DateResponse,
    Failure, LendMemoryRequest, LendMemoryResponse, LendRequest, LendResponse, MAX_DATA,
    PlaceRequest, PlaceResponse, ReadIntoRequest, ReadIntoResponse, ReadRequest, ReadResponse,
    Request, ResizeRequest, ResizeResponse, Rights, StreamRequest, SyncRequest, SyncResponse,
    TakeBackRequest, TakeBackResponse, WriteFromRequest, WriteFromResponse, WriteRequest,
    WriteResponse,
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
        let answer = (open_file::SINCE, &mut self.bytes[..], &mut self.handles[..]);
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

    fn aside(&mut self, on: u64) -> Result<u64, Failure> {
        let aside = Request::Aside(AsideRequest::default());
        let answer: Result<AsideResponse, _> = self.ask_file(on, &aside);
        answer.map(|made| made.file.raw() - 1).map_err(failure)
    }

    fn place(&mut self, on: u64) -> Result<(), Failure> {
        let place = Request::Place(PlaceRequest::default());
        let answer: Result<PlaceResponse, _> = self.ask_file(on, &place);
        answer.map(drop).map_err(failure)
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
fn a_file_goes_to_lent_memory_with_each_block_read_once() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ);
    let data = content(256 * BLOCK);
    let (owner, _) = served.files.lookup("/home/a").unwrap();
    served.files.write(owner, 0, &data, NOW).unwrap();
    let into = served.lend_memory(file, 8, vec![0; data.len()]).unwrap();
    served.files.device().read = 0;
    let whole = u32::try_from(data.len()).unwrap();
    assert_eq!(served.read_into(file, 0, (into, 0), whole), Ok(whole));
    assert!(served.ends.lent[&8] == data);
    let read = served.files.device().read;
    assert!((256..=288).contains(&read), "{read}");
}

#[test]
fn what_the_disk_does_not_give_is_told_and_not_taken_as_read() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ.union(WRITE));
    served.write(file, None, b"kept").unwrap();
    let into = served.lend_memory(file, 8, vec![0; 4]).unwrap();
    served.files.device().is_unreadable = true;
    assert_eq!(served.read(file, 0, 4), Err(Failure::Failed));
    assert_eq!(
        served.read_into(file, 0, (into, 0), 4),
        Err(Failure::Failed)
    );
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
fn what_goes_over_all_of_a_small_file_is_written_on_a_full_disk() {
    let mut disk = Memory::new(1024);
    let mut served = Served::new(&mut disk);
    let asked = Asked(READ.union(WRITE).0);
    let counter = served.open(HOME, "counter", How::MAKE, asked).unwrap();
    served.write(counter, Some(0), b"0001").unwrap();
    let file = served.file(WRITE);
    let region = served.lend_memory(file, MEMORY, vec![1; MAX_MOVED as usize]);
    let place = (region.unwrap(), 0);
    let mut len = MAX_MOVED;
    while len > 0 {
        if served.write_from(file, None, place, len).is_err() {
            len /= 2;
        }
    }
    let mut made = 0..;
    while served
        .make(HOME, &format!("d{}", made.next().unwrap()))
        .is_ok()
    {}
    let full = Err(Failure::NoRoom);
    let aside = served.open(HOME, "counter", How::ASIDE, Asked::WRITE);
    assert_eq!(aside, Err(Refusal::NoRoom));
    for (offset, data) in [(1, &b"0024"[..]), (0, b"000"), (4, b"x")] {
        assert_eq!(served.write(counter, Some(offset), data), full);
    }
    assert_eq!(served.read(counter, 0, 9), Ok(b"0001".to_vec()));
    for data in [b"0002", b"0003", b"0000"] {
        assert_eq!(served.write(counter, Some(0), data), Ok(0));
        assert_eq!(served.read(counter, 0, 9), Ok(data.to_vec()));
    }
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
fn a_file_made_aside_is_seen_once_it_is_placed() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let (file, reads) = (served.file(READ.union(WRITE)), served.file(READ));
    served.write(file, None, b"old").unwrap();
    let before = served.told(reads).unwrap().version;
    served.watch(HOME, true).unwrap();

    let aside = served.aside(file).unwrap();
    assert_eq!(served.size(aside), 0);
    served.write(aside, None, b"newer").unwrap();
    served.resize(aside, 4).unwrap();
    assert_eq!(served.read(reads, 0, 9), Ok(b"old".to_vec()));
    assert!(served.due().is_empty());
    assert_eq!(served.told(reads).unwrap().version, before);

    served.place(aside).unwrap();
    assert_eq!(served.changes(HOME).unwrap().0, ["a"]);
    for channel in [file, reads, aside] {
        assert_eq!(served.read(channel, 0, 9), Ok(b"newe".to_vec()));
        assert_ne!(served.told(channel).unwrap().version, before);
    }
    served.write(aside, None, b"!").unwrap();
    assert_eq!(served.changes(HOME).unwrap().0, ["a"]);
    assert_eq!(served.size(reads), 5);
    assert_eq!(served.place(aside), Err(Failure::Refused));
}

#[test]
fn only_the_channel_that_made_a_file_aside_places_it() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let (file, reads) = (served.file(READ.union(WRITE)), served.file(READ));
    assert_eq!(served.aside(reads), Err(Failure::Refused));
    assert_eq!(served.place(file), Err(Failure::Refused));
    let aside = served.aside(file).unwrap();
    assert_eq!(served.aside(aside), Err(Failure::Refused));
    let lent = served.lend_file(aside, READ.union(WRITE)).unwrap();
    assert_eq!(served.place(lent), Err(Failure::Refused));
    assert_eq!(served.aside(lent), Err(Failure::Refused));
    served.write(lent, None, b"lent").unwrap();
    served.place(aside).unwrap();
    assert_eq!(served.read(reads, 0, 9), Ok(b"lent".to_vec()));
    assert_eq!(served.told(lent).map(drop), Err(Failure::Gone));
}

#[test]
fn a_file_aside_is_gone_once_the_last_of_its_channels_closes() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ.union(WRITE));
    let aside = served.aside(file).unwrap();
    let made = served.channels.file(aside).unwrap().owner;
    let lent = served.lend_file(aside, READ).unwrap();
    served.close(aside);
    assert_eq!(served.size(lent), 0);
    served.close(lent);
    assert_eq!(served.files.open(made), Err(Error::NotFound));

    for _ in 0..2 * MAX_ASIDE {
        let aside = served.aside(file).unwrap();
        served.close(aside);
    }
    served.close(file);
    let file = served.file(READ);
    assert_eq!(served.size(file), 0);
}

#[test]
fn a_disk_that_fails_while_a_file_is_placed_leaves_nobody_untold() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ.union(WRITE));
    let aside = served.aside(file).unwrap();
    let how = How::ASIDE.union(How::MAKE);
    let new = served.open(HOME, "new", how, Asked(3)).unwrap();
    let before = served.told(file).unwrap().version;
    served.watch(HOME, true).unwrap();
    for (channel, name) in [(aside, "a"), (new, "new")] {
        served.fails.set(true);
        assert_eq!(served.place(channel), Err(Failure::Failed));
        served.fails.set(false);
        assert_eq!(served.changes(HOME).unwrap().0, [name]);
        assert_eq!(served.told(channel).map(drop), Err(Failure::Gone));
    }
    assert_ne!(served.told(file).unwrap().version, before);
}

#[test]
fn all_channels_to_a_file_tell_the_same_version() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ.union(WRITE));
    let mut versions = Vec::new();
    for _ in 0..3 {
        let lent = served.lend_file(file, READ).unwrap();
        let other = served.file(READ);
        let version = served.told(file).unwrap().version;
        for channel in [lent, other] {
            assert_eq!(served.told(channel).unwrap().version, version);
            served.close(channel);
        }
        assert!(!versions.contains(&version));
        versions.push(version);
        let aside = served.aside(file).unwrap();
        served.place(aside).unwrap();
        served.close(aside);
    }
    let aside = served.aside(file).unwrap();
    served.close(file);
    served.place(aside).unwrap();
    served.close(aside);
    let file = served.file(READ);
    assert!(!versions.contains(&served.told(file).unwrap().version));
}

#[test]
fn a_file_put_in_the_place_of_another_changes_no_other_version() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let other = served.open(HOME, "b", How::MAKE, Asked(3)).unwrap();
    let file = served.file(READ);
    let version = served.told(file).unwrap().version;
    let aside = served.aside(other).unwrap();
    served.place(aside).unwrap();
    let again = served.file(READ);
    for channel in [file, again] {
        assert_eq!(served.told(channel).unwrap().version, version);
    }
}

#[test]
fn a_file_aside_follows_the_one_whose_place_it_takes() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(READ.union(WRITE));
    let [first, last] = [(); 2].map(|()| served.aside(file).unwrap());
    served.write(first, None, b"1").unwrap();
    served.move_to(HOME, "a", "b", false).unwrap();
    served.watch(HOME, true).unwrap();
    served.place(first).unwrap();
    assert_eq!(served.changes(HOME).unwrap().0, ["b"]);
    assert_eq!(served.size(file), 1);
    served.remove(HOME, "b", Kind::File).unwrap();
    assert_eq!(served.place(last), Err(Failure::Gone));
    assert_eq!(served.size(last), 0);
}

#[test]
fn a_new_file_opened_aside_gets_its_name_when_it_is_placed() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let how = How::ASIDE.union(How::MAKE);
    let both = Asked(3);
    let [first, last] = [(); 2].map(|()| served.open(HOME, "a", how, both).unwrap());
    served.write(first, None, b"1").unwrap();
    served.watch(HOME, true).unwrap();
    assert!(served.about(HOME, "a").is_err());
    served.place(first).unwrap();
    assert_eq!(served.changes(HOME).unwrap().0, ["a"]);
    assert_eq!(served.about(HOME, "a").unwrap().about.size, 1);
    assert_eq!(served.size(first), 1);
    assert_eq!(served.place(last), Err(Failure::Exists));
    served.remove(HOME, "a", Kind::File).unwrap();
    served.place(last).unwrap();
    assert_eq!(served.about(HOME, "a").unwrap().about.size, 0);

    served.make(HOME, "d").unwrap();
    let below = served.open(HOME, "d/a", how, both).unwrap();
    served.remove(HOME, "d", Kind::Directory).unwrap();
    assert_eq!(served.place(below), Err(Failure::Gone));
}

#[test]
fn to_open_aside_goes_with_make_and_fresh_and_needs_to_write() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let mut open = |how: How, rights| {
        let opened = served.open(HOME, "a", How::ASIDE.union(how), Asked(rights));
        opened.map(|channel| served.close(channel))
    };
    assert_eq!(open(How(0), 3), Err(Refusal::NotFound));
    assert_eq!(open(How::MAKE, 1), Err(Refusal::Refused));
    for how in [How::EMPTY, How::ALONE, How::FRESH] {
        assert_eq!(open(how, 3), Err(Refusal::BadValue));
    }
    assert_eq!(open(How::MAKE.union(How::FRESH), 2), Ok(()));
    served.put("a", b"");
    let arranges = served.enter(HOME, "", Asked(3), None).unwrap();
    let new = served.open(arranges, "new", How::ASIDE.union(How::MAKE), Asked(3));
    assert_eq!(new, Err(Refusal::Refused));
    let there = served.open(arranges, "a", How::ASIDE, Asked(3)).unwrap();
    served.write(there, None, b"1").unwrap();
    served.place(there).unwrap();
    assert_eq!(served.about(HOME, "a").unwrap().about.size, 1);
    let fresh = How::ASIDE.union(How::MAKE).union(How::FRESH);
    assert_eq!(
        served.open(HOME, "a", fresh, Asked(3)),
        Err(Refusal::Exists)
    );
}

#[test]
fn a_file_with_another_aside_is_not_opened_alone() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    served.put("a", b"1");
    let aside = served.open(HOME, "a", How::ASIDE, Asked(3)).unwrap();
    let alone = |served: &mut Served<'_>| served.open(HOME, "a", How::ALONE, Asked(3));
    assert_eq!(alone(&mut served), Err(Refusal::Busy));
    served.close(aside);
    let file = alone(&mut served).unwrap();
    let aside = served.aside(file).unwrap();
    served.close(file);
    for how in [How(0), How::ASIDE] {
        let opened = served.open(HOME, "a", how, Asked(3));
        assert_eq!(opened, Err(Refusal::Busy));
    }
    served.place(aside).unwrap();
    assert!(alone(&mut served).is_err());
    served.close(aside);
    alone(&mut served).unwrap();
}

#[test]
fn what_is_not_served_yet_is_told_as_unknown() {
    let mut disk = Memory::new(2048);
    let mut served = Served::new(&mut disk);
    let file = served.file(WRITE);
    let stream = Request::Stream(StreamRequest::default());
    let answer = served.ask_file::<SyncResponse>(file, &stream);
    assert_eq!(answer, Err(status::UNKNOWN_METHOD));
}

#[test]
fn a_file_says_why_the_file_system_refused() {
    for (error, told) in [
        (Error::NotFound, Failure::Gone),
        (Error::Full, Failure::NoRoom),
        (Error::TooManyAside, Failure::Full),
        (Error::Exists, Failure::Exists),
        (Error::ReadOnly, Failure::ReadOnly),
        (Error::TooLarge, Failure::TooLarge),
        (Error::WrongContent, Failure::Refused),
        (Error::Device, Failure::Failed),
    ] {
        assert_eq!(service::failure(error), told);
    }
}
