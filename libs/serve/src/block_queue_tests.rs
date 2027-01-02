extern crate std;

use core::cell::RefCell;
use std::vec;
use std::vec::Vec;

use adkos_abi::Error;
use adkos_protocols::block_queue::{
    DescribeRequest, DiscardRequest, Failure, FlushRequest, IdentityRequest, LendRequest,
    ReadRequest, Request, TakeBackRequest, WriteRequest, ZeroRequest,
};
use adkos_wire::Handle;

use crate::block::{Disk, MAX_BYTES, MAX_TRANSFER, Page, SECTOR};
use crate::block_queue::{Answer, MAX_REGION, Queue, REGIONS, Region};

struct Memory {
    bytes: Vec<u8>,
    flushes: usize,
    flushed: Result<(), Error>,
    broken: bool,
    most: usize,
}

impl Memory {
    fn of(sectors: usize) -> Self {
        Self {
            bytes: vec![0; sectors.saturating_mul(SECTOR)],
            flushes: 0,
            flushed: Ok(()),
            broken: false,
            most: MAX_BYTES,
        }
    }
}

impl Disk for Memory {
    fn sectors(&self) -> u64 {
        (self.bytes.len() / SECTOR) as u64
    }

    fn most(&self) -> usize {
        self.most
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        if self.broken {
            return Err(Error::BadCall);
        }
        assert!((1..=self.most).contains(&data.len()));
        let at = usize::try_from(sector).unwrap().saturating_mul(SECTOR);
        let stored = &mut self.bytes[at..][..data.len()];
        if write {
            stored.copy_from_slice(data);
        } else {
            data.copy_from_slice(stored);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.flushes = self.flushes.saturating_add(1);
        self.flushed
    }
}

struct Lent(RefCell<Vec<u8>>, u64);

impl Lent {
    fn of(bytes: usize) -> Self {
        Self(RefCell::new(vec![7; bytes]), bytes as u64)
    }
}

impl Page for &Lent {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        out.copy_from_slice(&self.0.borrow()[offset..][..out.len()]);
        out.len()
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        self.0.borrow_mut()[offset..][..bytes.len()].copy_from_slice(bytes);
        bytes.len()
    }
}

impl Region for &Lent {
    fn bytes(&self) -> u64 {
        self.1
    }
}

const REFUSED: Answer = Answer::Failed(Failure::Refused);

fn read(region: u32, offset: u64, sector: u64, count: u32) -> ReadRequest {
    ReadRequest::default()
        .with_region(region)
        .with_offset(offset)
        .with_sector(sector)
        .with_count(count)
}

fn write(region: u32, offset: u64, sector: u64, count: u32) -> WriteRequest {
    WriteRequest::default()
        .with_region(region)
        .with_offset(offset)
        .with_sector(sector)
        .with_count(count)
}

fn take_back(region: u32) -> Request {
    Request::TakeBack(TakeBackRequest::default().with_region(region))
}

#[test]
fn sectors_go_between_the_disk_and_the_place_in_the_region() {
    let (mut disk, lent) = (Memory::of(16), Lent::of(8192));
    let mut queue = Queue::default();
    let region = queue.lend(&lent).unwrap();
    lent.0.borrow_mut()[512..1024].fill(1);
    let written = queue.answer(&mut disk, true, Request::Write(write(region, 512, 3, 2)));
    assert_eq!(written, Answer::Done);
    assert!(disk.bytes[3 * SECTOR..4 * SECTOR].iter().all(|&b| b == 1));
    assert!(disk.bytes[4 * SECTOR..5 * SECTOR].iter().all(|&b| b == 7));
    assert!(disk.bytes[5 * SECTOR..].iter().all(|&b| b == 0));

    let answer = queue.answer(&mut disk, true, Request::Read(read(region, 4096, 3, 1)));
    assert_eq!(answer, Answer::Done);
    assert!(lent.0.borrow()[4096..4608].iter().all(|&b| b == 1));
    assert!(lent.0.borrow()[4608..].iter().all(|&b| b == 7));
}

#[test]
fn what_the_description_does_not_allow_is_refused() {
    let (mut disk, lent) = (Memory::of(16), Lent::of(4096));
    let mut queue = Queue::default();
    let region = queue.lend(&lent).unwrap();
    for (offset, sector, count) in [
        (0, 0, 0),
        (0, 0, 9),
        (0, 0, u32::MAX),
        (0, 15, 2),
        (0, 16, 1),
        (0, u64::MAX, 1),
        (1, 0, 1),
        (3584, 0, 2),
        (4096, 0, 1),
        (u64::MAX, 0, 1),
        (u64::MAX - 511, 0, 1),
    ] {
        for request in [
            Request::Read(read(region, offset, sector, count)),
            Request::Write(write(region, offset, sector, count)),
        ] {
            assert_eq!(queue.answer(&mut disk, true, request), REFUSED);
        }
    }
    for request in [
        Request::Read(read(region + 1, 0, 0, 1)),
        Request::Write(write(u32::MAX, 0, 0, 1)),
        Request::Read(read(region, 0, 0, 1).with_copy(Some(1))),
        Request::Write(write(region, 0, 0, 1).with_stream(1)),
        Request::Discard(DiscardRequest::default().with_count(1)),
        Request::Zero(ZeroRequest::default().with_count(1)),
        take_back(region + 1),
        take_back(u32::MAX),
        Request::Describe(DescribeRequest::default()),
        Request::Identity(IdentityRequest::default()),
        Request::Lend(LendRequest::default()),
    ] {
        assert_eq!(queue.answer(&mut disk, true, request), REFUSED);
    }
    assert!(disk.bytes.iter().all(|&b| b == 0));
    let first = read(region, 0, 8, 8).with_copy(Some(0));
    assert_eq!(
        queue.answer(&mut disk, true, Request::Read(first)),
        Answer::Done
    );
}

#[test]
fn a_request_moves_up_to_what_the_disk_takes() {
    for most in [MAX_BYTES, MAX_TRANSFER] {
        let (mut disk, lent) = (
            Memory::of(2 * MAX_TRANSFER / SECTOR),
            Lent::of(MAX_TRANSFER),
        );
        disk.most = most;
        let mut queue = Queue::default();
        let region = queue.lend(&lent).unwrap();
        let count = u32::try_from(most / SECTOR).unwrap();
        for (count, answer) in [
            (1, Answer::Done),
            (count, Answer::Done),
            (count + 1, REFUSED),
            (u32::MAX, REFUSED),
            (1, Answer::Done),
        ] {
            let write = Request::Write(write(region, 0, 0, count));
            assert_eq!(queue.answer(&mut disk, true, write), answer, "{count}");
            let read = Request::Read(read(region, 0, 0, count));
            assert_eq!(queue.answer(&mut disk, true, read), answer, "{count}");
        }
        assert_eq!(disk.bytes[most - 2..most + 2], [7, 7, 0, 0]);
        let describe = Request::Describe(DescribeRequest::default());
        let Answer::Described(told) = queue.answer(&mut disk, false, describe) else {
            panic!("not described");
        };
        assert_eq!((told.most as usize, told.best as usize), (most, most));
    }
}

#[test]
fn regions_are_few_and_a_number_serves_again_once_taken_back() {
    let (mut disk, lent) = (Memory::of(16), Lent::of(4096));
    let longest = Lent(RefCell::new(Vec::new()), MAX_REGION);
    let mut queue = Queue::default();
    for bytes in [MAX_REGION + 1, MAX_REGION * 10, u64::MAX] {
        let long = Lent(RefCell::new(Vec::new()), bytes);
        assert_eq!(Queue::default().lend(&long), Err(Failure::Refused));
    }
    assert_eq!(Queue::default().lend(&longest), Ok(0));
    let numbers: Vec<u32> = (0..REGIONS).map(|_| queue.lend(&lent).unwrap()).collect();
    assert_eq!(numbers, [0, 1]);
    assert_eq!(queue.lend(&lent), Err(Failure::Refused));
    assert_eq!(queue.answer(&mut disk, true, take_back(0)), Answer::Done);
    assert_eq!(queue.answer(&mut disk, true, take_back(0)), REFUSED);
    let gone = Request::Read(read(0, 0, 0, 1));
    assert_eq!(queue.answer(&mut disk, true, gone), REFUSED);
    assert_eq!(queue.lend(&lent), Ok(0));
    let another = Request::Lend(LendRequest::default().with_memory(Handle::new(9)));
    assert_eq!(queue.answer(&mut disk, false, another), Answer::Lend(9));
}

#[test]
fn a_flush_tells_a_disk_that_fails_from_one_that_cannot() {
    let (mut disk, lent) = (Memory::of(16), Lent::of(4096));
    let mut queue = Queue::default();
    queue.lend(&lent).unwrap();
    let flush = Request::Flush(FlushRequest::default());
    let durable = Request::Write(write(0, 0, 0, 1).with_durable(true));
    for (flushed, answer) in [
        (Ok(()), Answer::Done),
        (Err(Error::AccessDenied), Answer::Failed(Failure::Unsure)),
        (Err(Error::WouldBlock), Answer::Failed(Failure::Failed)),
    ] {
        disk.flushed = flushed;
        assert_eq!(queue.answer(&mut disk, true, flush), answer);
        assert_eq!(queue.answer(&mut disk, true, durable), answer);
    }
    assert_eq!(disk.flushes, 6);
    let plain = Request::Write(write(0, 0, 0, 1));
    assert_eq!(queue.answer(&mut disk, true, plain), Answer::Done);
    disk.broken = true;
    let failed = Answer::Failed(Failure::Failed);
    assert_eq!(queue.answer(&mut disk, true, durable), failed);
    let read = Request::Read(read(0, 0, 0, 1));
    assert_eq!(queue.answer(&mut disk, true, read), failed);
    assert_eq!(disk.flushes, 6);
}

#[test]
fn a_flush_tells_of_the_failure_a_durable_write_met() {
    let (mut disk, lent) = (Memory::of(16), Lent::of(4096));
    let mut queue = Queue::default();
    queue.lend(&lent).unwrap();
    let flush = Request::Flush(FlushRequest::default());
    let durable = Request::Write(write(0, 0, 0, 1).with_durable(true));
    let failed = Answer::Failed(Failure::Failed);
    disk.flushed = Err(Error::WouldBlock);
    assert_eq!(queue.answer(&mut disk, true, durable), failed);
    disk.flushed = Ok(());
    assert_eq!(queue.answer(&mut disk, true, flush), failed);
    assert_eq!(queue.answer(&mut disk, true, flush), Answer::Done);
}

#[test]
fn a_disk_says_what_one_queue_takes() {
    let mut disk = Memory::of(16);
    let mut queue = Queue::<&Lent>::default();
    let describe = Request::Describe(DescribeRequest::default());
    let Answer::Described(told) = queue.answer(&mut disk, false, describe) else {
        panic!("not described");
    };
    assert_eq!((told.sector, told.sectors, told.most), (512, 16, 4096));
    assert_eq!((told.in_flight, told.regions, told.copies), (1, 2, 1));
    assert_eq!((told.discards, told.lent), (1, 2 * MAX_REGION));
    assert_eq!((told.most_discarded, told.most_zeroed), (0, 0));
    assert!(told.cached && !told.read_only && told.whole == 0);
    let identity = Request::Identity(IdentityRequest::default());
    let answer = queue.answer(&mut disk, false, identity);
    assert_eq!(answer, Answer::Failed(Failure::Failed));
}
