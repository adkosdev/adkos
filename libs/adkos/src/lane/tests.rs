extern crate std;

use std::vec::Vec;

use core::cell::Cell;
use core::mem::ManuallyDrop;
use core::sync::atomic::AtomicU32;

use super::{Bell, Bells, Lane, Line, MESSAGE, PAGES, RING};
use crate::{Error, Shared};

const LIMIT: u64 = 1000;
const WRITE: u8 = 1;
const FLUSH: u8 = 2;

/// Both ends of a lane on the same memory; neither unmaps it.
fn ends(memory: &[AtomicU32]) -> [ManuallyDrop<Lane>; 2] {
    [false, true].map(|server| {
        ManuallyDrop::new(Lane {
            shared: Shared {
                base: memory.as_ptr(),
                words: memory.len(),
            },
            server,
            abandoned: Cell::new(false),
        })
    })
}

fn memory() -> Vec<AtomicU32> {
    (0..PAGES * 1024).map(|_| AtomicU32::new(0)).collect()
}

/// How the calls on a lane go.
#[derive(Clone, Copy, PartialEq)]
enum Goes {
    Well,
    /// The bell cannot ring: the caller has too many messages unread.
    Full,
    /// The driver does what it is asked and says nothing.
    Silent,
    /// The bell of the answer rings with nothing in the ring.
    Empty,
}

/// A disk driver at the other end of a lane, which writes what the buffer
/// lent to it holds when it gets to a write, and the channel between them.
struct Driver<'a> {
    lane: &'a Lane,
    buffer: &'a Cell<u8>,
    disk: [u8; 4],
    flushed: bool,
    goes: Goes,
    bells: Vec<Vec<u8>>,
    now: u64,
}

impl<'a> Driver<'a> {
    fn new(lane: &'a Lane, buffer: &'a Cell<u8>) -> Self {
        Self {
            lane,
            buffer,
            disk: [0; 4],
            flushed: false,
            goes: Goes::Well,
            bells: Vec::new(),
            now: 0,
        }
    }

    /// Does the next request in the ring, once per bell as the drivers do.
    fn serve(&mut self) {
        let mut request = [0; MESSAGE];
        let Some(&[id, what, sector]) = self.lane.take(&mut request) else {
            return;
        };
        match what {
            WRITE => self.disk[usize::from(sector)] = self.buffer.get(),
            FLUSH => self.flushed = true,
            _ => panic!("an unknown request"),
        }
        if self.goes == Goes::Silent {
            return;
        }
        let mut answers = Answers(&mut self.bells);
        self.lane.push_on(&mut answers, &[id]).unwrap();
        if self.goes == Goes::Empty {
            self.lane.rings().unwrap().0.pop(&mut [0; 4]).unwrap();
        }
    }
}

/// The driver's end of the channel.
struct Answers<'a>(&'a mut Vec<Vec<u8>>);

impl Bells for Answers<'_> {
    fn ring(&mut self, bell: &[u8]) -> Result<(), Error> {
        self.0.push(bell.to_vec());
        Ok(())
    }
}

impl Line for Driver<'_> {
    fn wait(&mut self, until: u64) -> Result<(), Error> {
        if self.bells.is_empty() {
            self.now = until;
            return Err(Error::TimedOut);
        }
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
        let bell = self.bells.pop().ok_or(Error::WouldBlock)?;
        buffer[..bell.len()].copy_from_slice(&bell);
        Ok((bell.len(), None))
    }

    fn release(&mut self, _: u64) {}

    fn clock(&self) -> u64 {
        self.now
    }
}

impl Bells for Driver<'_> {
    fn ring(&mut self, bell: &[u8]) -> Result<(), Error> {
        assert_eq!(Bell::read(bell, None), Some(Bell::Kick));
        if self.goes == Goes::Full {
            return Err(Error::WouldBlock);
        }
        self.serve();
        Ok(())
    }
}

fn ask(lane: &Lane, driver: &mut Driver<'_>, request: [u8; 3]) -> Result<u8, Error> {
    lane.call_on(driver, LIMIT, &request, &mut [0; MESSAGE])
        .map(|answer| answer[0])
}

#[test]
fn a_bell_that_fails_never_lets_a_call_do_the_work_of_another() {
    let (memory, buffer) = (memory(), Cell::new(0));
    let [client, server] = ends(&memory);
    let mut driver = Driver::new(&server, &buffer);

    driver.goes = Goes::Full;
    buffer.set(0xaa);
    let refused = Err(Error::WouldBlock);
    assert_eq!(ask(&client, &mut driver, [1, WRITE, 0]), refused);
    assert_eq!(ask(&client, &mut driver, [2, FLUSH, 0]), refused);
    driver.goes = Goes::Well;

    buffer.set(0xbb);
    assert_eq!(ask(&client, &mut driver, [3, WRITE, 1]), Ok(3));
    assert_eq!((driver.disk, driver.flushed), ([0, 0xbb, 0, 0], false));
    buffer.set(0xcc);
    assert_eq!(ask(&client, &mut driver, [4, WRITE, 2]), Ok(4));
    assert_eq!(ask(&client, &mut driver, [5, FLUSH, 0]), Ok(5));
    assert_eq!((driver.disk, driver.flushed), ([0, 0xbb, 0xcc, 0], true));
}

#[test]
fn bells_that_fail_for_long_never_fill_the_ring() {
    let (memory, buffer) = (memory(), Cell::new(7));
    let [client, server] = ends(&memory);
    let mut driver = Driver::new(&server, &buffer);
    driver.goes = Goes::Full;
    for _ in 0..RING {
        let refused = client.push_on(&mut driver, &[1, WRITE, 0]);
        assert_eq!(refused, Err(Error::WouldBlock));
    }
    driver.goes = Goes::Well;
    assert_eq!(ask(&client, &mut driver, [2, WRITE, 3]), Ok(2));
    assert_eq!(driver.disk, [0, 0, 0, 7]);
}

#[test]
fn a_lane_whose_answer_never_came_takes_no_more_calls() {
    for (goes, failed) in [
        (Goes::Silent, Error::TimedOut),
        (Goes::Empty, Error::BadAddress),
    ] {
        let (memory, buffer) = (memory(), Cell::new(1));
        let [client, server] = ends(&memory);
        let mut driver = Driver::new(&server, &buffer);
        driver.goes = goes;
        assert!(!client.is_abandoned());
        assert_eq!(ask(&client, &mut driver, [1, WRITE, 0]), Err(failed));
        assert!(client.is_abandoned());

        driver.goes = Goes::Well;
        let later = ask(&client, &mut driver, [2, WRITE, 1]);
        assert_eq!(later, Err(Error::TimedOut));
        assert_eq!(driver.disk, [1, 0, 0, 0]);
    }
}

#[test]
fn a_message_too_long_is_refused_and_the_lane_goes_on() {
    let (memory, buffer) = (memory(), Cell::new(1));
    let [client, server] = ends(&memory);
    let mut driver = Driver::new(&server, &buffer);
    let long = [0; MESSAGE + 1];
    let mut reply = [0; MESSAGE];
    let refused = client.call_on(&mut driver, LIMIT, &long, &mut reply);
    assert_eq!(refused, Err(Error::WouldBlock));
    assert_eq!(ask(&client, &mut driver, [1, FLUSH, 0]), Ok(1));
}
