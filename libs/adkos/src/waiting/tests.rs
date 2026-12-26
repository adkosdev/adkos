extern crate std;

use std::collections::VecDeque;
use std::vec::Vec;

use core::cell::Cell;

use super::{Line, next, unless_abandoned};
use crate::{Error, FOREVER, Patience};

const LIMIT: u64 = 1000;

/// What a peer does each time its caller looks.
#[derive(Clone, Copy)]
enum Does {
    Nothing,
    /// Sends a byte, with a handle or without.
    Sends(u8, Option<u64>),
    Closes,
    /// The machine stands still for this long.
    Stops(u64),
}

/// A peer that does what it is told and then the same thing for ever.
struct Peer {
    script: VecDeque<Does>,
    then: Does,
    waiting: Option<(u8, Option<u64>)>,
    closed: bool,
    now: u64,
    looks: u64,
    released: Vec<u64>,
}

impl Peer {
    fn new(script: &[Does], then: Does) -> Self {
        Self {
            script: script.iter().copied().collect(),
            then,
            waiting: None,
            closed: false,
            now: 5,
            looks: 0,
            released: Vec::new(),
        }
    }
}

impl Line for Peer {
    fn wait(&mut self, until: u64) -> Result<(), Error> {
        self.looks = self.looks.saturating_add(1);
        assert!(self.looks < 1_000_000, "the wait has no end");
        match self.script.pop_front().unwrap_or(self.then) {
            Does::Sends(byte, handle) => {
                self.waiting = Some((byte, handle));
                self.now = self.now.saturating_add(1);
            }
            Does::Closes => self.closed = true,
            Does::Nothing => {
                assert_ne!(until, FOREVER, "nothing would ever end this wait");
                self.now = self.now.max(until);
                return Err(Error::TimedOut);
            }
            Does::Stops(time) => {
                self.now = self.now.saturating_add(time);
                return Err(Error::TimedOut);
            }
        }
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
        if self.closed {
            return Err(Error::PeerClosed);
        }
        let (byte, handle) = self.waiting.take().ok_or(Error::WouldBlock)?;
        buffer[0] = byte;
        Ok((1, handle))
    }

    fn release(&mut self, handle: u64) {
        self.released.push(handle);
    }

    fn clock(&self) -> u64 {
        self.now
    }
}

/// Waits on `peer`, passing over the messages that are a 0.
fn wait(peer: &mut Peer, limit: u64) -> Result<(u8, Option<u64>), Error> {
    wait_as_part_of(&mut Patience::starting(FOREVER, 0), peer, limit)
}

fn wait_as_part_of(
    operation: &mut Patience,
    peer: &mut Peer,
    limit: u64,
) -> Result<(u8, Option<u64>), Error> {
    let mut buffer = [0xff; 4];
    let (len, handle) = next(peer, limit, operation, &mut buffer, |message| {
        message == [0]
    })?;
    assert_eq!(len, 1);
    Ok((buffer[0], handle))
}

#[test]
fn a_peer_that_never_answers_is_given_up_at_the_limit() {
    for limit in [1, 99, 100, 101, LIMIT, 10 * LIMIT, 1_000_000] {
        let mut peer = Peer::new(&[], Does::Nothing);
        assert_eq!(wait(&mut peer, limit), Err(Error::TimedOut));
        let waited = peer.now - 5;
        assert!((limit..limit + 100).contains(&waited), "{limit}: {waited}");
    }
}

#[test]
fn a_flood_of_messages_to_pass_over_ends_at_the_limit_too() {
    let mut peer = Peer::new(&[], Does::Sends(0, Some(7)));
    assert_eq!(wait(&mut peer, LIMIT), Err(Error::TimedOut));
    assert_eq!(peer.now - 5, LIMIT);
    assert_eq!(peer.released.len() as u64, LIMIT);
}

#[test]
fn an_answer_is_returned_with_its_handle_and_what_came_before_is_closed() {
    let script = [
        Does::Sends(0, Some(3)),
        Does::Nothing,
        Does::Sends(0, None),
        Does::Sends(9, Some(4)),
    ];
    for limit in [LIMIT, FOREVER] {
        let script = if limit == FOREVER {
            &script[2..]
        } else {
            &script[..]
        };
        let mut peer = Peer::new(script, Does::Nothing);
        assert_eq!(wait(&mut peer, limit), Ok((9, Some(4))));
        let closed: &[u64] = if limit == FOREVER { &[] } else { &[3] };
        assert_eq!(peer.released, closed);
    }
}

#[test]
fn an_answer_in_the_last_step_still_counts() {
    let mut script = [Does::Nothing; 10];
    script[9] = Does::Sends(9, None);
    let mut peer = Peer::new(&script, Does::Nothing);
    assert_eq!(wait(&mut peer, LIMIT), Ok((9, None)));
}

#[test]
fn a_closed_channel_ends_the_wait_at_once() {
    for limit in [LIMIT, FOREVER] {
        let mut peer = Peer::new(&[Does::Closes], Does::Nothing);
        assert_eq!(wait(&mut peer, limit), Err(Error::PeerClosed));
        assert_eq!(peer.looks, 1);
    }
}

#[test]
fn a_machine_that_stood_still_costs_the_wait_one_step() {
    let script = [Does::Stops(u64::MAX / 2), Does::Sends(9, None)];
    let mut peer = Peer::new(&script, Does::Nothing);
    assert_eq!(wait(&mut peer, LIMIT), Ok((9, None)));
}

#[test]
fn a_clock_at_its_end_leaves_the_wait_to_the_peer() {
    let script = [Does::Stops(u64::MAX), Does::Sends(0, None), Does::Closes];
    let mut peer = Peer::new(&script, Does::Nothing);
    assert_eq!(wait(&mut peer, LIMIT), Err(Error::PeerClosed));
}

#[test]
fn an_operation_of_many_answers_that_each_come_in_time_still_ends() {
    let mut operation = Patience::starting(LIMIT, 0);
    let slow = [Does::Nothing, Does::Nothing, Does::Sends(9, None)];
    let mut peer = Peer::new(&[], Does::Nothing);
    let answers = (0..1_000_000)
        .take_while(|_| {
            peer.script.extend(slow);
            wait_as_part_of(&mut operation, &mut peer, LIMIT).is_ok()
        })
        .count();
    assert_eq!(answers, 4);
    let mut late = Peer::new(&[], Does::Nothing);
    late.now = peer.now;
    let again = wait_as_part_of(&mut operation, &mut late, LIMIT);
    assert_eq!(again, Err(Error::TimedOut));
    assert_eq!(late.looks, 0);
}

#[test]
fn an_operation_ends_though_every_answer_comes_within_one_step() {
    let mut operation = Patience::starting(LIMIT, 0);
    let mut peer = Peer::new(&[], Does::Sends(9, None));
    let answers = (0..1_000_000)
        .take_while(|_| {
            peer.now += 89;
            wait_as_part_of(&mut operation, &mut peer, LIMIT).is_ok()
        })
        .count();
    assert_eq!(answers, 11);
}

#[test]
fn a_wait_without_a_limit_is_no_part_of_an_operation() {
    let mut operation = Patience::starting(1, 0);
    let script = [Does::Sends(0, None), Does::Sends(9, None)];
    let mut peer = Peer::new(&script, Does::Nothing);
    let answer = wait_as_part_of(&mut operation, &mut peer, FOREVER);
    assert_eq!(answer, Ok((9, None)));
}

#[test]
fn after_a_call_that_ran_out_of_time_no_other_is_made() {
    let abandoned = Cell::new(false);
    for result in [Ok(1), Err(Error::PeerClosed), Ok(2), Err(Error::TimedOut)] {
        assert_eq!(unless_abandoned(&abandoned, || result), result);
    }
    let made = Cell::new(false);
    let refused = unless_abandoned(&abandoned, || {
        made.set(true);
        Ok(())
    });
    assert_eq!((refused, made.get()), (Err(Error::TimedOut), false));
    assert!(abandoned.get());
}
