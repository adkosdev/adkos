//! The connections that a program opens, from the first look for the way there to
//! the end of its writing.

extern crate std;

use std::vec::Vec;

use adkos_net::peer::{GIVEN, OWN, SERVER, TcpPeer, tcp_of};
use adkos_net::{Address, FRAME, Limit, Stack};
use adkos_protocols::internet::{self, ConnectRequest, ConnectResponse, Failure as Refusal};
use adkos_protocols::tcp::{
    self, EndsRequest, EndsResponse, Failure, FinishRequest, FinishResponse,
};
use adkos_wire::Bytes;

use crate::internet_tests::{PROGRAM, Served};

const SYN: u8 = 2;
const FIN: u8 = 1;
const RST: u8 = 4;
/// Another machine of the network, whose place nobody knows.
const NEIGHBOUR: Address = [10, 0, 2, 9];

impl Served {
    /// A program that may have two connections, and no port.
    pub(crate) fn outgoing() -> Self {
        let mut served = Self::new();
        served.stack.grant(PROGRAM, Limit::new(2, 0));
        served
    }

    fn connect(&mut self, ip: &[u8], port: u16) -> Result<u64, Option<Refusal>> {
        let address = internet::Address::default().with_ip(Bytes(ip));
        let to = internet::Place::default()
            .with_address(address)
            .with_port(port);
        let request = internet::Request::Connect(ConnectRequest::default().with_to(to));
        let started = self.open::<ConnectResponse>(&request);
        started
            .map(|started| started.connection.raw() ^ 1)
            .map_err(Refusal::from_value)
    }

    /// Goes on with the connections after so many milliseconds, and returns the
    /// frames that go out.
    pub(crate) fn after(&mut self, milliseconds: u64) -> Vec<Vec<u8>> {
        self.now = self.now.saturating_add(milliseconds);
        let (len, _) = self.stack.tick(self.now, &mut [0; FRAME]);
        assert!(len <= FRAME);
        self.look(|| Some(7));
        core::mem::take(&mut self.out.frames)
    }

    pub(crate) fn ends(&mut self, on: u64) -> Result<[(Vec<u8>, u16); 2], Failure> {
        let request = tcp::Request::Ends(EndsRequest::default());
        let ends = self.ask_tcp::<EndsResponse<'_>>(on, &request);
        ends.map(|ends| [ends.here, ends.peer].map(|at| (at.address.ip.0.to_vec(), at.port)))
            .map_err(|code| Failure::from_value(code).unwrap())
    }

    fn finish(&mut self, on: u64) -> Result<(), Failure> {
        let request = tcp::Request::Finish(FinishRequest::default());
        let finished = self.ask_tcp::<FinishResponse>(on, &request);
        finished
            .map(drop)
            .map_err(|code| Failure::from_value(code).unwrap())
    }

    /// An open connection to the router.
    fn joined() -> (Self, u64, TcpPeer) {
        let mut served = Self::outgoing();
        let connection = served.connect(&SERVER, 80).unwrap();
        let frames = served.after(0);
        let peer = TcpPeer::take(&mut served.stack, &frames[0]).unwrap();
        (served, connection, peer)
    }
}

#[test]
fn a_connection_opens_and_both_sides_say_all() {
    let mut served = Served::outgoing();
    let connection = served.connect(&SERVER, 80).unwrap();
    assert!(!served.is_told(connection));
    assert_eq!(served.ends(connection), Err(Failure::Opening));
    let frames = served.after(0);
    assert_eq!(frames.len(), 1);
    assert_eq!(tcp_of(&frames[0]).unwrap().0, SYN);
    for early in [
        served.ends(connection).map(drop),
        served.read(connection, 9, false).map(drop),
        served.write(connection, b"early").map(drop),
        served.finish(connection),
    ] {
        assert_eq!(early, Err(Failure::Opening));
    }
    assert!(!served.is_told(connection));
    assert!(served.after(0).is_empty());
    let mut peer = TcpPeer::take(&mut served.stack, &frames[0]).unwrap();
    assert!(served.is_told(connection) && !served.is_told(connection));
    let [here, there] = served.ends(connection).unwrap();
    assert_eq!(there, (SERVER.to_vec(), 80));
    assert!(here.0 == GIVEN && here.1 >= 49152);
    assert_eq!(served.write(connection, b"question"), Ok(8));
    peer.hears(&mut served.stack, 8);
    assert_eq!(served.finish(connection), Ok(()));
    let last = served.out.frames.pop().unwrap();
    assert_eq!(tcp_of(&last).unwrap().0 & (FIN | RST), FIN);
    assert_eq!(served.finish(connection), Err(Failure::Closed));
    assert_eq!(served.write(connection, b"more"), Err(Failure::Closed));
    peer.hears(&mut served.stack, 1);
    peer.say(&mut served.stack, b"answer");
    peer.ends(&mut served.stack);
    assert_eq!(
        served.read(connection, 9, false),
        Ok((b"answer".to_vec(), true))
    );
    assert_eq!(served.write(connection, b"more"), Err(Failure::Closed));
    served.service().close(connection);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(2, 0));
}

#[test]
fn a_finished_connection_stays_open_to_be_read_until_it_closes() {
    let (mut served, connection, mut peer) = Served::joined();
    served.finish(connection).unwrap();
    peer.hears(&mut served.stack, 1);
    served.after(600_000);
    peer.say(&mut served.stack, b"late");
    assert_eq!(
        served.read(connection, 9, false),
        Ok((b"late".to_vec(), false))
    );
    served.out.frames.clear();
    served.service().close(connection);
    assert!(served.out.frames.is_empty());
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(1, 0));
    served.now += 60_000;
    let mut frame = [0; FRAME];
    let (len, _) = served.stack.tick(served.now, &mut frame);
    assert_eq!(tcp_of(&frame[..len]).unwrap().0, RST);
    served.sockets.settle(&mut served.stack);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(2, 0));
}

#[test]
fn what_the_peer_said_whole_is_whole_if_the_connection_breaks_after() {
    let (mut served, connection, mut peer) = Served::joined();
    peer.say(&mut served.stack, b"answer");
    peer.ends(&mut served.stack);
    served.write(connection, b"more").unwrap();
    peer.breaks_off(&mut served.stack);
    assert_eq!(
        served.read(connection, 3, false),
        Ok((b"ans".to_vec(), false))
    );
    assert_eq!(
        served.read(connection, 9, false),
        Ok((b"wer".to_vec(), true))
    );
    assert_eq!(served.read(connection, 9, false), Ok((Vec::new(), true)));
    assert_eq!(served.write(connection, b"more"), Err(Failure::Reset));
}

#[test]
fn one_who_waits_for_room_is_told_when_it_finishes() {
    let (mut served, connection, _) = Served::joined();
    assert!(served.is_told(connection));
    while served.write(connection, &[7; 4000]) != Ok(0) {}
    assert!(!served.is_told(connection));
    served.finish(connection).unwrap();
    assert!(served.is_told(connection) && !served.is_told(connection));
    assert_eq!(served.write(connection, b"more"), Err(Failure::Closed));
}

#[test]
fn a_program_that_ended_gets_its_share_back_at_once() {
    let (mut served, closing, mut peer) = Served::joined();
    let lent = served.connect(&SERVER, 80).unwrap();
    assert_eq!(served.after(0).len(), 1);
    served.service().close(closing);
    peer.hears(&mut served.stack, 1);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(0, 0));
    served.sockets.leave(&mut served.stack, PROGRAM + 1);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(0, 0));
    served.sockets.leave(&mut served.stack, PROGRAM);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(1, 0));
    assert_eq!(served.ends(lent), Err(Failure::Opening));
    served.service().close(lent);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(2, 0));
}

#[test]
fn a_connection_that_the_peer_does_not_take_says_so() {
    let mut served = Served::outgoing();
    let connection = served.connect(&SERVER, 81).unwrap();
    let frames = served.after(0);
    TcpPeer::reject(&mut served.stack, &frames[0]).unwrap();
    assert!(served.is_told(connection));
    assert_eq!(served.ends(connection), Err(Failure::Rejected));
    assert_eq!(served.read(connection, 9, false), Err(Failure::Rejected));
    assert!(!served.is_told(connection));
    served.service().close(connection);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(2, 0));
}

#[test]
fn a_connection_that_nobody_answers_times_out() {
    let mut served = Served::outgoing();
    let connection = served.connect(&SERVER, 80).unwrap();
    assert_eq!(served.after(0).len(), 1);
    for _ in 0..8 {
        served.after(1000);
        assert_eq!(served.ends(connection), Err(Failure::Opening));
    }
    served.after(1000);
    assert!(served.is_told(connection));
    assert_eq!(served.ends(connection), Err(Failure::TimedOut));
}

#[test]
fn a_machine_that_is_not_there_is_asked_for_three_times() {
    let mut served = Served::outgoing();
    let connection = served.connect(&NEIGHBOUR, 80).unwrap();
    for _ in 0..3 {
        let asked = served.after(0);
        assert_eq!(asked.len(), 1);
        assert!(tcp_of(&asked[0]).is_none());
        assert_eq!(served.due_in(), Some(1000));
        assert!(served.after(999).is_empty());
        assert!(!served.is_told(connection));
        served.now += 1;
    }
    assert!(served.after(0).is_empty());
    assert!(served.is_told(connection));
    assert_eq!(served.ends(connection), Err(Failure::Unreachable));
}

#[test]
fn without_a_network_it_waits_ten_seconds() {
    let mut served = Served::outgoing();
    served.stack = Stack::new(OWN, 1);
    served.stack.grant(PROGRAM, Limit::new(1, 0));
    let connection = served.connect(&SERVER, 80).unwrap();
    assert_eq!(served.due_in(), Some(10_000));
    assert!(served.after(9999).is_empty());
    assert_eq!(served.ends(connection), Err(Failure::Opening));
    assert!(served.after(1).is_empty());
    assert!(served.is_told(connection));
    assert_eq!(served.ends(connection), Err(Failure::NoNetwork));
}

#[test]
fn without_a_number_to_start_from_it_waits() {
    let mut served = Served::outgoing();
    let connection = served.connect(&SERVER, 80).unwrap();
    served.look(|| None);
    assert!(served.out.frames.is_empty());
    assert_eq!(served.ends(connection), Err(Failure::Opening));
    assert_eq!(served.due_in(), Some(0));
    assert_eq!(served.after(0).len(), 1);
    assert_eq!(served.due_in(), None);
}

#[test]
fn only_one_other_machine_can_be_connected_to() {
    let mut served = Served::outgoing();
    let odd: [&[u8]; 5] = [&[], &[0; 4], &[224, 0, 0, 1], &[255; 4], &[1, 2, 3]];
    for ip in odd {
        assert_eq!(served.connect(ip, 80), Err(Some(Refusal::Refused)));
    }
    assert_eq!(served.connect(&SERVER, 0), Err(Some(Refusal::Refused)));
    let elsewhere: [&[u8]; 4] = [&[1; 16], &[127, 0, 0, 1], &GIVEN, &[10, 0, 2, 255]];
    for ip in elsewhere {
        let connection = served.connect(ip, 80).unwrap();
        assert!(served.after(0).is_empty());
        assert!(served.is_told(connection));
        assert_eq!(served.ends(connection), Err(Failure::Unreachable));
        served.service().close(connection);
    }
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(2, 0));
}

#[test]
fn an_address_within_another_network_is_not_reached() {
    let mut served = Served::outgoing();
    let address = internet::Address::default()
        .with_ip(Bytes(&SERVER))
        .with_network(1);
    let to = internet::Place::default()
        .with_address(address)
        .with_port(80);
    let request = internet::Request::Connect(ConnectRequest::default().with_to(to));
    let started = served.open::<ConnectResponse>(&request).unwrap();
    let connection = started.connection.raw() ^ 1;
    assert!(served.after(0).is_empty());
    assert_eq!(served.ends(connection), Err(Failure::Unreachable));
}

#[test]
fn a_connection_that_the_stack_has_no_room_for_says_so() {
    let mut served = Served::outgoing();
    let connection = served.connect(&SERVER, 80).unwrap();
    let owner = served.sockets.connections[&connection].owner;
    served.stack.release(owner);
    assert!(served.after(0).is_empty());
    assert_eq!(served.ends(connection), Err(Failure::Full));
}

#[test]
fn connections_count_in_the_share_from_the_start() {
    let mut served = Served::outgoing();
    let looking = served.connect(&NEIGHBOUR, 80).unwrap();
    served.connect(&SERVER, 80).unwrap();
    assert_eq!(served.connect(&SERVER, 80), Err(Some(Refusal::Full)));
    served.service().close(looking);
    served.out.has_none = true;
    assert_eq!(served.connect(&SERVER, 80), Err(Some(Refusal::Full)));
    served.out.has_none = false;
    assert!(served.connect(&SERVER, 80).is_ok());
}

#[test]
fn one_that_closes_before_it_opens_is_broken_off() {
    let mut served = Served::outgoing();
    let connection = served.connect(&SERVER, 80).unwrap();
    served.after(0);
    served.service().close(connection);
    let last = served.out.frames.pop().unwrap();
    assert_eq!(tcp_of(&last).unwrap().0, RST);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(2, 0));
}
