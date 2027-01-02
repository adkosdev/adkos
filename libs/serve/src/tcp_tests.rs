//! What a program may do with a port and the connections that come to it.

extern crate std;

use std::vec;
use std::vec::Vec;

use adkos_net::peer::{SERVER, TcpPeer, tcp_of};
use adkos_net::{BUFFER, FRAME, Limit};
use adkos_protocols::internet::{self, Failure as Refusal, ListenRequest, ListenResponse};
use adkos_protocols::tcp::{self, Failure, ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use adkos_protocols::tcp_listener::{self, AcceptRequest, AcceptResponse, PlaceRequest};
use adkos_wire::{Bytes, Header, MAX_MESSAGE, Wire, reply, status};

use crate::internet::{EPHEMERAL, Kind};
use crate::internet_tests::{PROGRAM, Served};

const FIN: u8 = 1;
const RST: u8 = 4;

impl Served {
    /// The channel that is kept and the port of a listener for so many
    /// `connections` at once.
    fn listen(&mut self, port: u16, connections: u32) -> Result<(u64, u16), Option<Refusal>> {
        let at = internet::Place::default().with_port(port);
        let asked = ListenRequest::default()
            .with_at(at)
            .with_connections(connections);
        self.ask_to_listen(asked)
    }

    fn ask_to_listen(&mut self, asked: ListenRequest<'_>) -> Result<(u64, u16), Option<Refusal>> {
        let opened = self.open::<ListenResponse>(&internet::Request::Listen(asked));
        let opened = opened.map(|opened| (opened.listener.raw() ^ 1, opened.port));
        opened.map_err(Refusal::from_value)
    }

    /// The channel that is kept of the next connection, and its peer.
    fn accept(&mut self, on: u64) -> Result<(u64, u16), tcp_listener::Failure> {
        let request = tcp_listener::Request::Accept(AcceptRequest::default());
        let taken = self.ask_listener(on, request);
        taken.map_err(|code| tcp_listener::Failure::from_value(code).unwrap())
    }

    fn ask_listener(&mut self, on: u64, request: tcp_listener::Request) -> Result<(u64, u16), u32> {
        let header = Self::header(tcp_listener::PROTOCOL, request.method());
        let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
        let answer = (0, &mut bytes[..], &mut handles[..]);
        let answered = self
            .service()
            .answer_listener(on, (&header, &request), answer);
        let (len, count) = answered.unwrap();
        let (head, body) = Header::decode(&bytes[..len]).unwrap();
        let taken = reply::<AcceptResponse<'_>>(&head, body, &handles[..count], 0).unwrap();
        taken.map(|taken| {
            assert_eq!(taken.peer.address.ip.0, SERVER);
            (taken.connection.raw() ^ 1, taken.peer.port)
        })
    }

    pub(crate) fn ask_tcp<'a, T: Wire<'a>>(
        &'a mut self,
        on: u64,
        request: &tcp::Request<'_>,
    ) -> Result<T, u32> {
        let header = Self::header(tcp::PROTOCOL, request.method());
        let mut bytes = [0; MAX_MESSAGE];
        let answered = self
            .service()
            .answer_tcp(on, (&header, request), (0, &mut bytes));
        let (len, _) = answered.unwrap();
        self.bytes = bytes;
        let (head, body) = Header::decode(&self.bytes[..len]).unwrap();
        reply(&head, body, &[], 0).unwrap()
    }

    pub(crate) fn read(
        &mut self,
        on: u64,
        most: u32,
        keep: bool,
    ) -> Result<(Vec<u8>, bool), Failure> {
        let asked = ReadRequest::default().with_most(most).with_keep(keep);
        let read = self.ask_tcp::<ReadResponse<'_>>(on, &tcp::Request::Read(asked));
        read.map(|read| (read.data.0.to_vec(), read.ended))
            .map_err(|code| Failure::from_value(code).unwrap())
    }

    pub(crate) fn write(&mut self, on: u64, data: &[u8]) -> Result<u32, Failure> {
        let asked = tcp::Request::Write(WriteRequest::default().with_data(Bytes(data)));
        let written = self.ask_tcp::<WriteResponse>(on, &asked);
        written
            .map(|written| written.written)
            .map_err(|code| Failure::from_value(code).unwrap())
    }

    /// The flags and data of the frames sent, which are forgotten.
    fn sent(&mut self) -> Vec<(u8, usize)> {
        let frames = self.out.frames.drain(..);
        frames
            .map(|frame| {
                tcp_of(&frame)
                    .map(|(flags, data)| (flags, data.len()))
                    .unwrap()
            })
            .collect()
    }

    /// A program with a share for two ports and two connections, one port open
    /// for one of them, and a connection that it took there.
    fn connected() -> (Self, u64, u64, TcpPeer) {
        let mut served = Self::new();
        served.stack.grant(PROGRAM, Limit::new(2, 2));
        let (listener, _) = served.listen(7, 1).unwrap();
        let peer = TcpPeer::open(&mut served.stack, 5000, 7).unwrap();
        let (connection, _) = served.accept(listener).unwrap();
        (served, listener, connection, peer)
    }
}

#[test]
fn a_port_takes_connections_and_each_is_a_channel() {
    let mut served = Served::new();
    served.stack.grant(PROGRAM, Limit::new(2, 2));
    let (listener, port) = served.listen(7, 2).unwrap();
    assert_eq!(port, 7);
    assert_eq!(served.accept(listener), Err(tcp_listener::Failure::None));
    let mut first = TcpPeer::open(&mut served.stack, 5000, 7).unwrap();
    let mut second = TcpPeer::open(&mut served.stack, 5001, 7).unwrap();
    first.say(&mut served.stack, b"one");
    second.say(&mut served.stack, b"two");
    let (one, from) = served.accept(listener).unwrap();
    let (two, other) = served.accept(listener).unwrap();
    assert_eq!((from, other), (5000, 5001));
    assert_eq!(served.read(one, 9, true), Ok((b"one".to_vec(), false)));
    assert_eq!(served.read(one, 2, false), Ok((b"on".to_vec(), false)));
    assert_eq!(served.read(one, 2, false), Ok((b"e".to_vec(), false)));
    assert_eq!(served.read(two, 9, false), Ok((b"two".to_vec(), false)));
    assert_eq!(served.read(two, 9, false), Ok((vec![], false)));
    assert_eq!(served.write(two, b"back"), Ok(4));
    assert_eq!(served.sent().pop().unwrap().1, 4);
    assert_eq!(served.read(99, 9, false), Err(Failure::Refused));
    assert_eq!(served.write(99, b"x"), Err(Failure::Refused));
    assert_eq!(served.accept(99), Err(tcp_listener::Failure::None));
}

#[test]
fn what_a_port_may_have_is_set_apart_until_the_last_connection_ends() {
    let (mut served, listener, connection, mut peer) = Served::connected();
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(1, 1));
    TcpPeer::open(&mut served.stack, 5001, 7).unwrap();
    assert_eq!(served.accept(listener), Err(tcp_listener::Failure::NoRoom));
    assert!(served.is_told(connection) && !served.is_told(listener));
    served.service().close(connection);
    assert_eq!(served.accept(listener), Err(tcp_listener::Failure::NoRoom));
    peer.hears(&mut served.stack, 1);
    peer.ends(&mut served.stack);
    assert!(served.is_told(listener) && !served.is_told(listener));
    let (next, _) = served.accept(listener).unwrap();
    served.service().close(listener);
    assert!(!served.stack.is_listening(7));
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(1, 1));
    assert_eq!(served.write(next, b"still"), Ok(5));
    served.service().close(next);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(1, 1));
    let mut now = 0;
    while served.stack.limit(PROGRAM) != Limit::new(2, 2) {
        now += 1000;
        assert!(now <= 60_000, "its share did not come back in a minute");
        served.stack.tick(now, &mut [0; FRAME]);
        served.sockets.settle(&mut served.stack);
    }
}

#[test]
fn a_port_is_of_one_listener_within_the_share() {
    let mut served = Served::new();
    served.stack.grant(PROGRAM, Limit::new(2, 2));
    served.seed = 0x1234_0000;
    for (connections, keep) in [(0, 0), (1, 1)] {
        let asked = ListenRequest::default()
            .with_connections(connections)
            .with_keep(keep);
        assert_eq!(served.ask_to_listen(asked), Err(Some(Refusal::Refused)));
    }
    for too_many in [3, 256, u32::MAX] {
        assert_eq!(served.listen(7, too_many), Err(Some(Refusal::Full)));
    }
    assert!(!served.stack.is_listening(7));
    assert_eq!(served.listen(0, 1).unwrap().1, EPHEMERAL + 0x1234);
    let (listener, _) = served.listen(7, 1).unwrap();
    assert_eq!(served.listen(7, 1), Err(Some(Refusal::InUse)));
    assert_eq!(served.listen(8, 1), Err(Some(Refusal::Full)));
    served.service().close(listener);
    served.out.has_none = true;
    assert_eq!(served.listen(7, 1), Err(Some(Refusal::Full)));
    assert!(!served.stack.is_listening(7));
    served.out.has_none = false;
    served.listen(7, 1).unwrap();
}

#[test]
fn connections_that_nobody_took_are_broken_off_with_their_port() {
    let (mut served, listener, connection, _) = Served::connected();
    TcpPeer::open(&mut served.stack, 5001, 7).unwrap();
    TcpPeer::open(&mut served.stack, 5002, 7).unwrap();
    served.out.frames.clear();
    served.service().close(listener);
    assert_eq!(served.sent(), [(RST, 0), (RST, 0)]);
    assert_eq!(served.write(connection, b"on"), Ok(2));
    assert!(TcpPeer::open(&mut served.stack, 5003, 7).is_none());
}

#[test]
fn a_connection_without_a_channel_stays_for_the_next_try() {
    let mut served = Served::new();
    served.stack.grant(PROGRAM, Limit::new(1, 1));
    let (listener, _) = served.listen(7, 1).unwrap();
    TcpPeer::open(&mut served.stack, 5000, 7).unwrap();
    served.out.has_none = true;
    assert_eq!(served.accept(listener), Err(tcp_listener::Failure::NoRoom));
    assert!(!served.is_told(listener));
    assert_eq!(served.due_in(), Some(1000));
    served.now += 999;
    assert!(!served.is_told(listener));
    served.now += 1;
    served.out.has_none = false;
    assert!(served.is_told(listener));
    assert_eq!(served.due_in(), None);
    let (connection, _) = served.accept(listener).unwrap();
    assert_eq!(served.due_in(), Some(0));
    assert!(served.is_told(connection));
    assert_eq!(served.due_in(), None);
}

#[test]
fn the_end_is_told_after_the_last_byte() {
    let (mut served, _, connection, mut peer) = Served::connected();
    peer.say(&mut served.stack, b"last");
    peer.ends(&mut served.stack);
    assert_eq!(
        served.read(connection, 3, false),
        Ok((b"las".to_vec(), false))
    );
    assert_eq!(served.read(connection, 3, true), Ok((b"t".to_vec(), true)));
    assert_eq!(served.read(connection, 3, false), Ok((b"t".to_vec(), true)));
    assert_eq!(served.read(connection, 3, false), Ok((vec![], true)));
    assert_eq!(served.write(connection, b"answer"), Ok(6));
    assert_eq!(served.read(connection, 0, false), Err(Failure::Refused));
    served.out.frames.clear();
    served.service().close(connection);
    assert_eq!(served.sent().pop().unwrap().0 & (FIN | RST), FIN);
}

#[test]
fn a_connection_broken_off_says_how_once_all_is_read() {
    let (mut served, _, connection, mut peer) = Served::connected();
    served.is_told(connection);
    peer.say(&mut served.stack, b"last");
    peer.breaks_off(&mut served.stack);
    assert_eq!(served.write(connection, b"x"), Err(Failure::Reset));
    assert_eq!(
        served.read(connection, 9, false),
        Ok((b"last".to_vec(), false))
    );
    assert!(served.is_told(connection) && !served.is_told(connection));
    assert_eq!(served.read(connection, 9, false), Err(Failure::Reset));
    let (mut served, _, connection, _) = Served::connected();
    served.is_told(connection);
    served.write(connection, b"nobody").unwrap();
    for second in 1..=10 {
        served.stack.tick(second * 1000, &mut [0; FRAME]);
    }
    assert_eq!(served.read(connection, 9, false), Err(Failure::TimedOut));
    assert_eq!(served.write(connection, b"x"), Err(Failure::TimedOut));
}

#[test]
fn what_is_left_to_read_breaks_the_connection_off_when_it_closes() {
    let (mut served, _, connection, mut peer) = Served::connected();
    peer.say(&mut served.stack, b"unread");
    served.out.frames.clear();
    served.service().close(connection);
    assert_eq!(served.sent(), [(RST, 0)]);
}

#[test]
fn a_write_takes_what_there_is_room_for_and_half_of_it_is_told() {
    let (mut served, _, connection, mut peer) = Served::connected();
    assert!(served.is_told(connection));
    let data = [7; 4000];
    let all = u32::try_from(BUFFER).unwrap();
    for _ in 0..4 {
        assert_eq!(served.write(connection, &data), Ok(4000));
        assert!(!served.is_told(connection));
    }
    assert!(!served.is_told(connection));
    assert_eq!(served.write(connection, &data), Ok(all - 16_000));
    assert_eq!(served.write(connection, &data), Ok(0));
    let sizes: Vec<usize> = served.sent().into_iter().map(|(_, len)| len).collect();
    assert_eq!(sizes.iter().sum::<usize>(), BUFFER);
    assert_eq!(sizes[..3], [1460, 1460, 1080]);
    peer.hears(&mut served.stack, all / 2 - 1);
    assert!(!served.is_told(connection));
    peer.hears(&mut served.stack, 1);
    assert!(served.is_told(connection) && !served.is_told(connection));
    assert_eq!(served.write(connection, &data), Ok(4000));
}

#[test]
fn a_client_is_told_of_bytes_only_after_it_read_fewer_than_it_asked_for() {
    let (mut served, _, connection, mut peer) = Served::connected();
    assert!(served.is_told(connection));
    peer.say(&mut served.stack, b"12345");
    assert!(!served.is_told(connection));
    served.read(connection, 2, false).unwrap();
    assert!(!served.is_told(connection));
    served.read(connection, 4, false).unwrap();
    assert!(!served.is_told(connection));
    peer.say(&mut served.stack, b"6");
    assert!(served.is_told(connection) && !served.is_told(connection));
    served.read(connection, 4, false).unwrap();
    peer.ends(&mut served.stack);
    assert!(served.is_told(connection));
    assert_eq!(served.read(connection, 4, false), Ok((vec![], true)));
    assert!(!served.is_told(connection));
}

#[test]
fn bytes_that_a_client_kept_are_not_news() {
    let (mut served, _, connection, mut peer) = Served::connected();
    assert!(served.is_told(connection));
    peer.say(&mut served.stack, b"abc");
    for _ in 0..2 {
        assert_eq!(
            served.read(connection, 9, true),
            Ok((b"abc".to_vec(), false))
        );
        assert!(!served.is_told(connection));
    }
    peer.say(&mut served.stack, b"d");
    assert!(served.is_told(connection));
    served.read(connection, 9, true).unwrap();
    served.read(connection, 3, false).unwrap();
    assert!(!served.is_told(connection));
    served.read(connection, 1, false).unwrap();
    peer.say(&mut served.stack, b"e");
    assert!(served.is_told(connection));
    served.read(connection, 9, true).unwrap();
    peer.breaks_off(&mut served.stack);
    assert!(served.is_told(connection));
    assert_eq!(served.read(connection, 9, true), Err(Failure::Reset));
    assert_eq!(served.read(connection, 1, true), Ok((b"e".to_vec(), false)));
    assert_eq!(
        served.read(connection, 9, false),
        Ok((b"e".to_vec(), false))
    );
}

#[test]
fn a_closed_connection_keeps_its_share_a_minute_at_most() {
    let (mut served, listener, connection, mut peer) = Served::connected();
    assert_eq!(served.write(connection, &[7; 100]), Ok(100));
    served.service().close(connection);
    let mut frame = [0; FRAME];
    for second in 1..60 {
        if second % 7 == 0 {
            peer.hears(&mut served.stack, 1);
        }
        let (len, event) = served.stack.tick(second * 1000, &mut frame);
        assert_eq!(event, None);
        assert!(len == 0 || tcp_of(&frame[..len]).unwrap().0 & RST == 0);
    }
    TcpPeer::open(&mut served.stack, 5001, 7).unwrap();
    assert_eq!(served.accept(listener), Err(tcp_listener::Failure::NoRoom));
    let (len, _) = served.stack.tick(60_000, &mut frame);
    assert_eq!(tcp_of(&frame[..len]).unwrap().0, RST);
    assert!(served.accept(listener).is_ok());
}

#[test]
fn a_closed_connection_is_looked_at_again_when_its_minute_ends() {
    let (mut served, _, connection, mut peer) = Served::connected();
    served.service().close(connection);
    assert_eq!(served.stack.due(), Some(1000));
    peer.hears(&mut served.stack, 1);
    assert_eq!(served.stack.due(), Some(60_000));
}

#[test]
fn what_comes_after_the_close_breaks_the_connection_off() {
    let (mut served, _, connection, mut peer) = Served::connected();
    served.service().close(connection);
    let answer = peer.say(&mut served.stack, b"never read");
    assert_eq!(tcp_of(&answer).unwrap().0, RST);
}

#[test]
fn other_calls_are_unknown_methods() {
    let (mut served, listener, connection, _) = Served::connected();
    let place = tcp_listener::Request::Place(PlaceRequest::default());
    let answer = served.ask_listener(listener, place);
    assert_eq!(answer, Err(status::UNKNOWN_METHOD));
    let options = tcp::Request::Options(tcp::OptionsRequest::default());
    let answer = served.ask_tcp::<WriteResponse>(connection, &options);
    assert_eq!(answer.map(drop), Err(status::UNKNOWN_METHOD));
}

#[test]
fn owners_are_known_until_their_last_connection_ends() {
    let (mut served, listener, connection, peer) = Served::connected();
    let (quiet, _) = served.listen(8, 1).unwrap();
    let owner = served.sockets.listeners[&listener].owner;
    let other = served.sockets.listeners[&quiet].owner;
    let held = |served: &Served| [owner, other, other + 1].map(|owner| served.sockets.has(owner));
    assert_eq!(held(&served), [true, true, false]);
    let kinds = [listener, connection, quiet, 99].map(|channel| served.sockets.kind(channel));
    let port = Some(Kind::Listener);
    assert_eq!(kinds, [port, Some(Kind::Connection), port, None]);
    assert_eq!(served.sockets.channels().count(), 3);
    served.service().close(listener);
    assert_eq!(held(&served), [true, true, false]);
    served.sockets.ending.clear();
    assert_eq!(held(&served), [true, true, false]);
    served.sockets.ending.push(owner);
    peer.breaks_off(&mut served.stack);
    served.service().close(connection);
    assert_eq!(held(&served), [false, true, false]);
    served.stack.grant(PROGRAM, Limit::new(2, 2));
    let bound = internet::BindRequest::default();
    let bound = served.open::<internet::BindResponse>(&internet::Request::Bind(bound));
    let socket = bound.unwrap().socket.raw() ^ 1;
    assert_eq!(served.sockets.kind(socket), Some(Kind::Udp));
    let owner = served.sockets.udp[&socket].owner;
    assert!(served.sockets.has(owner));
}
