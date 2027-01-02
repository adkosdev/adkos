//! What a program may do with a socket that `internet` opens, and what it is
//! refused.
#![expect(clippy::arithmetic_side_effects, reason = "small numbers of a test")]

extern crate std;

use core::cell::Cell;
use std::vec;
use std::vec::Vec;

use adkos_net::peer::{GIVEN, ROUTER, SERVER, leased, udp_frame};
use adkos_net::{Address, DATAGRAM, FRAME, Lease, Limit, Stack};
use adkos_protocols::internet::{
    self, BindRequest, BindResponse, Failure as Refusal, LendRequest, LendResponse, Share,
};
use adkos_protocols::udp::{
    self, Burst, Congestion, Failure, MostRequest, Place, ReceiveRequest, ReceiveResponse, Request,
    SendRequest, SendResponse,
};
use adkos_wire::{Bytes, Header, Kind, MAX_MESSAGE, Wire, reply, status};

use crate::directory::Pairs;
use crate::internet::{EPHEMERAL, Link, Opener, Service, Sockets, needs_network};
use crate::resolver::Resolver;
use crate::udp::{ASKING, MAX_ASKED, MAX_BURST, peer};

pub(crate) const PROGRAM: u16 = 1;
/// The port that names are asked from.
pub(crate) const ASKS_FROM: u16 = 50_000;
const UNKNOWN: Address = [10, 0, 2, 9];
const ANY: &[u8] = &[];

/// Channels by number, the one given after the one kept, and the frames sent.
#[derive(Default)]
pub(crate) struct Out {
    made: u64,
    closed: Vec<u64>,
    pub has_none: bool,
    pub frames: Vec<Vec<u8>>,
}

impl Pairs for Out {
    fn pair(&mut self) -> Option<[u64; 2]> {
        self.made += 2;
        (!self.has_none).then_some([self.made, self.made + 1])
    }

    fn close(&mut self, end: u64) {
        self.closed.push(end);
    }
}

impl Link for Out {
    fn send(&mut self, frame: &[u8]) {
        self.frames.push(frame.to_vec());
    }
}

pub(crate) struct Served {
    pub stack: Stack,
    pub sockets: Sockets,
    pub out: Out,
    pub resolver: Resolver,
    pub now: u64,
    pub seed: u32,
    pub lends: Result<(), Refusal>,
    opened: u16,
    pub bytes: [u8; MAX_MESSAGE],
}

impl Served {
    /// A program that may have two ports, on a stack with an address that knows
    /// where its router is.
    pub(crate) fn new() -> Self {
        let mut stack = leased(Limit::new(0, 2));
        stack.receive(&udp_frame((SERVER, GIVEN), (1, 1), b""), &mut [0; FRAME]);
        let mut resolver = Resolver::new(&mut stack, ASKS_FROM).unwrap();
        resolver.server = Some((SERVER, 53));
        Self {
            stack,
            sockets: Sockets::default(),
            out: Out::default(),
            resolver,
            now: 5000,
            seed: 0,
            lends: Ok(()),
            opened: 100,
            bytes: [0; MAX_MESSAGE],
        }
    }

    pub(crate) fn header(protocol: u32, method: u32) -> Header {
        Header {
            kind: Kind::Request,
            protocol,
            method,
            transaction: 9,
        }
    }

    pub(crate) fn service(&mut self) -> Service<'_, Out> {
        Service {
            stack: &mut self.stack,
            sockets: &mut self.sockets,
            pairs: &mut self.out,
            now: self.now,
        }
    }

    /// Goes on with the connections that look for their way.
    pub(crate) fn look(&mut self, seed: impl FnMut() -> Option<u32>) {
        let mut service = Service {
            stack: &mut self.stack,
            sockets: &mut self.sockets,
            pairs: &mut self.out,
            now: self.now,
        };
        service.look(&self.resolver, seed);
    }

    pub(crate) fn open<T: for<'a> Wire<'a>>(
        &mut self,
        request: &internet::Request<'_>,
    ) -> Result<T, u32> {
        self.opened += 1;
        let opener = Opener {
            owner: PROGRAM,
            socket: self.opened,
            seed: self.seed,
            lends: self.lends,
        };
        let header = Self::header(internet::PROTOCOL, request.method());
        let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
        let answer = (0, &mut bytes[..], &mut handles[..]);
        let answered = self.service().answer(opener, (&header, request), answer);
        let (len, count) = answered.unwrap();
        let (head, body) = Header::decode(&bytes[..len]).unwrap();
        reply::<T>(&head, body, &handles[..count], 0).unwrap()
    }

    fn internet(&mut self, request: &internet::Request<'_>) -> Result<(u64, u16), u32> {
        let bound = self.open::<BindResponse>(request);
        bound.map(|bound| (bound.socket.raw() - 1, bound.port))
    }

    /// The channel that is kept and the port of a socket bound there.
    fn bind(&mut self, ip: &[u8], port: u16) -> Result<(u64, u16), Option<Refusal>> {
        let address = internet::Address::default().with_ip(Bytes(ip));
        let at = internet::Place::default()
            .with_address(address)
            .with_port(port);
        let request = internet::Request::Bind(BindRequest::default().with_at(at));
        self.internet(&request).map_err(Refusal::from_value)
    }

    fn ask<'a, T: Wire<'a>>(&'a mut self, on: u64, request: &Request<'_>) -> Result<T, u32> {
        let header = Self::header(udp::PROTOCOL, request.method());
        let mut bytes = [0; MAX_MESSAGE];
        let answered = self
            .service()
            .answer_udp(on, (&header, request), (0, &mut bytes));
        let (len, _) = answered.unwrap();
        self.bytes = bytes;
        let (head, body) = Header::decode(&self.bytes[..len]).unwrap();
        reply(&head, body, &[], 0).unwrap()
    }

    fn send(&mut self, on: u64, burst: Burst<'_>, data: &[u8]) -> Result<(), Failure> {
        let asked = SendRequest::default()
            .with_burst(burst)
            .with_data(Bytes(data));
        let sent = self.ask::<SendResponse>(on, &Request::Send(asked));
        sent.map(drop)
            .map_err(|code| Failure::from_value(code).unwrap())
    }

    fn receive(&mut self, on: u64, keep: bool) -> Result<ReceiveResponse<'_>, Failure> {
        let asked = Request::Receive(ReceiveRequest::default().with_keep(keep));
        let taken = self.ask(on, &asked);
        taken.map_err(|code| Failure::from_value(code).unwrap())
    }

    /// A message from the router to `port`.
    fn arrives(&mut self, port: u16, data: &[u8]) {
        let frame = udp_frame((SERVER, GIVEN), (4000, port), data);
        self.stack.receive(&frame, &mut [0; FRAME]);
    }

    /// In how many milliseconds the sockets have something to do, if nothing
    /// comes before.
    pub(crate) fn due_in(&self) -> Option<u64> {
        let due = self.sockets.due(&self.stack, self.now);
        due.map(|due| due.saturating_sub(self.now))
    }

    /// Whether the client of `on` is told to try again.
    pub(crate) fn is_told(&mut self, on: u64) -> bool {
        let told = Cell::new(false);
        let (stack, now) = (&self.stack, self.now);
        self.sockets.tell(stack, now, |channel, _| {
            told.set(told.get() || channel == on);
            channel == on
        });
        told.get()
    }
}

fn to(ip: &[u8], port: u16) -> Burst<'_> {
    let address = udp::Address::default().with_ip(Bytes(ip));
    let peer = Place::default().with_address(address).with_port(port);
    Burst::default().with_peer(peer)
}

#[test]
fn a_socket_receives_what_comes_to_its_port_and_answers_it() {
    let mut served = Served::new();
    let (socket, port) = served.bind(ANY, 7).unwrap();
    assert_eq!((served.sockets.udp[&socket].owner, port), (101, 7));
    served.arrives(7, b"hello");
    served.arrives(7, b"");
    for keep in [true, false] {
        let taken = served.receive(socket, keep).unwrap();
        assert_eq!((taken.data.0, taken.dropped), (&b"hello"[..], 0));
        assert_eq!(
            (taken.burst.peer, taken.burst.here.ip.0),
            (to(&SERVER, 4000).peer, &GIVEN[..])
        );
    }
    assert_eq!(served.receive(socket, false).unwrap().data.0, b"");
    assert_eq!(served.receive(socket, false), Err(Failure::None));
    assert_eq!(served.send(socket, to(&SERVER, 4000), b"back"), Ok(()));
    let frame = &served.out.frames[0];
    assert_eq!((&frame[..6], &frame[42..]), (&ROUTER[..], &b"back"[..]));
    assert_eq!(
        (&frame[26..30], &frame[34..38]),
        (&GIVEN[..], &[0, 7, 15, 160][..])
    );
}

#[test]
fn what_had_no_room_is_counted_in_the_next_answer() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    let frame = udp_frame((SERVER, GIVEN), (4000, 7), &[1; DATAGRAM]);
    let mut out = [0; FRAME];
    for _ in 0..adkos_net::MAX_WAITING / DATAGRAM {
        served.stack.receive(&frame, &mut out);
    }
    let lost = served.receive(socket, true).unwrap().dropped;
    assert!(lost > 0);
    assert_eq!(served.receive(socket, false).unwrap().dropped, 0);
}

#[test]
fn a_port_is_of_one_socket_until_it_closes() {
    let mut served = Served::new();
    let (first, _) = served.bind(&[0; 4], 7).unwrap();
    assert_eq!(served.bind(ANY, 7), Err(Some(Refusal::InUse)));
    let (second, _) = served.bind(&GIVEN, 8).unwrap();
    assert_eq!(served.bind(ANY, 9), Err(Some(Refusal::Full)));
    assert_eq!(served.bind(ANY, 0), Err(Some(Refusal::Full)));
    served.arrives(7, b"lost");
    served.service().close(first);
    served.service().close(77);
    assert_eq!(served.out.closed, [first, 77]);
    let (again, _) = served.bind(ANY, 7).unwrap();
    assert_eq!(served.receive(again, false), Err(Failure::None));
    assert_eq!(served.receive(first, false), Err(Failure::Refused));
    assert_eq!(served.sockets.udp.len(), 2);
    assert!(served.sockets.udp.contains_key(&second));
}

#[test]
fn a_socket_outlives_who_opened_it_and_gives_its_share_back() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(0, 1));
    served.stack.lend(0, 50, Limit::NONE);
    served.sockets.leave(&mut served.stack, PROGRAM);
    assert_eq!(served.send(socket, to(&SERVER, 1), b"on"), Ok(()));
    served.service().close(socket);
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(0, 2));
}

#[test]
fn without_a_channel_to_give_nothing_is_bound() {
    let mut served = Served::new();
    served.out.has_none = true;
    assert_eq!(served.bind(ANY, 7), Err(Some(Refusal::Full)));
    assert!(!served.stack.is_bound(7));
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(0, 2));
}

#[test]
fn any_port_is_a_free_one_past_the_known_ones() {
    let mut served = Served::new();
    served.seed = u32::MAX;
    assert_eq!(served.bind(ANY, 0).unwrap().1, u16::MAX);
    assert_eq!(served.bind(ANY, 0).unwrap().1, EPHEMERAL);
    let mut served = Served::new();
    served.seed = 0x1234_0000;
    assert_eq!(served.bind(ANY, 0).unwrap().1, EPHEMERAL + 0x1234);
    assert_eq!(served.bind(ANY, 0).unwrap().1, EPHEMERAL + 0x1235);
}

#[test]
fn a_socket_is_only_at_an_address_of_this_machine() {
    let mut served = Served::new();
    for other in [&SERVER[..], &[127, 0, 0, 1], &[0; 16]] {
        assert_eq!(served.bind(other, 7), Err(Some(Refusal::NotHere)));
    }
    assert_eq!(served.bind(&[0; 3], 7), Err(Some(Refusal::Refused)));
    let address = internet::Address::default().with_network(1);
    let at = internet::Place::default().with_address(address);
    let request = internet::Request::Bind(BindRequest::default().with_at(at));
    assert_eq!(served.internet(&request), Err(Refusal::NotHere.value()));
    assert!(served.sockets.channels().next().is_none());
}

#[test]
fn what_is_not_served_yet_is_an_unknown_method() {
    let mut served = Served::new();
    let request = internet::Request::State(internet::StateRequest::default());
    assert_eq!(served.internet(&request), Err(status::UNKNOWN_METHOD));
    let (socket, _) = served.bind(ANY, 7).unwrap();
    let most = Request::Most(MostRequest::default());
    let answer = served.ask::<SendResponse>(socket, &most);
    assert_eq!(answer.map(drop), Err(status::UNKNOWN_METHOD));
}

#[test]
fn a_message_goes_only_to_one_machine_that_there_is_a_way_to() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    let everyone_here = [10, 0, 2, 255];
    for refused in [
        to(&[255; 4], 1),
        to(&everyone_here, 1),
        to(&[224, 0, 0, 1], 1),
        to(&[0; 4], 1),
        to(ANY, 1),
        to(&[1; 5], 1),
        to(&SERVER, 0),
        to(&SERVER, 1).with_congestion(Congestion::Sensitive),
        to(&SERVER, 1).with_here(to(&SERVER, 1).peer.address),
    ] {
        assert_eq!(served.send(socket, refused, b"x"), Err(Failure::Refused));
    }
    for nowhere in [&[127, 0, 0, 1][..], &GIVEN, &[1; 16]] {
        let sent = served.send(socket, to(nowhere, 1), b"x");
        assert_eq!(sent, Err(Failure::Unreachable));
    }
    let mut elsewhere = to(&SERVER, 1);
    elsewhere.peer.address.network = 1;
    let sent = served.send(socket, elsewhere, b"x");
    assert_eq!(sent, Err(Failure::Unreachable));
    let later = SendRequest::default()
        .with_burst(to(&SERVER, 1))
        .with_at(Some(1));
    let sent = served.ask::<SendResponse>(socket, &Request::Send(later));
    assert_eq!(sent.map(drop), Err(Failure::Refused.value()));
    assert!(served.out.frames.is_empty());
    let from_here = to(&SERVER, 1).with_here(to(&GIVEN, 1).peer.address);
    assert_eq!(served.send(socket, from_here, b"x"), Ok(()));
    assert_eq!(served.send(socket, to(&[9, 9, 9, 255], 1), b"x"), Ok(()));
    assert_eq!(served.out.frames.len(), 2);
}

#[test]
fn a_burst_is_sent_in_messages_of_its_size() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    let sizes = |served: &mut Served, each, data: &[u8]| {
        served.out.frames.clear();
        let sent = served.send(socket, to(&SERVER, 1).with_each(each), data);
        sent.map(|()| {
            let frames = served.out.frames.iter();
            frames.map(|frame| frame.len() - 42).collect::<Vec<_>>()
        })
    };
    assert_eq!(sizes(&mut served, 0, b""), Ok(vec![0]));
    assert_eq!(sizes(&mut served, 9, b""), Ok(vec![0]));
    assert_eq!(sizes(&mut served, 4, &[1; 10]), Ok(vec![4, 4, 2]));
    assert_eq!(sizes(&mut served, 4, &[1; 8]), Ok(vec![4, 4]));
    assert_eq!(sizes(&mut served, u16::MAX, &[1; 8]), Ok(vec![8]));
    assert_eq!(sizes(&mut served, 1, &[1; MAX_BURST]), Ok(vec![1; 64]));
    let most = vec![1; DATAGRAM];
    assert_eq!(sizes(&mut served, 0, &most), Ok(vec![DATAGRAM]));
    let long = vec![1; DATAGRAM + 1];
    for (each, data) in [(0, &long), (u16::MAX, &long), (1, &vec![1; MAX_BURST + 1])] {
        assert_eq!(sizes(&mut served, each, data), Err(Failure::TooLong));
        assert!(served.out.frames.is_empty());
    }
}

#[test]
fn a_client_is_told_once_when_a_message_waits_after_it_found_none() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    assert!(served.is_told(socket) && !served.is_told(socket));
    served.arrives(7, b"unasked");
    assert!(!served.is_told(socket));
    served.receive(socket, false).unwrap();
    assert_eq!(served.receive(socket, false), Err(Failure::None));
    assert!(!served.is_told(socket));
    served.arrives(7, b"asked");
    let held = served.sockets.udp.get_mut(&socket).unwrap();
    let takes_nothing = || false;
    held.tell(&served.stack, served.now, takes_nothing);
    assert!(served.is_told(socket) && !served.is_told(socket));
}

#[test]
fn a_machine_is_asked_where_it_is_and_the_client_told_when_it_answers() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    assert_eq!(served.due_in(), Some(0));
    served.is_told(socket);
    assert_eq!(served.due_in(), None);
    let sent = served.send(socket, to(&UNKNOWN, 1), b"x");
    assert_eq!(sent, Err(Failure::Full));
    let question = &served.out.frames[0];
    assert_eq!((question.len(), &question[38..42]), (42, &UNKNOWN[..]));
    assert!(!served.is_told(socket));
    let here = udp_frame((UNKNOWN, GIVEN), (1, 1), b"");
    served.stack.receive(&here, &mut [0; FRAME]);
    assert!(served.is_told(socket));
    assert_eq!(served.send(socket, to(&UNKNOWN, 1), b"x"), Ok(()));
}

#[test]
fn a_machine_that_does_not_answer_is_out_of_reach() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    served.is_told(socket);
    let send = |served: &mut Served, ip| served.send(socket, to(ip, 1), b"x");
    assert_eq!(send(&mut served, &UNKNOWN), Err(Failure::Full));
    assert_eq!(served.due_in(), Some(ASKING));
    served.now += ASKING - 1;
    assert!(!served.is_told(socket));
    assert_eq!(send(&mut served, &UNKNOWN), Err(Failure::Full));
    assert_eq!(served.due_in(), Some(1));
    served.now += 1;
    assert_eq!(served.due_in(), Some(0));
    assert!(served.is_told(socket) && !served.is_told(socket));
    assert_eq!(served.due_in(), None);
    assert_eq!(send(&mut served, &UNKNOWN), Err(Failure::Unreachable));
    assert_eq!(send(&mut served, &UNKNOWN), Err(Failure::Full));
    served.now += ASKING;
    assert!(served.is_told(socket));
    served.now += ASKING - 1;
    assert_eq!(send(&mut served, &UNKNOWN), Err(Failure::Unreachable));
}

#[test]
fn a_machine_that_did_not_answer_long_ago_is_asked_again() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    let first = served.send(socket, to(&UNKNOWN, 1), b"x");
    served.now += 2 * ASKING;
    let later = served.send(socket, to(&UNKNOWN, 1), b"x");
    assert_eq!((first, later), (Err(Failure::Full), Err(Failure::Full)));
    assert_eq!(served.out.frames.len(), 2);
}

#[test]
fn a_machine_out_of_reach_is_told_apart_from_the_others() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    served.is_told(socket);
    let send = |served: &mut Served, ip| served.send(socket, to(ip, 1), b"x");
    let other = [10, 0, 2, 10];
    assert_eq!(send(&mut served, &UNKNOWN), Err(Failure::Full));
    assert_eq!(send(&mut served, &SERVER), Ok(()));
    assert!(!served.is_told(socket));
    served.now += ASKING / 2;
    assert_eq!(send(&mut served, &other), Err(Failure::Full));
    served.now += ASKING / 2;
    assert!(served.is_told(socket) && !served.is_told(socket));
    assert_eq!(send(&mut served, &other), Err(Failure::Full));
    assert_eq!(send(&mut served, &UNKNOWN), Err(Failure::Unreachable));
    served.now += ASKING / 2;
    assert!(served.is_told(socket));
    assert_eq!(send(&mut served, &other), Err(Failure::Unreachable));
}

#[test]
fn nothing_is_sent_to_port_zero() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    for ip in [&SERVER, &UNKNOWN, &GIVEN] {
        let sent = served.send(socket, to(ip, 0), b"x");
        assert_eq!(sent, Err(Failure::Refused));
    }
}

#[test]
fn a_socket_remembers_max_asked_machines() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    let send = |served: &mut Served, last| served.send(socket, to(&[10, 0, 2, last], 1), b"x");
    for last in 100..=100 + u8::try_from(MAX_ASKED).unwrap() {
        assert_eq!(send(&mut served, last), Err(Failure::Full));
    }
    served.now += ASKING;
    assert_eq!(send(&mut served, 101), Err(Failure::Unreachable));
    assert_eq!(send(&mut served, 100), Err(Failure::Full));
}

#[test]
fn a_socket_that_asks_for_every_machine_remembers_the_last_max_asked() {
    let mut served = Served::new();
    let (socket, _) = served.bind(ANY, 7).unwrap();
    let send = |served: &mut Served, last| served.send(socket, to(&[10, 0, 2, last], 1), b"x");
    for last in 16..u8::MAX {
        assert_eq!(send(&mut served, last), Err(Failure::Full));
    }
    served.now += ASKING;
    let first = u8::MAX - u8::try_from(MAX_ASKED).unwrap();
    for last in first..u8::MAX {
        assert_eq!(send(&mut served, last), Err(Failure::Unreachable));
    }
    assert_eq!(send(&mut served, first - 1), Err(Failure::Full));
}

#[test]
fn a_program_has_one_share_of_ports_however_it_opens_them() {
    let mut served = Served::new();
    assert!(served.stack.bind(PROGRAM, 1) && served.stack.bind(PROGRAM, 2));
    assert_eq!(served.bind(ANY, 7), Err(Some(Refusal::Full)));
    served.stack.unbind(PROGRAM, 1);
    served.bind(ANY, 7).unwrap();
    assert!(!served.stack.bind(PROGRAM, 1));
}

#[test]
fn a_network_of_two_has_no_address_for_everyone() {
    let network = |mask| Lease {
        address: [10, 0, 2, 14],
        mask,
        router: SERVER,
        server: SERVER,
        dns: SERVER,
    };
    let other = to(&[10, 0, 2, 15], 1).peer;
    for (last, answer) in [
        (252, Err(Failure::Refused)),
        (254, Ok(([10, 0, 2, 15], 1))),
        (255, Ok(([10, 0, 2, 15], 1))),
    ] {
        assert_eq!(peer(&other, network([255, 255, 255, last])), answer);
    }
}

#[test]
fn nothing_is_sent_without_an_address() {
    let mut served = Served::new();
    served.stack = Stack::new([2; 6], 1);
    served.stack.grant(PROGRAM, Limit::new(0, 1));
    assert_eq!(served.bind(&GIVEN, 7), Err(Some(Refusal::NotHere)));
    let (socket, _) = served.bind(ANY, 7).unwrap();
    let sent = served.send(socket, to(&SERVER, 1), b"x");
    assert_eq!(sent, Err(Failure::Unreachable));
    assert_eq!(served.receive(socket, false), Err(Failure::None));
}

/// Asks for a channel to lend with `share`, and returns who was lent it and how
/// much it may have.
fn lent(served: &mut Served, share: Share) -> Result<Limit, Option<Refusal>> {
    let request = internet::Request::Lend(LendRequest::default().with_share(share));
    let answer = served.open::<LendResponse>(&request);
    let given = answer.map_err(Refusal::from_value)?.internet.raw();
    let lent = served.sockets.lent.pop().unwrap();
    assert!(lent.channel == given - 1 && served.sockets.lent.is_empty());
    Ok(served.stack.limit(lent.owner))
}

#[test]
fn only_a_socket_or_a_name_puts_the_machine_on_the_network() {
    let needing: Vec<u32> = (0..=u32::from(u8::MAX))
        .filter(|method| needs_network(*method))
        .collect();
    assert_eq!(needing, [1, 2, 3, 4, 5]);
    assert!(!needs_network(internet::LEND));
}

#[test]
fn a_lent_channel_has_its_share_of_what_is_left() {
    let mut served = Served::new();
    served.stack.grant(PROGRAM, Limit::new(6, 20));
    let share = Share::default()
        .with_connections(Some(2))
        .with_listeners(Some(1))
        .with_others(Some(3));
    assert_eq!(lent(&mut served, share), Ok(Limit::new(2, 4)));
    let most = share
        .with_connections(Some(u32::MAX))
        .with_others(Some(256));
    assert_eq!(
        lent(&mut served, most.with_listeners(None)),
        Ok(Limit::new(4, 16))
    );
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(0, 0));
    assert_eq!(lent(&mut served, Share::default()), Ok(Limit::new(0, 0)));
    for owner in 101..=103 {
        served.stack.release(owner);
    }
    assert_eq!(lent(&mut served, Share::default()), Ok(Limit::new(6, 20)));
}

#[test]
fn who_may_not_lend_is_told_why_and_keeps_its_share() {
    let mut served = Served::new();
    served.lends = Err(Refusal::Refused);
    let refused = Err(Some(Refusal::Refused));
    assert_eq!(lent(&mut served, Share::default()), refused);
    served.lends = Ok(());
    served.out.has_none = true;
    assert_eq!(
        lent(&mut served, Share::default()),
        Err(Some(Refusal::Full))
    );
    assert_eq!(served.stack.limit(PROGRAM), Limit::new(0, 2));
    assert!(served.sockets.lent.is_empty());
}
