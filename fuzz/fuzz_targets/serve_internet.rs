//! Requests for sockets and on sockets built by the IDL's generated code, from
//! four owners with the limits `net` grants, answered by the code `net` runs
//! over a stack with a lease or none, between frames from the network and the
//! passing of time. Who is lent a channel asks too, until it ends. Nothing may
//! panic, every answer must encode, each socket has a port of its own, all that
//! is open is never more than the grants, nothing is done before it is said to
//! be due, what is due can be done, and at the end every loan is back.
#![no_main]

use core::cell::Cell;

use adkos_net::peer::{GIVEN, OWN, SERVER, TcpPeer, leased, udp_frame};
use adkos_net::{FRAME, Limit, Owner, Stack};
use adkos_protocols::{internet, tcp, tcp_listener, udp};
use adkos_serve::directory::Pairs;
use adkos_serve::internet::{Kind as Socket, Link, Opener, Service, Sockets};
use adkos_serve::resolver::{MAX_QUESTIONS, Questions, Resolver};
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Bytes, Header, Kind, MAX_MESSAGE, Text, reply};
use libfuzzer_sys::fuzz_target;

const OWNERS: Owner = 4;
/// The ports that listeners ask for and that connections come to.
const PORTS: usize = 4;
/// The port that the name server is asked from.
const ASKS_FROM: u16 = 60_000;
const PUBLIC_NAME: &str = "adkos.dev";
const NAMES: &[&str] = &["adkos.test", PUBLIC_NAME, "a.local", "1.2", "router"];
const GRANT: Limit = Limit::new(4, 4);

#[derive(Default)]
struct Out {
    ends: u64,
    /// How many frames went out.
    sent: u64,
    /// The last frame that went out.
    last: Vec<u8>,
    /// The last question to the name server.
    query: Vec<u8>,
}

impl Pairs for Out {
    fn pair(&mut self) -> Option<[u64; 2]> {
        self.ends += 2;
        let is_out = self.ends.is_multiple_of(16);
        (!is_out).then_some([self.ends, self.ends + 1])
    }

    fn close(&mut self, _end: u64) {}
}

impl Link for Out {
    fn send(&mut self, frame: &[u8]) {
        assert!((1..=FRAME).contains(&frame.len()));
        if frame.get(36..38) == Some(&[0, 53]) {
            self.query = frame.to_vec();
        }
        self.last = frame.to_vec();
        self.sent += 1;
    }
}

fn header(protocol: u32, method: u32) -> Header {
    Header {
        kind: Kind::Request,
        protocol,
        method,
        transaction: 1,
    }
}

/// Something that the other end of a connection does.
fn play(peer: &mut TcpPeer, stack: &mut Stack, source: &mut Source<'_>) {
    match source.below(4) {
        0 => peer.ends(stack),
        1 => peer.breaks_off(stack),
        2 => peer.hears(stack, u32::from(u16::arbitrary(source, 0))),
        _ => drop(peer.say(stack, source.bytes(1000))),
    }
}

/// Answers a request on `channel` in what it speaks.
fn answer(
    service: &mut Service<'_, Out>,
    channel: u64,
    source: &mut Source<'_>,
    bytes: &mut [u8; MAX_MESSAGE],
) {
    let into = &mut bytes[..];
    let answer = match service.sockets.kind(channel) {
        Some(Socket::Udp) => {
            let request = udp::Request::arbitrary(source, udp::SINCE);
            let asked = (&header(udp::PROTOCOL, request.method()), &request);
            service.answer_udp(channel, asked, (udp::SINCE, into))
        }
        Some(Socket::Listener) => {
            let request = tcp_listener::Request::arbitrary(source, tcp_listener::SINCE);
            let asked = (&header(tcp_listener::PROTOCOL, request.method()), &request);
            let into = (tcp_listener::SINCE, into, &mut [0; 1][..]);
            service.answer_listener(channel, asked, into)
        }
        _ => {
            let request = tcp::Request::arbitrary(source, tcp::SINCE);
            let asked = (&header(tcp::PROTOCOL, request.method()), &request);
            service.answer_tcp(channel, asked, (tcp::SINCE, into))
        }
    };
    assert!(answer.is_ok(), "a request has no answer");
}

/// What the name server says to the last question, or anything.
fn say_names(out: &Out, source: &mut Source<'_>) -> Vec<u8> {
    let mut packet = out.query.get(42..).unwrap_or_default().to_vec();
    if packet.len() < 12 || bool::arbitrary(source, 0) {
        return source.bytes(512).to_vec();
    }
    packet[2] = 0x81;
    packet[7] = 1;
    packet.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    let first = if bool::arbitrary(source, 0) { 10 } else { 93 };
    packet.extend([first, 0, 2, u8::arbitrary(source, 0) % 4]);
    packet
}

/// Checks that the answer to a question for [`PUBLIC_NAME`] has no address of a
/// local network.
fn check_address(bytes: &[u8]) {
    let (header, body) = Header::decode(bytes).expect("an answer");
    let found = reply::<internet::ResolveResponse<'_>>(&header, body, &[], internet::SINCE);
    if let Ok(found) = found.expect("an answer that decodes") {
        let address = found.addresses.as_slice()[0].ip.0;
        let is_public = NAMES[header.transaction as usize - 1] == PUBLIC_NAME;
        assert!(!is_public || address[0] == 93, "{address:?}");
    }
}

/// What `net` does each time it looks at all it serves.
struct Turn<'t> {
    service: Service<'t, Out>,
    resolver: &'t Resolver,
    questions: &'t mut Questions,
    seed: Option<u32>,
    /// Whether the clients take what they are told.
    takes: bool,
}

impl Turn<'_> {
    /// Returns whether anything was sent, to the network or to a client.
    fn run(&mut self) -> bool {
        let (now, sent) = (self.service.now, self.service.pairs.sent);
        let (len, event) = self.service.stack.tick(now, &mut [0; FRAME]);
        assert!(len <= FRAME);
        let mut told = 0;
        let way = (&*self.service.stack, &mut *self.service.pairs, now);
        let (seed, takes) = (self.seed, self.takes);
        self.questions.answer(
            self.resolver,
            way,
            || seed,
            |bytes| {
                check_address(bytes);
                told += 1;
                takes
            },
        );
        assert!(told <= MAX_QUESTIONS);
        self.service.look(self.resolver, || seed);
        self.service.sockets.settle(self.service.stack);
        let news = Cell::new(0);
        self.service.sockets.tell(self.service.stack, now, |_, _| {
            news.set(news.get() + 1);
            takes
        });
        len > 0 || event.is_some() || told + news.get() > 0 || self.service.pairs.sent > sent
    }

    /// When it has something to do again, if nothing comes before.
    fn due(&self) -> Option<u64> {
        let Service {
            stack,
            sockets,
            now,
            ..
        } = &self.service;
        let dues = [
            stack.due(),
            sockets.due(stack, *now),
            self.questions.due(stack),
        ];
        dues.into_iter().flatten().min()
    }
}

/// Who asks: one of the four owners or of the clients that they lent a channel.
fn asker(lent: &[Owner], source: &mut Source<'_>) -> Owner {
    let nth = source.below(usize::from(OWNERS) + lent.len());
    let first = Owner::try_from(nth).unwrap_or(0);
    let borrower = nth.checked_sub(usize::from(OWNERS));
    borrower.map_or(first, |nth| lent[nth])
}

/// Starts a connection to a name.
fn answer_connect_name(service: &mut Service<'_, Out>, opener: Opener, name: &str) {
    let asked = internet::ConnectNameRequest::default()
        .with_name(Text(name))
        .with_port(80);
    let request = internet::Request::ConnectName(asked);
    let asked = (&header(internet::PROTOCOL, request.method()), &request);
    let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
    let into = (internet::SINCE, &mut bytes[..], &mut handles[..]);
    assert!(service.answer(opener, asked, into).is_ok());
}

/// Starts a connection `to` a place.
fn answer_connect(service: &mut Service<'_, Out>, opener: Opener, to: internet::Place<'_>) {
    let asked = internet::ConnectRequest::default().with_to(to);
    let request = internet::Request::Connect(asked);
    let asked = (&header(internet::PROTOCOL, request.method()), &request);
    let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
    let into = (internet::SINCE, &mut bytes[..], &mut handles[..]);
    assert!(service.answer(opener, asked, into).is_ok());
}

/// A stack that the network gave no address.
fn unleased() -> Stack {
    let mut stack = Stack::new(OWN, 1);
    (0..OWNERS).for_each(|owner| stack.grant(owner, GRANT));
    stack
}

fuzz_target!(|data: &[u8]| {
    let (last, data) = data.split_last().unwrap_or((&0, data));
    let mut source = Source::new(data);
    let mut stack = if last % 8 == 7 {
        unleased()
    } else {
        leased(GRANT)
    };
    let mut sockets = Sockets::default();
    let mut resolver = Resolver::new(&mut stack, ASKS_FROM).expect("a free port");
    resolver.server = Some((SERVER, 53));
    let mut questions = Questions::default();
    let mut out = Out::default();
    let mut peers: Vec<TcpPeer> = Vec::new();
    let mut lent: Vec<Owner> = Vec::new();
    let mut issued = 100;
    let mut now = 0;
    let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
    while !source.is_empty() {
        let open = sockets.channels().count();
        assert!(open <= usize::from(OWNERS) * usize::from(GRANT.ports + GRANT.connections));
        lent.extend(sockets.lent.drain(..).map(|lent| lent.owner));
        let step = source.below(11);
        if step == 10 {
            if !lent.is_empty() {
                let gone = lent.swap_remove(source.below(lent.len()));
                sockets.leave(&mut stack, gone);
                stack.release(gone);
            }
            continue;
        }
        let nth = source.below(sockets.channels().count().max(1));
        let channel = sockets.channels().nth(nth);
        if step == 0 {
            if bool::arbitrary(&mut source, 0) {
                let frame = source.bytes(FRAME);
                let _ = stack.receive(frame, &mut [0; FRAME]);
                continue;
            }
            let packet = say_names(&out, &mut source);
            let frame = udp_frame((SERVER, GIVEN), (53, ASKS_FROM), &packet);
            stack.receive(&frame, &mut [0; FRAME]);
            resolver.hear(&mut stack, |packet| {
                questions.names.answered(packet, now);
                sockets
                    .names()
                    .for_each(|names| names.answered(packet, now));
            });
            continue;
        }
        if step == 1 {
            let takes = bool::arbitrary(&mut source, 0);
            let seed = u32::arbitrary(&mut source, 0);
            let mut turn = Turn {
                service: Service {
                    stack: &mut stack,
                    sockets: &mut sockets,
                    pairs: &mut out,
                    now,
                },
                resolver: &resolver,
                questions: &mut questions,
                seed: (seed % 8 > 0).then_some(seed),
                takes,
            };
            turn.run();
            let due = turn.due();
            now += u64::from(u16::arbitrary(&mut source, 0));
            turn.service.now = now;
            let has_acted = turn.run();
            assert!(
                !has_acted || due.is_some_and(|due| now >= due),
                "it acted at {now}, and was due at {due:?}"
            );
            let is_late = due.is_some_and(|due| now >= due) && takes && turn.seed.is_some();
            assert!(
                !is_late || has_acted || turn.due().is_none_or(|next| next > now),
                "it was due at {due:?}, and did nothing at {now}"
            );
            let asked = core::mem::take(&mut out.last);
            if takes {
                peers.extend(TcpPeer::take(&mut stack, &asked));
            } else {
                let _ = TcpPeer::reject(&mut stack, &asked);
            }
            continue;
        }
        let mut service = Service {
            stack: &mut stack,
            sockets: &mut sockets,
            pairs: &mut out,
            now,
        };
        match (step, channel) {
            (2, Some(channel)) => service.close(channel),
            (3, _) => {
                let owner = Owner::try_from(source.below(usize::from(OWNERS))).unwrap_or(0);
                let port = u16::arbitrary(&mut source, 0);
                if bool::arbitrary(&mut source, 0) {
                    service.stack.bind(owner, port);
                } else {
                    service.stack.unbind(owner, port);
                }
            }
            (4 | 5, _) => {
                let port = u16::try_from(source.below(PORTS)).unwrap_or(0);
                let peer = peers.len().max(1);
                match peers.get_mut(source.below(peer)) {
                    Some(peer) if step == 5 => play(peer, service.stack, &mut source),
                    _ => peers.extend(TcpPeer::open(
                        service.stack,
                        u16::arbitrary(&mut source, 0),
                        port,
                    )),
                }
            }
            (7.., Some(channel)) => answer(&mut service, channel, &mut source, &mut bytes),
            _ => {
                issued += 1;
                let owner = asker(&lent, &mut source);
                let opener = Opener {
                    owner,
                    socket: issued,
                    seed: u32::arbitrary(&mut source, 0),
                    lends: Ok(()),
                };
                if step == 6 && bool::arbitrary(&mut source, 0) {
                    let nth = source.below(NAMES.len());
                    let name = NAMES[nth];
                    if bool::arbitrary(&mut source, 0) {
                        answer_connect_name(&mut service, opener, name);
                    } else {
                        let header = Header {
                            transaction: nth as u32 + 1,
                            ..header(internet::PROTOCOL, internet::RESOLVE)
                        };
                        let _ = questions.ask(header, internet::SINCE, name, now);
                    }
                    continue;
                }
                let request = if step == 6 && bool::arbitrary(&mut source, 0) {
                    let ip = [10, 0, 2, u8::arbitrary(&mut source, 0) % 4];
                    let address = internet::Address::default().with_ip(Bytes(&ip));
                    let to = internet::Place::default()
                        .with_address(address)
                        .with_port(80);
                    answer_connect(&mut service, opener, to);
                    continue;
                } else if step == 6 {
                    let port = u16::try_from(source.below(PORTS)).unwrap_or(0);
                    let asked = internet::ListenRequest::default()
                        .with_at(internet::Place::default().with_port(port))
                        .with_connections(u32::from(u8::arbitrary(&mut source, 0) % 8));
                    internet::Request::Listen(asked)
                } else {
                    internet::Request::arbitrary(&mut source, internet::SINCE)
                };
                let asked = (&header(internet::PROTOCOL, request.method()), &request);
                let into = (internet::SINCE, &mut bytes[..], &mut handles[..]);
                let answer = service.answer(opener, asked, into);
                assert!(answer.is_ok(), "{request:?} has no answer");
            }
        }
    }
    lent.extend(sockets.lent.drain(..).map(|lent| lent.owner));
    for gone in lent {
        sockets.leave(&mut stack, gone);
        stack.release(gone);
    }
    let open: Vec<u64> = sockets.channels().collect();
    for channel in open {
        let mut service = Service {
            stack: &mut stack,
            sockets: &mut sockets,
            pairs: &mut out,
            now,
        };
        service.close(channel);
    }
    for _ in 0..100 {
        now += 1000;
        stack.tick(now, &mut [0; FRAME]);
    }
    sockets.settle(&mut stack);
    assert!(!(100..=issued).any(|owner| sockets.has(owner)));
    for owner in 0..OWNERS {
        assert_eq!(stack.limit(owner), GRANT, "a loan did not come back");
    }
});
