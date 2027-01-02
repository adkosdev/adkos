//! The network service: the stack over the card its driver serves, and the
//! sockets of every program.
//!
//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::{self, Display, Write};

use adkos_bytes::{Fields, le};
use adkos_net::dns::names::Names;
use adkos_net::{Address, Event, FRAME, Limit, Mac, Owner, Stack};
use adkos_protocols::internet;
use adkos_serve::internet::{EPHEMERAL, Link, Opener, needs_network};
use adkos_serve::resolver::{PATIENCE, RESOLVER, Resolver};
use adkos_user::socket::{self, Failure, Request};
use adkos_user::{
    Error, MAX_MESSAGE, SERVICE_MESSAGES, Text, clock,
    driver::{self, Step},
    entropy,
    lent_sockets::{Asker, LentSockets, Now},
    network_client::Client as Card,
    protocol, release, send, wait_any, write,
};
use adkos_wire::{Header, Kind, status};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const FIXED: [u64; 2] = [1, 2];
const CARD: u64 = 3;
/// Programs served at once besides the fixed clients; past it, a new one is
/// refused. With the sockets and connections that each may open they are less
/// than half as many as the messages of a service, so that there is
/// always one for each channel, whatever the others leave unread
/// ([`SERVICE_MESSAGES`]).
const LENT_CLIENTS: usize = 14;
const _: () = assert!((LENT_CLIENTS + FIXED.len() + PORTS + CONNECTIONS) * 2 <= SERVICE_MESSAGES);
const SHELL: Owner = 1;
const GRANTS: [Limit; 2] = [Limit::new(4, 4), Limit::new(16, 32)];
const PORTS: usize = GRANTS[0].ports as usize + GRANTS[1].ports as usize;
const CONNECTIONS: usize = GRANTS[0].connections as usize + GRANTS[1].connections as usize;
/// The levels of `socket` this service answers.
const LEVELS: protocol::Speaks = socket::speaks::<{ socket::SINCE }>();
const _: () = assert!(protocol::patience::NET >= 2 * PATIENCE);
/// Frames taken in one turn, as many as the queue of the card holds: each turn
/// may send a question for every client, and answers that came slower than
/// that would wait longer and longer.
const FRAMES: u64 = 32;
const RETRY: u64 = 2000;
/// Milliseconds until what could not be done is tried again, as when a client
/// does not take its messages.
const PAUSE: u64 = 10;

struct Hardware(Mac);

impl Display for Hardware {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            let gap = if index == 0 { "" } else { ":" };
            write!(out, "{gap}{byte:02x}")?;
        }
        Ok(())
    }
}

struct Ip(Address);

impl Display for Ip {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(out, "{a}.{b}.{c}.{d}")
    }
}

fn say(line: fmt::Arguments<'_>) -> Result<(), Error> {
    let mut text = Text::<128>::new();
    text.write_fmt(line).map_err(|_| Error::BadAddress)?;
    write(CONSOLE, text.as_bytes()).map(drop)
}

fn report(
    event: Option<Event>,
    mac: Mac,
    stack: &Stack,
    card: &mut Card,
    out: &mut [u8; FRAME],
) -> Result<(), Error> {
    match event {
        Some(Event::Bound(lease)) => {
            say(format_args!(
                "net ok mac={} ip={} mask={} router={}",
                Hardware(mac),
                Ip(lease.address),
                Ip(lease.mask),
                Ip(lease.router)
            ))?;
            let len = stack.resolve(lease.router, out);
            card.send(filled(out, len));
            Ok(())
        }
        Some(Event::Resolved(address, found)) => say(format_args!(
            "net neighbor {} mac={}",
            Ip(address),
            Hardware(found)
        )),
        Some(Event::Accepted(address, port)) => {
            say(format_args!("net tcp {}:{port} accepted", Ip(address)))
        }
        Some(Event::Connected(address, port)) => {
            say(format_args!("net tcp {}:{port} connected", Ip(address)))
        }
        Some(Event::Closed(address, port, received)) => say(format_args!(
            "net tcp {}:{port} closed received={received}",
            Ip(address)
        )),
        None => Ok(()),
    }
}

struct Pool {
    bytes: [u8; 256],
    used: usize,
}

impl Pool {
    fn next(&mut self) -> Result<u32, Error> {
        loop {
            if let Some(word) = Fields::new(&self.bytes).u32_le(self.used) {
                self.used = self.used.saturating_add(4);
                return Ok(word);
            }
            entropy(&mut self.bytes)?;
            self.used = 0;
        }
    }
}

/// Drives the card and serves the sockets. The address is asked for with
/// DHCP only once a program asks for a socket or a name, or at once in test mode
/// (`wanted`); until then received frames are dropped unread, so a machine
/// nobody uses the network on sends nothing. It ends only with an error, such
/// as that of a driver that is gone.
fn run(card: &mut Card, mac: Mac, mut wanted: bool) -> Result<(), Error> {
    let mut pool = Pool {
        bytes: [0; 256],
        used: 256,
    };
    let mut stack = Stack::new(mac, pool.next()?);
    for (owner, grant) in (0..).zip(GRANTS) {
        stack.grant(owner, grant);
    }
    let [low, high, ..] = pool.next()?.to_le_bytes();
    let port = le::u16([low, high]) | EPHEMERAL;
    let mut resolver = Resolver::new(&mut stack, port).ok_or(Error::BadAddress)?;
    let mut clients: Vec<Client> = (0..)
        .zip(FIXED)
        .map(|(owner, channel)| Client::new(channel, owner))
        .collect();
    let mut issued = SHELL;
    let mut sockets = LentSockets::default();
    let (mut incoming, mut outgoing) = ([0; FRAME], [0; FRAME]);
    let mut ask_at = 0;
    loop {
        card.tend()?;
        let now = clock();
        if wanted && stack.lease().is_none() && now >= ask_at {
            ask_at = now.saturating_add(RETRY);
            let len = stack.start(&mut outgoing);
            card.send(filled(&outgoing, len));
        }
        let (len, event) = stack.tick(now, &mut outgoing);
        if len > 0 {
            card.send(filled(&outgoing, len));
        }
        report(event, mac, &stack, card, &mut outgoing)?;
        let mut served = false;
        let mut net = Net {
            stack: &mut stack,
            card,
            pool: &mut pool,
            resolver: &mut resolver,
            issued: &mut issued,
            sockets: &mut sockets,
            wanted: &mut wanted,
        };
        for index in (0..clients.len()).rev() {
            match serve(&mut clients, index, &mut net) {
                Served::Idle => {}
                Served::Busy => served = true,
                Served::Ended => {
                    served = true;
                    end(&mut clients, index, &mut net);
                }
            }
        }
        answer_names(&mut clients, &mut net);
        served |= net.serve_sockets();
        let mut heard = false;
        for _ in 0..FRAMES {
            let Some(len) = card.receive(&mut incoming) else {
                break;
            };
            heard = true;
            if !wanted {
                continue;
            }
            stack.seed(pool.next()?);
            let (reply, event) = stack.receive(filled(&incoming, len), &mut outgoing);
            if reply > 0 {
                card.send(filled(&outgoing, reply));
            }
            report(event, mac, &stack, card, &mut outgoing)?;
            resolver.hear(&mut stack, |packet| {
                let asked = clients
                    .iter_mut()
                    .map(|client| &mut client.internet.questions.names);
                asked
                    .chain(sockets.names())
                    .for_each(|names| names.answered(packet, now));
            });
        }
        sockets.tell(&mut stack, now);
        if !served && !heard {
            let is_asking = wanted && stack.lease().is_none();
            let asked = clients.iter().map(|client| &client.internet.questions);
            let dues = asked
                .map(|questions| questions.due(&stack))
                .chain([stack.due(), sockets.due(&stack, now)])
                .chain([is_asking.then_some(ask_at)]);
            let channels = clients.iter().map(|client| client.channel);
            idle(card, now, dues, channels.chain(sockets.channels()));
        }
    }
}

struct Net<'a> {
    stack: &'a mut Stack,
    card: &'a mut Card,
    pool: &'a mut Pool,
    resolver: &'a mut Resolver,
    issued: &'a mut Owner,
    sockets: &'a mut LentSockets,
    /// Whether a program has asked for something on the network.
    wanted: &'a mut bool,
}

/// Answers the questions for a name whose answer is known.
fn answer_names(clients: &mut [Client], net: &mut Net<'_>) {
    for client in clients {
        let way = (&*net.stack, &mut Out(net.card), clock());
        let seed = || net.pool.next().ok();
        let deliver = |answer: &[u8]| send(client.channel, answer, None) != Err(Error::WouldBlock);
        let questions = &mut client.internet.questions;
        questions.answer(net.resolver, way, seed, deliver);
    }
}

struct Client {
    channel: u64,
    owner: Owner,
    /// The level of `socket` on its channel.
    session: protocol::Session,
    /// What it asked of `internet`, with the names that it asked for.
    internet: Asker,
    /// Whether it sent anything `net` took, which may have left it answers
    /// to read.
    heard: bool,
}

const _: () = assert!(internet::MESSAGE_HANDLES <= socket::MESSAGE_HANDLES);

impl Client {
    fn new(channel: u64, owner: Owner) -> Self {
        protocol::limit(channel, socket::MESSAGE_HANDLES);
        Self {
            channel,
            owner,
            session: protocol::Session::default(),
            internet: Asker::default(),
            heard: false,
        }
    }

    /// Whether it is there from the start, and was lent nothing.
    fn is_fixed(&self) -> bool {
        usize::from(self.owner) < FIXED.len()
    }

    /// What a message `net` cannot take does. A lent client that was sent
    /// nothing yet ends. One that may hold unread answers stays, and counts
    /// against [`LENT_CLIENTS`], until it closes its end: those answers are
    /// charged to `net` as long as it does not.
    fn refused(&self) -> Served {
        if self.is_fixed() || self.heard {
            Served::Busy
        } else {
            Served::Ended
        }
    }
}

enum Served {
    Idle,
    Busy,
    Ended,
}

/// Ends the client at `index`. A fixed client's channel stays open, so that its
/// handle is never reused and a restarted `net` finds it closed again.
fn end(clients: &mut Vec<Client>, index: usize, net: &mut Net<'_>) {
    let gone = clients.remove(index);
    if !gone.is_fixed() {
        release(gone.channel);
    }
    net.sockets.leave(net.stack, gone.owner);
    net.stack.release(gone.owner);
}

/// Answers the `internet` request `header` and `body` of the client at `index`,
/// which is below `clients.len()`, and takes in the client that it lends a
/// channel to.
#[expect(
    clippy::indexing_slicing,
    reason = "the caller passes an index below clients.len()"
)]
fn serve_internet(
    clients: &mut Vec<Client>,
    index: usize,
    net: &mut Net<'_>,
    (header, body, moved): (&Header, &[u8], Option<u64>),
) {
    *net.wanted |= needs_network(header.method);
    let socket = net.fresh(clients);
    let lent = clients.iter().filter(|client| !client.is_fixed()).count();
    let client = &mut clients[index];
    let Ok(seed) = net.pool.next() else {
        moved.into_iter().for_each(release);
        return;
    };
    let lends = match client.owner {
        SHELL if lent < LENT_CLIENTS => Ok(()),
        SHELL => Err(internet::Failure::Full),
        _ => Err(internet::Failure::Refused),
    };
    let opener = Opener {
        owner: client.owner,
        socket,
        seed,
        lends,
    };
    let now = Now {
        stack: net.stack,
        link: &mut Out(net.card),
        clock: clock(),
    };
    let from = (client.channel, opener, &mut client.internet);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a client that stops draining its channel only loses its own answers"
    )]
    let _ = net.sockets.answer(now, from, (header, body, moved));
    let lent = net.sockets.lent().into_iter();
    clients.extend(lent.map(|lent| Client::new(lent.channel, lent.owner)));
}

/// Serves one message from the client at `index`, which is below
/// `clients.len()`.
#[expect(
    clippy::indexing_slicing,
    reason = "the caller passes an index below clients.len()"
)]
fn serve(clients: &mut Vec<Client>, index: usize, net: &mut Net<'_>) -> Served {
    let channel = clients[index].channel;
    let mut received = [0; MAX_MESSAGE];
    let (header, body, moved) = match protocol::receive_message(channel, &mut received) {
        Ok(message) => message,
        Err(Error::WouldBlock) => return Served::Idle,
        Err(Error::PeerClosed | Error::BadHandle | Error::WrongObject) => return Served::Ended,
        Err(_) => return clients[index].refused(),
    };
    clients[index].heard = true;
    if header.protocol == internet::PROTOCOL {
        serve_internet(clients, index, net, (&header, body, moved));
        return Served::Busy;
    }
    moved.into_iter().for_each(release);
    if header.protocol == socket::PROTOCOL && header.kind == Kind::Request {
        serve_socket(clients, index, net, (&header, body));
    }
    Served::Busy
}

/// Answers the `socket` request `header` and `body` of the client at `index`,
/// which is below `clients.len()`.
#[expect(
    clippy::indexing_slicing,
    reason = "the caller passes an index below clients.len()"
)]
fn serve_socket(
    clients: &mut [Client],
    index: usize,
    net: &mut Net<'_>,
    (header, body): (&Header, &[u8]),
) {
    let Client { channel, owner, .. } = clients[index];
    let session = &mut clients[index].session;
    let Ok(Some(level)) = protocol::accept(channel, session, header, body, LEVELS) else {
        return;
    };
    let answer = match Request::decode(header, body, &[], level) {
        Ok(Request::Server(asked)) if owner == SHELL => {
            set_server(clients, net, asked);
            Ok(socket::ServerResponse::default())
        }
        Ok(_) => Err(Failure::Refused.value()),
        Err(adkos_wire::Error::Method) => Err(status::UNKNOWN_METHOD),
        Err(_) => Err(status::BAD_MESSAGE),
    };
    let mut bytes = [0; MAX_MESSAGE];
    let answer = answer.as_ref().map_err(|code| *code);
    if let Ok((len, _)) = adkos_wire::answer(header, answer, level, &mut bytes, &mut []) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a client that stops draining its channel only loses its own answers"
        )]
        let _ = send(channel, filled(&bytes, len), None);
    }
}

/// Makes the resolver ask the server `asked` names, and drops what the server
/// before it answered.
fn set_server(clients: &mut [Client], net: &mut Net<'_>, asked: socket::ServerRequest) {
    let (address, port) = (asked.address.to_le_bytes(), asked.port);
    net.resolver.server = (port != 0).then_some((address, port));
    let asked = clients
        .iter_mut()
        .map(|client| &mut client.internet.questions.names);
    asked.chain(net.sockets.names()).for_each(Names::clear);
}

/// The card, as the way out of what a socket sends.
struct Out<'c>(&'c mut Card);

impl Link for Out<'_> {
    fn send(&mut self, frame: &[u8]) {
        self.0.send(frame);
    }
}

impl Net<'_> {
    /// An owner that no client, no socket and no connection has.
    fn fresh(&mut self, clients: &[Client]) -> Owner {
        loop {
            *self.issued = self.issued.wrapping_add(1).max(SHELL + 1);
            let owner = *self.issued;
            let is_taken = clients.iter().any(|client| client.owner == owner);
            let is_closing = self.stack.connections_of(owner) > 0;
            if owner != RESOLVER && !is_taken && !is_closing && !self.sockets.has(owner) {
                return owner;
            }
        }
    }

    /// Answers the next message of each socket, goes on with the connections that
    /// look for their way, and returns whether any message came.
    fn serve_sockets(&mut self) -> bool {
        self.sockets.send_again();
        let mut served = false;
        let channels: Vec<u64> = self.sockets.channels().collect();
        for channel in channels {
            let now = Now {
                stack: self.stack,
                link: &mut Out(self.card),
                clock: clock(),
            };
            served |= self.sockets.serve(now, channel);
        }
        let now = Now {
            stack: self.stack,
            link: &mut Out(self.card),
            clock: clock(),
        };
        self.sockets
            .look(now, self.resolver, || self.pool.next().ok());
        served
    }
}

/// Waits for a message, a packet or the first of `dues`. What is due already
/// could not be done yet, so it waits [`PAUSE`] to try again.
fn idle(
    card: &Card,
    now: u64,
    dues: impl Iterator<Item = Option<u64>>,
    clients: impl Iterator<Item = u64>,
) {
    let soon = now.saturating_add(PAUSE);
    let due = if card.is_waiting() {
        dues.flatten().min().map_or(u64::MAX, |due| due.max(soon))
    } else {
        soon
    };
    let handles: Vec<u64> = card.channels().into_iter().chain(clients).collect();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a wait that ends early or fails only makes the loop look again sooner"
    )]
    let _ = wait_any(&handles, due);
}

/// The first `len` bytes of `buffer`, where the network stack, the card or
/// an encoder that filled `buffer` returned `len`.
#[expect(
    clippy::indexing_slicing,
    reason = "the stack, the card and the encoders return lengths within the buffer they filled"
)]
fn filled(buffer: &[u8], len: usize) -> &[u8] {
    &buffer[..len]
}

fn main(argument: u64) -> u64 {
    let mut card = match Card::open(CARD).step("the card") {
        Ok(card) => card,
        Err(failure) => {
            driver::report(CONSOLE, "net", failure);
            return 1;
        }
    };
    let mac = card.address();
    u64::from(run(&mut card, mac, argument & driver::TEST_MODE != 0).is_err())
}
