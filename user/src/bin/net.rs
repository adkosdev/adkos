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
use adkos_net::{
    Address, DATAGRAM, Event, FRAME, Limit, Mac, Owner, Stack,
    dns::{
        self, LONGEST,
        names::{Names, Resolution},
    },
};
use adkos_protocols::internet;
use adkos_serve::internet::{Link, Opener};
use adkos_serve::socket::{self as serve, Answered, Outcome, handle, patience, ready};
use adkos_user::socket::{self, Failure, Request};
use adkos_user::{
    Error, MAX_MAPPINGS, MAX_MESSAGE, SERVICE_MESSAGES, Text, clock, deadline,
    driver::{self, Step},
    entropy,
    lane::{self, Bell, Lane},
    lent_sockets::{LentSockets, Now},
    network_client::Client as Card,
    protocol, receive, release, send, wait_any, write,
};
use adkos_wire::{Header, Kind, status};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const FIXED: [u64; 2] = [1, 2];
const CARD: u64 = 3;
/// Programs served at once besides the fixed clients; past it, a new one is
/// refused. Each maps its lane, so it stays below the mappings a process may
/// hold. With the sockets and connections that each may open they are less
/// than half as many as the messages of a service, so that there is
/// always one for each channel, whatever the others leave unread
/// ([`SERVICE_MESSAGES`]).
const LENT_CLIENTS: usize = 14;
const _: () = assert!(LENT_CLIENTS < MAX_MAPPINGS);
const _: () = assert!((LENT_CLIENTS + FIXED.len() + PORTS + CONNECTIONS) * 2 <= SERVICE_MESSAGES);
const SHELL: Owner = 1;
const RESOLVER: Owner = Owner::MAX;
const GRANTS: [Limit; 2] = [Limit::new(4, 4), Limit::new(16, 32)];
const PORTS: usize = GRANTS[0].ports as usize + GRANTS[1].ports as usize;
const CONNECTIONS: usize = GRANTS[0].connections as usize + GRANTS[1].connections as usize;
const RESOLVING: Limit = Limit::new(0, 1);
/// The levels of `socket` this service answers.
const LEVELS: protocol::Speaks = socket::speaks::<{ socket::SINCE }>();
const EPHEMERAL: u32 = 49152;
const EPHEMERAL_PORTS: u32 = u16::MAX as u32 + 1 - EPHEMERAL;
const WAITING: usize = 264;
const LONGEST_WAIT: u64 = 30_000;
const _: () = assert!(protocol::patience::NET >= 2 * LONGEST_WAIT);
/// Frames taken in one turn, as many as the queue of the card holds: each turn
/// may send a question for every client, and answers that came slower than
/// that would wait longer and longer.
const FRAMES: u64 = 32;
const RETRY: u64 = 2000;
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
/// DHCP only once a program sends a request, or at once in test mode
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
    let mut resolver = Resolver::new(&mut stack, &mut pool)?;
    let mut clients: Vec<Client> = (0..)
        .zip(FIXED)
        .map(|(owner, channel)| Client::new(channel, owner))
        .collect();
    let mut issued = SHELL;
    let mut sockets = LentSockets::default();
    let (mut incoming, mut outgoing) = ([0; FRAME], [0; FRAME]);
    let mut asked = None;
    loop {
        card.tend()?;
        let now = clock();
        let due = asked.is_none_or(|at| now.wrapping_sub(at) >= RETRY);
        if wanted && stack.lease().is_none() && due {
            asked = Some(now);
            let len = stack.start(&mut outgoing);
            card.send(filled(&outgoing, len));
        }
        let (len, event) = stack.tick(now, &mut outgoing);
        if len > 0 {
            card.send(filled(&outgoing, len));
        }
        report(event, mac, &stack, card, &mut outgoing)?;
        resolver.retry(now, &mut clients, (&stack, card, &mut outgoing));
        let mut served = false;
        let mut net = Net {
            stack: &mut stack,
            card,
            pool: &mut pool,
            out: &mut outgoing,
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
        settle(&mut clients, &mut net);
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
            resolver.hear(now, &mut clients, &mut stack);
        }
        sockets.tell(&mut stack, now);
        if !served && !heard {
            idle(
                card,
                now,
                clients
                    .iter()
                    .map(|client| client.channel)
                    .chain(sockets.channels()),
            );
        }
    }
}

struct Net<'a> {
    stack: &'a mut Stack,
    card: &'a mut Card,
    pool: &'a mut Pool,
    out: &'a mut [u8; FRAME],
    resolver: &'a mut Resolver,
    issued: &'a mut Owner,
    sockets: &'a mut LentSockets,
    /// Whether a program has asked for something on the network.
    wanted: &'a mut bool,
}

/// A call that waits for something to happen, kept as its message.
#[derive(Clone, Copy)]
struct Deferred {
    header: Header,
    body: [u8; WAITING],
    len: usize,
    carried: bool,
    deadline: u64,
}

impl Deferred {
    fn new(header: Header, body: &[u8], carried: bool, patience: u32) -> Option<Self> {
        let mut deferred = Self {
            header,
            body: [0; WAITING],
            len: body.len(),
            carried,
            deadline: deadline(u64::from(patience).min(LONGEST_WAIT)),
        };
        deferred.body.get_mut(..body.len())?.copy_from_slice(body);
        Some(deferred)
    }

    /// The body of the waiting request.
    #[expect(clippy::indexing_slicing, reason = "new stores at most WAITING bytes")]
    fn body(&self) -> &[u8] {
        &self.body[..self.len]
    }
}

/// Sends `answer` to `request`, on the lane when the request came on it.
fn respond(
    client: &Client,
    (request, level): (&Header, u32),
    carried: bool,
    answer: Result<Outcome<'_>, u32>,
) {
    if request.transaction == 0 {
        return;
    }
    let mut bytes = [0; MAX_MESSAGE];
    let Ok(len) = serve::encode(request, answer, (level, &mut bytes)) else {
        return;
    };
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a client that stops draining its lane or channel only loses its own answers"
    )]
    let _ = match client.lane.as_ref().filter(|_| carried) {
        Some(lane) => lane.push(client.channel, filled(&bytes, len)),
        None => send(client.channel, filled(&bytes, len), None).map(drop),
    };
}

fn settle(clients: &mut [Client], net: &mut Net<'_>) {
    for client in clients {
        let Some(wait) = client.pending else {
            continue;
        };
        let Ok(level) = client.session.speak(LEVELS) else {
            client.pending = None;
            continue;
        };
        let Ok(request) = Request::decode(&wait.header, wait.body(), &[], level) else {
            client.pending = None;
            continue;
        };
        let mut data = [0; socket::MAX_DATA];
        let answer = net.answer((client.owner, &mut client.names), &request, &mut data);
        if ready(&answer) || clock() >= wait.deadline {
            client.pending = None;
            respond(
                client,
                (&wait.header, level),
                wait.carried,
                answer.map_err(Failure::value),
            );
        }
    }
}

struct Client {
    channel: u64,
    owner: Owner,
    pending: Option<Deferred>,
    lane: Option<Lane>,
    session: protocol::Session,
    /// The level of `internet` on its channel.
    internet: protocol::Session,
    /// The names it asked for, which go with it.
    names: Names,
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
            pending: None,
            lane: None,
            session: protocol::Session::default(),
            internet: protocol::Session::default(),
            names: Names::new(),
            heard: false,
        }
    }

    /// What a message `net` cannot take does. A lent client that was sent
    /// nothing yet ends. One that may hold unread answers stays, and counts
    /// against [`LENT_CLIENTS`], until it closes its end: those answers are
    /// charged to `net` as long as it does not.
    fn refused(&self) -> Served {
        if usize::from(self.owner) < FIXED.len() || self.heard {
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
    if usize::from(gone.owner) >= FIXED.len() {
        release(gone.channel);
    }
    while let Some(len) = net.stack.abandon(gone.owner, net.out) {
        if len > 0 {
            net.card.send(filled(net.out, len));
        }
    }
    net.sockets.leave(net.stack, gone.owner);
    net.stack.release(gone.owner);
}

/// Adds a client on `channel` that `owner` lends `limit` to, or closes the
/// channel and refuses when [`LENT_CLIENTS`] are served already. The main
/// loop serves the newest clients first, so lent clients whose channel closed
/// with nothing queued are gone before an `open` from the shell, served after
/// them, counts them; one that left questions queued goes after the last.
fn open(
    clients: &mut Vec<Client>,
    net: &mut Net<'_>,
    owner: Owner,
    asked: &socket::OpenRequest,
) -> Result<Outcome<'static>, Failure> {
    let channel = asked.channel.raw();
    let limit = Limit::new(asked.connections, asked.ports);
    let lent = clients
        .iter()
        .filter(|client| usize::from(client.owner) >= FIXED.len());
    if lent.count() >= LENT_CLIENTS {
        release(channel);
        return Err(Failure::Refused);
    }
    let child = net.fresh(clients);
    net.stack.lend(owner, child, limit);
    clients.push(Client::new(channel, child));
    Ok(Outcome::Done)
}

/// Answers a message from the client at `index`, which is below
/// `clients.len()`, if it is of `internet`, and returns whether it was.
#[expect(
    clippy::indexing_slicing,
    reason = "the caller passes an index below clients.len()"
)]
fn serve_internet(
    clients: &mut [Client],
    index: usize,
    net: &mut Net<'_>,
    (bytes, moved): (&[u8], Option<u64>),
) -> bool {
    let decoded = Header::decode(bytes).ok();
    let Some((header, body)) = decoded.filter(|(header, _)| header.protocol == internet::PROTOCOL)
    else {
        return false;
    };
    *net.wanted = true;
    let socket = net.fresh(clients);
    let client = &mut clients[index];
    let Ok(seed) = net.pool.next() else {
        moved.into_iter().for_each(release);
        return true;
    };
    let opener = Opener {
        owner: client.owner,
        socket,
        seed,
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
    let _ = net.sockets.answer(now, from, (&header, body, moved));
    true
}

/// Serves one message from the client at `index`, which is below
/// `clients.len()`.
#[expect(
    clippy::indexing_slicing,
    reason = "the caller passes an index below clients.len(), and serve only adds clients"
)]
fn serve(clients: &mut Vec<Client>, index: usize, net: &mut Net<'_>) -> Served {
    let (channel, owner) = (clients[index].channel, clients[index].owner);
    let mut received = [0; MAX_MESSAGE];
    let (len, moved) = match receive(channel, &mut received) {
        Ok(received) => received,
        Err(Error::WouldBlock) => return Served::Idle,
        Err(Error::PeerClosed | Error::BadHandle | Error::WrongObject) => return Served::Ended,
        Err(_) => {
            clients[index].pending = None;
            return clients[index].refused();
        }
    };
    let mut taken = [0; lane::MESSAGE];
    let Some(message) = received.get(..len) else {
        return Served::Busy;
    };
    let (bytes, carried) = match Bell::read(message, moved) {
        Some(Bell::Open(memory)) if clients[index].lane.is_none() => {
            return match Lane::accept(memory) {
                Ok(lane) => {
                    clients[index].lane = Some(lane);
                    Served::Busy
                }
                Err(_) => clients[index].refused(),
            };
        }
        Some(Bell::Kick) => match clients[index].lane.as_ref() {
            Some(lane) => (lane.take(&mut taken), true),
            None => (None, true),
        },
        Some(Bell::Open(_)) => (None, false),
        None => (Some(message), false),
    };
    clients[index].heard = true;
    if !carried && bytes.is_some_and(|bytes| serve_internet(clients, index, net, (bytes, moved))) {
        return Served::Busy;
    }
    let decoded = bytes
        .and_then(|bytes| Header::decode(bytes).ok())
        .filter(|(header, _)| header.protocol == socket::PROTOCOL && header.kind == Kind::Request);
    let Some((header, body)) = decoded.filter(|_| !carried || moved.is_none()) else {
        moved.into_iter().for_each(release);
        return Served::Busy;
    };
    let session = &mut clients[index].session;
    let level = if carried {
        session
            .speak(LEVELS)
            .inspect_err(|code| respond(&clients[index], (&header, 0), carried, Err(*code)))
            .ok()
    } else {
        protocol::accept(channel, session, &header, body, LEVELS).unwrap_or(None)
    };
    let Some(level) = level else {
        moved.into_iter().for_each(release);
        return Served::Busy;
    };
    let client = &clients[index];
    let request = match Request::decode(&header, body, moved.as_slice(), level) {
        Ok(request) if !carried || socket::on_lane(request.method()) => request,
        failed => {
            moved.into_iter().for_each(release);
            let code = match failed {
                Err(adkos_wire::Error::Method) => status::UNKNOWN_METHOD,
                Err(_) => status::BAD_MESSAGE,
                Ok(_) => Failure::Refused.value(),
            };
            respond(client, (&header, level), carried, Err(code));
            return Served::Busy;
        }
    };
    *net.wanted = *net.wanted || !matches!(request, Request::Open(_) | Request::Network(_));
    let mut data = [0; socket::MAX_DATA];
    let answer = match request {
        Request::Open(asked) if owner == SHELL => open(clients, net, owner, &asked),
        Request::Open(asked) => {
            release(asked.channel.raw());
            Err(Failure::Refused)
        }
        Request::Network(_) => Err(Failure::Refused),
        Request::Server(asked) if owner == SHELL => Ok(set_server(clients, net.resolver, asked)),
        request if patience(&request) > 0 => {
            match Deferred::new(header, body, carried, patience(&request)) {
                Some(wait) => {
                    clients[index].pending = Some(wait);
                    return Served::Busy;
                }
                None => Err(Failure::Refused),
            }
        }
        request => net.answer((owner, &mut clients[index].names), &request, &mut data),
    };
    respond(
        &clients[index],
        (&header, level),
        carried,
        answer.map_err(Failure::value),
    );
    Served::Busy
}

/// Makes `resolver` ask the server `asked` names, and drops what the server
/// before it answered.
fn set_server(
    clients: &mut [Client],
    resolver: &mut Resolver,
    asked: socket::ServerRequest,
) -> Outcome<'static> {
    let (address, port) = (asked.address.to_le_bytes(), asked.port);
    resolver.server = (port != 0).then_some((address, port));
    for client in clients {
        client.names.clear();
    }
    Outcome::Done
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
        self.sockets.look(now, || self.pool.next().ok());
        served
    }

    fn answer<'r>(
        &mut self,
        (owner, names): (Owner, &mut Names),
        request: &Request<'_>,
        data: &'r mut [u8; socket::MAX_DATA],
    ) -> Answered<'r> {
        match request {
            Request::Resolve(call) => self.resolve(names, call.name.0.as_bytes()),
            Request::Server(_) => Err(Failure::Refused),
            _ => {
                if matches!(request, Request::Connect(_))
                    && let Ok(seed) = self.pool.next()
                {
                    self.stack.seed(seed);
                }
                let mut frame = 0;
                let answer = handle((self.stack, owner), request, data, (self.out, &mut frame));
                if frame > 0 {
                    self.card.send(filled(self.out, frame));
                }
                answer
            }
        }
    }

    /// Before the lease there is no way to ask, so the call waits for it.
    fn resolve(&mut self, names: &mut Names, name: &[u8]) -> Answered<'static> {
        if self.stack.lease().is_none() {
            return Err(Failure::TimedOut);
        }
        let found = self
            .resolver
            .ask(names, name, (self.stack, self.card, self.pool, self.out))
            .ok_or(Failure::NotFound)?;
        match found {
            Resolution::Known(address) => Ok(Outcome::Address(address)),
            Resolution::Missing => Err(Failure::NotFound),
            Resolution::Waiting => Err(Failure::TimedOut),
        }
    }
}

struct Resolver {
    port: u16,
    server: Option<(Address, u16)>,
}

impl Resolver {
    fn new(stack: &mut Stack, pool: &mut Pool) -> Result<Self, Error> {
        let port = u16::try_from(EPHEMERAL.saturating_add(pool.next()? % EPHEMERAL_PORTS))
            .map_err(|_| Error::BadAddress)?;
        stack.grant(RESOLVER, RESOLVING);
        if !stack.bind(RESOLVER, port) {
            return Err(Error::BadAddress);
        }
        Ok(Self { port, server: None })
    }

    fn target(&self, stack: &Stack) -> Option<(Address, u16)> {
        self.server.or_else(|| {
            stack
                .lease()
                .map(|lease| lease.dns)
                .filter(|dns| *dns != [0; 4])
                .map(|dns| (dns, dns::PORT))
        })
    }

    /// What the client that holds `names` knows of `name`, asking the server
    /// when it has to, or `None` when the name cannot be asked for.
    fn ask(
        &self,
        names: &mut Names,
        name: &[u8],
        (stack, card, pool, out): (&Stack, &mut Card, &mut Pool, &mut [u8; FRAME]),
    ) -> Option<Resolution> {
        let now = clock();
        if let Some(known) = names.known(name, now) {
            return Some(known);
        }
        let target = self.target(stack).filter(|_| dns::valid(name))?;
        let [low, high, ..] = pool.next().ok()?.to_le_bytes();
        let id = le::u16([low, high]);
        names.asked(name, id, now);
        query((id, name), (self.port, target), stack, card, out)?;
        Some(Resolution::Waiting)
    }

    /// Gives every client the answers that arrived for its names.
    fn hear(&self, now: u64, clients: &mut [Client], stack: &mut Stack) {
        let target = self.target(stack);
        let mut packet = [0; DATAGRAM];
        while let Some((address, port, len)) = stack.receive_from(RESOLVER, self.port, &mut packet)
        {
            if Some((address, port)) == target {
                for client in &mut *clients {
                    client.names.answered(filled(&packet, len), now);
                }
            }
        }
    }

    /// Sends again the queries of every client that got no answer.
    fn retry(
        &self,
        now: u64,
        clients: &mut [Client],
        (stack, card, out): (&Stack, &mut Card, &mut [u8; FRAME]),
    ) {
        let target = self.target(stack);
        for client in clients {
            client.names.retry(now, |id, name| {
                target.and_then(|target| query((id, name), (self.port, target), stack, card, out));
            });
        }
    }
}

/// Sends the query `id` for `name` from the port `own` to the server `target`.
fn query(
    (id, name): (u16, &[u8]),
    (own, target): (u16, (Address, u16)),
    stack: &Stack,
    card: &mut Card,
    out: &mut [u8; FRAME],
) -> Option<()> {
    let mut packet = [0; LONGEST + 18];
    let len = dns::query(id, name, &mut packet)?;
    let (_, frame) = stack.send_to(RESOLVER, own, target, filled(&packet, len), out);
    if frame > 0 {
        card.send(filled(out, frame));
    }
    Some(())
}

fn idle(card: &Card, now: u64, clients: impl Iterator<Item = u64>) {
    let handles: Vec<u64> = card.channels().into_iter().chain(clients).collect();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a wait that ends early or fails only makes the loop look again sooner"
    )]
    let _ = wait_any(&handles, now.saturating_add(PAUSE));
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
