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
    dns::{self, Answer, LONGEST},
};
use adkos_serve::socket::{self as serve, Answered, Outcome, handle, patience, ready};
use adkos_user::socket::{self, Failure, Request};
use adkos_user::{
    CHANNEL_DEPTH, Dma, Error, Interrupts, MAX_MAPPINGS, MAX_MESSAGE, Patience, SERVICE_MESSAGES,
    Text, clock, deadline,
    driver::{self, Step},
    entropy,
    lane::{self, Bell, Lane},
    pause, protocol, receive, release, send,
    transmit::{Outgoing, Transmitter},
    virtio::{DEVICE_WRITES, Device, Queue},
    write, yield_now,
};
use adkos_wire::{Header, Kind, status};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const FIXED: [u64; 2] = [3, 4];
const CONFIG: u64 = 5;
/// Programs served at once besides the fixed clients; past it, a new one is
/// refused. Each maps its lane, so it stays below the mappings a process may
/// hold, and all of them, reading none of their answers, leave the messages
/// that answer the fixed clients.
const LENT_CLIENTS: usize = 14;
const _: () = assert!(LENT_CLIENTS < MAX_MAPPINGS);
const _: () = assert!((LENT_CLIENTS + FIXED.len()) * CHANNEL_DEPTH <= SERVICE_MESSAGES);
const SHELL: Owner = 1;
const RESOLVER: Owner = Owner::MAX;
const GRANTS: [Limit; 2] = [Limit::new(4, 4), Limit::new(16, 32)];
const RESOLVING: Limit = Limit::new(0, 1);
const NAMES: usize = 8;
const ASK_AGAIN: u64 = 1000;
const TRIES: u8 = 3;
const REMEMBER_MISSING: u64 = 5000;
const REMEMBER_FOUND: (u64, u64) = (5000, 3_600_000);
const EPHEMERAL: u32 = 49152;
const EPHEMERAL_PORTS: u32 = u16::MAX as u32 + 1 - EPHEMERAL;
const WAITING: usize = 264;
const LONGEST_WAIT: u64 = 30_000;
const _: () = assert!(protocol::patience::NET >= 2 * LONGEST_WAIT);
const MAC_FEATURE: u32 = 1 << 5;
/// A `virtio_net_hdr` with its `num_buffers` field, always there once
/// `VIRTIO_F_VERSION_1` is accepted.
const HEADER: usize = 12;
const SLOT: usize = 2048;
const SLOT_LEN: u32 = 2048;
const RECEIVE_PAGES: u64 = 8;
const RETRY: u64 = 2000;
const INTERRUPT: u64 = 6;
const LIMIT: u64 = 2000;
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

struct Card {
    device: Device,
    receive: Queue,
    transmit: Queue,
    slots: Dma,
    outgoing: Dma,
    transmitter: Transmitter,
    interrupts: Option<Interrupts>,
}

impl Card {
    fn open(interrupts: bool) -> Result<(Self, Mac), driver::Failure> {
        let device = Device::open(DEVICE, CONFIG).step("registers")?;
        let (device, (mac, receive, transmit, slots, outgoing)) =
            device.set_up(|device| Self::start(device, interrupts))?;
        Ok((
            Self {
                device,
                receive,
                transmit,
                slots,
                outgoing,
                transmitter: Transmitter::default(),
                interrupts: interrupts.then(|| Interrupts::new(&[INTERRUPT])),
            },
            mac,
        ))
    }

    /// Negotiates the features, reads the address, opens both queues,
    /// says the driver is ready and only then posts every receive buffer,
    /// since a driver must not notify the device before that.
    fn start(
        device: &mut Device,
        interrupts: bool,
    ) -> Result<(Mac, Queue, Queue, Dma, Dma), driver::Failure> {
        let features = device.begin(MAC_FEATURE).step("features")?;
        if features & MAC_FEATURE == 0 {
            return Err(Error::NotFound).step("features");
        }
        let mut mac = [0; 6];
        for (offset, byte) in (0..).zip(&mut mac) {
            *byte = device.config_byte(offset).step("address")?;
        }
        let mut receive = Queue::open(device, MEMORY, 0, interrupts).step("queues")?;
        let transmit = Queue::open(device, MEMORY, 1, interrupts).step("queues")?;
        let slots = Dma::allocate(MEMORY, RECEIVE_PAGES).step("memory")?;
        let outgoing = Dma::allocate(MEMORY, 1).step("memory")?;
        let count = u16::try_from(slots.len() / SLOT)
            .map_err(|_| Error::BadAddress)
            .step("memory")?
            .min(receive.size());
        device.ready();
        for slot in 0..count {
            let address = slots
                .bus(usize::from(slot).saturating_mul(SLOT))
                .step("receive buffers")?;
            if !receive.describe(slot, address, SLOT_LEN, DEVICE_WRITES) {
                return Err(Error::BadAddress).step("receive buffers");
            }
            receive.offer(device, slot).step("receive buffers")?;
        }
        Ok((mac, receive, transmit, slots, outgoing))
    }

    fn send(&mut self, frame: &[u8]) -> Result<(), Error> {
        let mut outgoing = Sending {
            device: &mut self.device,
            queue: &mut self.transmit,
            memory: &mut self.outgoing,
            interrupts: self.interrupts.as_ref(),
            patience: Patience::new(LIMIT),
        };
        self.transmitter.send(&mut outgoing, frame)
    }

    /// The length of the next frame, copied to `frame`, if there is one. A
    /// card that names a slot past its queue or the buffers is broken, which
    /// ends the driver.
    fn receive(&mut self, frame: &mut [u8; FRAME]) -> Result<Option<usize>, Error> {
        let Some((slot, len)) = self.receive.take() else {
            return Ok(None);
        };
        let len = len.saturating_sub(HEADER).min(FRAME);
        if slot >= self.receive.size() {
            return Err(Error::BadAddress);
        }
        let at = usize::from(slot).saturating_mul(SLOT);
        let whole = at..at.saturating_add(SLOT);
        self.slots.take_back(whole.clone())?;
        let start = at.saturating_add(HEADER);
        #[expect(clippy::indexing_slicing, reason = "len is at most FRAME")]
        if !self.slots.read_into(start, &mut frame[..len]) {
            return Err(Error::BadAddress);
        }
        self.slots.hand_over(whole)?;
        self.receive.offer(&mut self.device, slot)?;
        Ok(Some(len))
    }
}

/// The transmit queue and the memory its one frame leaves from, for one send,
/// whose waits share its patience.
struct Sending<'c> {
    device: &'c mut Device,
    queue: &'c mut Queue,
    memory: &'c mut Dma,
    interrupts: Option<&'c Interrupts>,
    patience: Patience,
}

impl Outgoing for Sending<'_> {
    fn offer(&mut self, frame: &[u8]) -> Result<(), Error> {
        let len = HEADER
            .checked_add(frame.len())
            .and_then(|len| u32::try_from(len).ok())
            .ok_or(Error::BadAddress)?;
        let address = self.memory.bus(0)?;
        if !(self.memory.write(0, &[0; HEADER])
            && self.memory.write(HEADER, frame)
            && self.queue.describe(0, address, len, 0))
        {
            return Err(Error::BadAddress);
        }
        self.memory.hand_over(0..self.memory.len())?;
        self.queue.offer(self.device, 0)
    }

    fn sent(&mut self) -> bool {
        while self.queue.take().is_none() {
            if self.patience.ran_out() {
                return false;
            }
            pause(self.interrupts, PAUSE);
        }
        self.memory.take_back(0..self.memory.len()).is_ok()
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
            card.send(filled(out, len))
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
/// nobody uses the network on sends nothing.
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
        .map(|(owner, channel)| Client {
            channel,
            owner,
            pending: None,
            lane: None,
            session: protocol::Session::default(),
            heard: false,
        })
        .collect();
    let mut issued = SHELL;
    let (mut incoming, mut outgoing) = ([0; FRAME], [0; FRAME]);
    let mut asked = None;
    loop {
        let now = clock();
        let due = asked.is_none_or(|at| now.wrapping_sub(at) >= RETRY);
        if wanted && stack.lease().is_none() && due {
            asked = Some(now);
            let len = stack.start(&mut outgoing);
            card.send(filled(&outgoing, len))?;
        }
        let (len, event) = stack.tick(now, &mut outgoing);
        if len > 0 {
            card.send(filled(&outgoing, len))?;
        }
        report(event, mac, &stack, card, &mut outgoing)?;
        resolver.poll(now, &mut stack, card, &mut outgoing);
        let mut served = false;
        let mut net = Net {
            stack: &mut stack,
            card,
            pool: &mut pool,
            out: &mut outgoing,
            resolver: &mut resolver,
            issued: &mut issued,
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
        let Some(len) = card.receive(&mut incoming)? else {
            if !served {
                idle(card.interrupts.as_ref(), now, &clients);
            }
            continue;
        };
        if !wanted {
            continue;
        }
        stack.seed(pool.next()?);
        let (reply, event) = stack.receive(filled(&incoming, len), &mut outgoing);
        if reply > 0 {
            card.send(filled(&outgoing, reply))?;
        }
        report(event, mac, &stack, card, &mut outgoing)?;
    }
}

struct Net<'a> {
    stack: &'a mut Stack,
    card: &'a mut Card,
    pool: &'a mut Pool,
    out: &'a mut [u8; FRAME],
    resolver: &'a mut Resolver,
    issued: &'a mut Owner,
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
fn respond(client: &Client, request: &Header, carried: bool, answer: Result<Outcome<'_>, u32>) {
    if request.transaction == 0 {
        return;
    }
    let mut bytes = [0; MAX_MESSAGE];
    let Ok(len) = serve::encode(request, answer, &mut bytes) else {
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
        let levels = protocol::Speaks::levels(socket::SINCE, socket::SINCE);
        let Some(level) = client.session.speak(levels) else {
            client.pending = None;
            continue;
        };
        let Ok(request) = Request::decode(&wait.header, wait.body(), &[], level) else {
            client.pending = None;
            continue;
        };
        let mut data = [0; socket::MAX_DATA];
        let answer = net.answer(client.owner, &request, &mut data);
        if ready(&answer) || clock() >= wait.deadline {
            client.pending = None;
            respond(
                client,
                &wait.header,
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
    /// Whether it sent anything `net` took, which may have left it answers
    /// to read.
    heard: bool,
}

impl Client {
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
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a frame the card does not take is lost as on the wire, and the peer finds out from its own timers"
            )]
            let _ = net.card.send(filled(net.out, len));
        }
    }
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
    let child = fresh(clients, net.issued);
    net.stack.lend(owner, child, limit);
    clients.push(Client {
        channel,
        owner: child,
        pending: None,
        lane: None,
        session: protocol::Session::default(),
        heard: false,
    });
    Ok(Outcome::Done)
}

fn fresh(clients: &[Client], issued: &mut Owner) -> Owner {
    loop {
        *issued = issued.wrapping_add(1).max(SHELL + 1);
        if *issued != RESOLVER && clients.iter().all(|client| client.owner != *issued) {
            return *issued;
        }
    }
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
    let decoded = bytes
        .and_then(|bytes| Header::decode(bytes).ok())
        .filter(|(header, _)| header.protocol == socket::PROTOCOL && header.kind == Kind::Request);
    let Some((header, body)) = decoded.filter(|_| !carried || moved.is_none()) else {
        if let Some(moved) = moved {
            release(moved);
        }
        return Served::Busy;
    };
    let session = &mut clients[index].session;
    let levels = protocol::Speaks::levels(socket::SINCE, socket::SINCE);
    let level = if carried {
        session.speak(levels)
    } else {
        protocol::accept(channel, session, &header, body, levels).unwrap_or(None)
    };
    let Some(level) = level else {
        if let Some(moved) = moved {
            release(moved);
        }
        return Served::Busy;
    };
    let client = &clients[index];
    let request = match Request::decode(&header, body, moved.as_slice(), level) {
        Ok(request) if !carried || socket::on_lane(request.method()) => request,
        failed => {
            if let Some(moved) = moved {
                release(moved);
            }
            let code = match failed {
                Err(adkos_wire::Error::Method) => status::UNKNOWN_METHOD,
                Err(_) => status::BAD_MESSAGE,
                Ok(_) => Failure::Refused.value(),
            };
            respond(client, &header, carried, Err(code));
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
        request if patience(&request) > 0 => {
            match Deferred::new(header, body, carried, patience(&request)) {
                Some(wait) => {
                    clients[index].pending = Some(wait);
                    return Served::Busy;
                }
                None => Err(Failure::Refused),
            }
        }
        request => net.answer(owner, &request, &mut data),
    };
    respond(
        &clients[index],
        &header,
        carried,
        answer.map_err(Failure::value),
    );
    Served::Busy
}

impl Net<'_> {
    fn answer<'r>(
        &mut self,
        owner: Owner,
        request: &Request<'_>,
        data: &'r mut [u8; socket::MAX_DATA],
    ) -> Answered<'r> {
        match request {
            Request::Resolve(call) => self.resolve(call.name.0.as_bytes()),
            Request::Server(call) if owner == SHELL => {
                self.resolver.set(call.address.to_le_bytes(), call.port);
                Ok(Outcome::Done)
            }
            Request::Server(_) => Err(Failure::Refused),
            _ => {
                if matches!(request, Request::Connect(_))
                    && let Ok(seed) = self.pool.next()
                {
                    self.stack.seed(seed);
                }
                let mut frame = 0;
                let answer = handle((self.stack, owner), request, data, (self.out, &mut frame));
                if frame > 0 && self.card.send(filled(self.out, frame)).is_err() {
                    return Err(Failure::Refused);
                }
                answer
            }
        }
    }

    /// Before the lease there is no way to ask, so the call waits for it.
    fn resolve(&mut self, name: &[u8]) -> Answered<'static> {
        if self.stack.lease().is_none() {
            return Err(Failure::TimedOut);
        }
        let found = self
            .resolver
            .ask(name, (self.stack, self.card, self.pool, self.out))
            .ok_or(Failure::NotFound)?;
        match found {
            Resolution::Known(address) => Ok(Outcome::Address(address)),
            Resolution::Waiting => Err(Failure::TimedOut),
        }
    }
}

enum Resolution {
    Known(Address),
    Waiting,
}

#[derive(Clone, Copy)]
enum Lookup {
    Pending { id: u16, at: u64, tries: u8 },
    Found(Address, u64),
    Missing(u64),
}

#[derive(Clone, Copy)]
struct Name {
    text: [u8; LONGEST],
    len: usize,
    lookup: Lookup,
}

impl Name {
    #[expect(
        clippy::indexing_slicing,
        reason = "ask stores only valid names, which are at most LONGEST bytes"
    )]
    fn text(&self) -> &[u8] {
        &self.text[..self.len]
    }
}

struct Resolver {
    names: [Option<Name>; NAMES],
    next: usize,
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
        Ok(Self {
            names: [None; NAMES],
            next: 0,
            port,
            server: None,
        })
    }

    fn set(&mut self, address: Address, port: u16) {
        self.server = (port != 0).then_some((address, port));
        self.names = [None; NAMES];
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

    fn ask(
        &mut self,
        name: &[u8],
        (stack, card, pool, out): (&Stack, &mut Card, &mut Pool, &mut [u8; FRAME]),
    ) -> Option<Resolution> {
        let now = clock();
        let known = self.names.iter().enumerate().find_map(|(index, entry)| {
            entry
                .filter(|entry| entry.text() == name)
                .map(|entry| (index, entry))
        });
        if let Some((_, entry)) = known {
            match entry.lookup {
                Lookup::Found(address, until) if now < until => {
                    return Some(Resolution::Known(address));
                }
                Lookup::Missing(until) if now < until => return None,
                Lookup::Pending { .. } => return Some(Resolution::Waiting),
                _ => {}
            }
        }
        if !dns::valid(name) {
            return None;
        }
        self.target(stack)?;
        let index = known
            .map(|(index, _)| index)
            .or_else(|| self.names.iter().position(Option::is_none))
            .unwrap_or_else(|| {
                self.next = self.next.saturating_add(1) % NAMES;
                self.next
            });
        let [low, high, ..] = pool.next().ok()?.to_le_bytes();
        let id = le::u16([low, high]);
        #[expect(
            clippy::indexing_slicing,
            reason = "a valid name is at most LONGEST bytes, and the index comes from names or \
                      is taken modulo NAMES"
        )]
        let (text, slot) = {
            let mut text = [0; LONGEST];
            text[..name.len()].copy_from_slice(name);
            (text, &mut self.names[index])
        };
        *slot = Some(Name {
            text,
            len: name.len(),
            lookup: Lookup::Pending {
                id,
                at: now,
                tries: 1,
            },
        });
        self.send(id, name, stack, card, out)?;
        Some(Resolution::Waiting)
    }

    fn send(
        &self,
        id: u16,
        name: &[u8],
        stack: &Stack,
        card: &mut Card,
        out: &mut [u8; FRAME],
    ) -> Option<()> {
        let target = self.target(stack)?;
        let mut packet = [0; LONGEST + 18];
        let len = dns::query(id, name, &mut packet)?;
        let (_, frame) = stack.send_to(RESOLVER, self.port, target, filled(&packet, len), out);
        if frame > 0 {
            card.send(filled(out, frame)).ok()?;
        }
        Some(())
    }

    fn poll(&mut self, now: u64, stack: &mut Stack, card: &mut Card, out: &mut [u8; FRAME]) {
        let target = self.target(stack);
        let mut packet = [0; DATAGRAM];
        while let Some((address, port, len)) = stack.receive_from(RESOLVER, self.port, &mut packet)
        {
            if Some((address, port)) != target {
                continue;
            }
            for entry in self.names.iter_mut().flatten() {
                let Lookup::Pending { id, .. } = entry.lookup else {
                    continue;
                };
                entry.lookup = match dns::answer(id, entry.text(), filled(&packet, len)) {
                    Some(Answer::Found(address, ttl)) => {
                        let remembered = u64::from(ttl)
                            .saturating_mul(1000)
                            .clamp(REMEMBER_FOUND.0, REMEMBER_FOUND.1);
                        Lookup::Found(address, now.saturating_add(remembered))
                    }
                    Some(Answer::Missing) => Lookup::Missing(now.saturating_add(REMEMBER_MISSING)),
                    None => continue,
                };
            }
        }
        let mut names = self.names;
        for entry in names.iter_mut().flatten() {
            let Lookup::Pending { id, at, tries } = entry.lookup else {
                continue;
            };
            if now.wrapping_sub(at) < ASK_AGAIN {
                continue;
            }
            entry.lookup = if tries >= TRIES {
                Lookup::Missing(now.saturating_add(REMEMBER_MISSING))
            } else {
                let _ = self.send(id, entry.text(), stack, card, out);
                Lookup::Pending {
                    id,
                    at: now,
                    tries: tries.saturating_add(1),
                }
            };
        }
        self.names = names;
    }
}

fn idle(interrupts: Option<&Interrupts>, now: u64, clients: &[Client]) {
    match interrupts {
        Some(interrupts) => {
            let channels: Vec<u64> = clients.iter().map(|client| client.channel).collect();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a wait that ends early or fails only makes the loop look again sooner"
            )]
            let _ = interrupts.wait(&channels, now.saturating_add(PAUSE));
        }
        None => yield_now(),
    }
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
    let (mut card, mac) = match Card::open(argument & !driver::TEST_MODE == 1) {
        Ok(opened) => opened,
        Err(failure) => {
            driver::report(CONSOLE, "net", failure);
            return 1;
        }
    };
    let failed = run(&mut card, mac, argument & driver::TEST_MODE != 0).is_err();
    if card.device.reset().is_err() || failed {
        return 1;
    }
    0
}
