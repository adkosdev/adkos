//! The `tcp_listener` and `tcp` protocols of the ports and connections that
//! `internet` opened. `accept`, `ends`, `read`, `write`, `finish` and `ready` are
//! served yet.
//!
//! Attack: `fuzz serve_internet`

use alloc::string::String;
use alloc::vec::Vec;

use adkos_net::dns::names::Names;
use adkos_net::{Broken, FRAME, MSS, Owner, Stack, Status};
use adkos_protocols::internet;
use adkos_protocols::tcp::{
    self, EndsResponse, FinishResponse, MAX_DATA, ReadRequest, ReadResponse, WriteRequest,
    WriteResponse,
};
use adkos_protocols::tcp_listener::{self, AcceptResponse, Address, Place};
use adkos_wire::{self as wire, Bytes, Handle, Header, status};

use crate::directory::Pairs;
use crate::internet::{Link, NO_NETWORK, Service};
use crate::resolver::{Resolver, due};
use crate::udp::is_elsewhere;

/// How long until a channel for a connection is tried again, in milliseconds.
const PAUSE: u64 = 1000;

/// A port where connections come in.
#[derive(Debug)]
pub struct Listener {
    pub(crate) owner: Owner,
    pub(crate) port: u16,
    /// Whether the client waits to be told that there is one to take.
    waits: bool,
    /// When a channel for a connection may be tried again, after there was none.
    not_before: u64,
}

impl Listener {
    pub(crate) const fn new(owner: Owner, port: u16) -> Self {
        Self {
            owner,
            port,
            waits: true,
            not_before: 0,
        }
    }

    /// When it is worth telling the client to try again, if no frame comes before;
    /// in the past if it was not told yet.
    pub(crate) fn due(&self, stack: &Stack) -> Option<u64> {
        let most = usize::from(stack.limit(self.owner).connections);
        let is_ready = self.waits
            && stack.is_waited_for(self.owner, self.port)
            && stack.connections_of(self.owner) < most;
        is_ready.then_some(self.not_before)
    }

    /// Tells the client through `send` that it is worth trying again, if it is.
    /// What could not be sent is told the next time.
    pub(crate) fn tell(&mut self, stack: &Stack, now: u64, send: impl FnOnce() -> bool) {
        if self.due(stack).is_some_and(|due| now >= due) && send() {
            self.waits = false;
        }
    }
}

/// How many times it asks where the machine is that it goes through, and how
/// long it waits for each answer.
const ASKS: u8 = 3;
const ASKING: u64 = 1000;

/// What there is of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// It looks for the address of the name it goes to.
    Naming,
    /// It looks for the way there.
    Looking(Search),
    /// The stack has it.
    Has(u16),
    /// It never opened.
    Failed(tcp::Failure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Search {
    to: End,
    /// Until when it waits for the network, or for an answer.
    until: u64,
    asks: u8,
}

impl Search {
    const fn new(to: End, now: u64) -> Self {
        let until = now.saturating_add(NO_NETWORK);
        Self { to, until, asks: 0 }
    }
}

/// The name that a connection goes to, and what is known of it.
#[derive(Debug)]
struct Naming {
    name: String,
    port: u16,
    since: u64,
    names: Names,
}

/// A connection that a client has.
#[derive(Debug)]
pub struct Connection {
    /// The owner of the port that it came to, or its own if it goes out.
    pub(crate) owner: Owner,
    phase: Phase,
    /// The name to look up, while it does.
    naming: Option<Naming>,
    /// Whether the client waits for bytes to read or for an end, and for room to
    /// write.
    waits_to_read: bool,
    waits_to_write: bool,
    /// How many of the bytes that wait it read and kept.
    seen: usize,
}

impl Connection {
    const fn new(owner: Owner, phase: Phase) -> Self {
        Self {
            owner,
            phase,
            naming: None,
            waits_to_read: true,
            waits_to_write: true,
            seen: 0,
        }
    }

    /// A connection of `owner` that goes out `to` a place.
    pub(crate) const fn outgoing(owner: Owner, to: End, now: u64) -> Self {
        Self::new(owner, Phase::Looking(Search::new(to, now)))
    }

    /// A connection of `owner` that goes out to a port of a name.
    pub(crate) fn to_name(owner: Owner, (name, port): (&str, u16), now: u64) -> Self {
        let naming = Naming {
            name: name.into(),
            port,
            since: now,
            names: Names::new(),
        };
        Self {
            naming: Some(naming),
            ..Self::new(owner, Phase::Naming)
        }
    }

    /// What it asked for, while it looks for its address.
    pub(crate) fn names(&mut self) -> Option<&mut Names> {
        self.naming.as_mut().map(|naming| &mut naming.names)
    }

    /// A connection of `owner` to where this machine cannot go.
    pub(crate) const fn unreachable(owner: Owner) -> Self {
        Self::new(owner, Phase::Failed(tcp::Failure::Unreachable))
    }

    /// The number that the stack knows it by, and what it tells of it, once it
    /// opened; else why it did not.
    fn opened(&self, stack: &Stack) -> Result<(u16, Status), tcp::Failure> {
        let id = match self.phase {
            Phase::Naming | Phase::Looking(_) => return Err(tcp::Failure::Opening),
            Phase::Failed(failure) => return Err(failure),
            Phase::Has(id) => id,
        };
        let status = stack.status(self.owner, id).ok_or(tcp::Failure::Reset)?;
        match status.broken {
            _ if status.is_opening => Err(tcp::Failure::Opening),
            Some(broken @ (Broken::Rejected | Broken::Unanswered)) => Err(failure(broken)),
            _ => Ok((id, status)),
        }
    }

    /// As [`Self::opened`], and remembers to tell a client that came too early.
    fn open(&mut self, stack: &Stack) -> Result<(u16, Status), tcp::Failure> {
        let opened = self.opened(stack);
        if opened == Err(tcp::Failure::Opening) {
            (self.waits_to_read, self.waits_to_write) = (true, true);
        }
        opened
    }

    /// Whether there is what the client waits for. Room is told once half of it
    /// is free, so that the client does not write a little at a time.
    fn is_ready(&self, stack: &Stack) -> bool {
        let waits = self.waits_to_read || self.waits_to_write;
        let is_ready = self.opened(stack).map_or_else(
            |failure| failure != tcp::Failure::Opening,
            |(_, status)| {
                let has_news = status.unread > self.seen || status.is_over();
                let has_room = status.room >= adkos_net::BUFFER / 2
                    || status.has_finished
                    || status.broken.is_some();
                (self.waits_to_read && has_news) || (self.waits_to_write && has_room)
            },
        );
        waits && is_ready
    }

    /// As [`Listener::due`], or when it goes on looking for its way.
    pub(crate) fn due(&self, stack: &Stack) -> Option<u64> {
        if let Some(naming) = &self.naming {
            return Some(due(&naming.names, (&naming.name, naming.since), stack));
        }
        match self.phase {
            Phase::Looking(search) if search.asks > 0 || stack.lease().is_none() => {
                Some(search.until)
            }
            Phase::Looking(_) => Some(0),
            _ => self.is_ready(stack).then_some(0),
        }
    }

    /// As [`Listener::tell`].
    pub(crate) fn tell(&mut self, stack: &Stack, send: impl FnOnce() -> bool) {
        if self.is_ready(stack) && send() {
            (self.waits_to_read, self.waits_to_write) = (false, false);
        }
    }
}

/// An address and a port, where a connection ends.
type End = (adkos_net::Address, u16);

/// The same in the words of `tcp`.
fn place((address, port): &End) -> tcp::Place<'_> {
    let address = tcp::Address::default().with_ip(Bytes(address));
    tcp::Place::default().with_address(address).with_port(*port)
}

/// Why nothing more can be done with a connection that broke off.
const fn failure(broken: Broken) -> tcp::Failure {
    match broken {
        Broken::Rejected => tcp::Failure::Rejected,
        Broken::Reset => tcp::Failure::Reset,
        Broken::Unanswered | Broken::TimedOut => tcp::Failure::TimedOut,
    }
}

/// Why the name that a connection goes to has no address, in the words of `tcp`.
const fn unnamed(failure: internet::Failure) -> tcp::Failure {
    match failure {
        internet::Failure::NotFound => tcp::Failure::NotFound,
        internet::Failure::NoNetwork => tcp::Failure::NoNetwork,
        internet::Failure::TimedOut => tcp::Failure::TimedOut,
        _ => tcp::Failure::Refused,
    }
}

impl<P: Pairs + Link> Service<'_, P> {
    /// Answers `request`, which came with `header` on the `channel` of a port,
    /// into `bytes` and `handles`, and returns how many of each it used.
    ///
    /// # Errors
    ///
    /// When there is no room for the answer.
    pub fn answer_listener(
        &mut self,
        channel: u64,
        (header, request): (&Header, &tcp_listener::Request),
        (level, bytes, handles): (u32, &mut [u8], &mut [u64]),
    ) -> Result<(usize, usize), wire::Error> {
        let taken = match request {
            tcp_listener::Request::Accept(_) => {
                let taken = self.accept(channel);
                let listener = self.sockets.listeners.get_mut(&channel);
                if let Some(listener) = listener.filter(|_| taken.is_err()) {
                    listener.waits = true;
                }
                taken.map_err(tcp_listener::Failure::value)
            }
            _ => Err(status::UNKNOWN_METHOD),
        };
        let response = taken.as_ref().map(|(given, address, port)| {
            let address = Address::default().with_ip(Bytes(address));
            let peer = Place::default().with_address(address).with_port(*port);
            AcceptResponse::default()
                .with_connection(Handle::new(*given))
                .with_peer(peer)
        });
        let response = response.as_ref().map_err(|code| **code);
        wire::answer(header, response, level, bytes, handles)
    }

    /// Takes the next connection that waits: the end of its channel for the
    /// client, and where it comes from.
    fn accept(
        &mut self,
        channel: u64,
    ) -> Result<(u64, adkos_net::Address, u16), tcp_listener::Failure> {
        let listener = self.sockets.listeners.get_mut(&channel);
        let listener = listener.ok_or(tcp_listener::Failure::None)?;
        let (owner, port) = (listener.owner, listener.port);
        if !self.stack.is_waited_for(owner, port) {
            return Err(tcp_listener::Failure::None);
        }
        let most = usize::from(self.stack.limit(owner).connections);
        if self.stack.connections_of(owner) >= most {
            return Err(tcp_listener::Failure::NoRoom);
        }
        let Some([own, given]) = self.pairs.pair() else {
            listener.not_before = self.now.saturating_add(PAUSE);
            return Err(tcp_listener::Failure::NoRoom);
        };
        let Some((id, address, remote)) = self.stack.accept(owner, port) else {
            self.pairs.close(own);
            self.pairs.close(given);
            return Err(tcp_listener::Failure::None);
        };
        let connection = Connection::new(owner, Phase::Has(id));
        self.sockets.connections.insert(own, connection);
        Ok((given, address, remote))
    }

    /// Answers `request`, which came with `header` on the `channel` of a
    /// connection, into `bytes`, and returns how many bytes and handles it used.
    ///
    /// # Errors
    ///
    /// When there is no room for the answer.
    pub fn answer_tcp(
        &mut self,
        channel: u64,
        (header, request): (&Header, &tcp::Request<'_>),
        (level, bytes): (u32, &mut [u8]),
    ) -> Result<(usize, usize), wire::Error> {
        match request {
            tcp::Request::Read(asked) => {
                let mut data = [0; MAX_DATA];
                let read = self.read(channel, *asked, &mut data);
                let response = read.map(|(len, ended)| {
                    ReadResponse::default()
                        .with_data(Bytes(data.get(..len).unwrap_or_default()))
                        .with_ended(ended)
                });
                let response = response.as_ref().map_err(|failure| failure.value());
                wire::answer(header, response, level, bytes, &mut [])
            }
            tcp::Request::Write(asked) => {
                let written = self.write(channel, asked);
                let written = written.as_ref().map_err(|failure| failure.value());
                wire::answer(header, written, level, bytes, &mut [])
            }
            tcp::Request::Finish(_) => {
                let finished = self.finish(channel);
                let finished = finished.as_ref().map_err(|failure| failure.value());
                wire::answer(header, finished, level, bytes, &mut [])
            }
            tcp::Request::Ends(_) => {
                let ends = self.ends(channel);
                let ends = ends.as_ref().map(|(here, peer)| {
                    EndsResponse::default()
                        .with_here(place(here))
                        .with_peer(place(peer))
                });
                let ends = ends.as_ref().map_err(|failure| failure.value());
                wire::answer(header, ends, level, bytes, &mut [])
            }
            _ => {
                let unknown = Err::<&u32, _>(status::UNKNOWN_METHOD);
                wire::answer(header, unknown, level, bytes, &mut [])
            }
        }
    }

    /// Goes on with the connections that look for their way, and asks `resolver`
    /// where the names are that they go to. `seed` gives a number that nobody can
    /// guess, other each time; without one they wait.
    pub fn look(&mut self, resolver: &Resolver, mut seed: impl FnMut() -> Option<u32>) {
        self.find_names(resolver, &mut seed);
        let channels: Vec<u64> = self.sockets.connections.keys().copied().collect();
        for channel in channels {
            let Some(connection) = self.sockets.connections.get(&channel) else {
                continue;
            };
            if let Phase::Looking(search) = connection.phase {
                let phase = self.search(connection.owner, search, &mut seed);
                if let Some(connection) = self.sockets.connections.get_mut(&channel) {
                    connection.phase = phase;
                }
            }
        }
    }

    /// Goes on with the connections that look for the address of a name.
    fn find_names(&mut self, resolver: &Resolver, seed: &mut impl FnMut() -> Option<u32>) {
        for connection in self.sockets.connections.values_mut() {
            let Some(naming) = &mut connection.naming else {
                continue;
            };
            let asked = (naming.name.as_str(), naming.since);
            let way = (&*self.stack, &mut *self.pairs, self.now);
            let port = naming.port;
            let found = resolver.look_up(&mut naming.names, asked, way, &mut *seed);
            if let Some(found) = found {
                connection.naming = None;
                connection.phase = match found {
                    Ok((ip, _)) => Phase::Looking(Search::new((ip, port), self.now)),
                    Err(failure) => Phase::Failed(unnamed(failure)),
                };
            }
        }
    }

    /// What becomes of a connection of `owner` that looks for its way.
    fn search(
        &mut self,
        owner: Owner,
        search: Search,
        seed: &mut impl FnMut() -> Option<u32>,
    ) -> Phase {
        let is_late = self.now >= search.until;
        let Some(lease) = self.stack.lease() else {
            return if is_late {
                Phase::Failed(tcp::Failure::NoNetwork)
            } else {
                Phase::Looking(search)
            };
        };
        let Some(is_known) = self
            .stack
            .reaches(search.to.0)
            .filter(|_| is_elsewhere(search.to.0, lease) == Some(true))
        else {
            return Phase::Failed(tcp::Failure::Unreachable);
        };
        if !is_known && search.asks > 0 && !is_late {
            return Phase::Looking(search);
        }
        if !is_known && search.asks >= ASKS {
            return Phase::Failed(tcp::Failure::Unreachable);
        }
        let Some(seed) = seed() else {
            return Phase::Looking(search);
        };
        self.stack.seed(seed);
        let mut frame = [0; FRAME];
        let (id, sent) = self.stack.connect(owner, search.to, &mut frame);
        self.send_frame(&frame, sent);
        match id {
            Some(id) => Phase::Has(id),
            None if is_known => Phase::Failed(tcp::Failure::Full),
            None => Phase::Looking(Search {
                until: self.now.saturating_add(ASKING),
                asks: search.asks.saturating_add(1),
                ..search
            }),
        }
    }

    /// The places that a connection joins: here, and the peer's.
    fn ends(&mut self, channel: u64) -> Result<(End, End), tcp::Failure> {
        let connection = self.sockets.connections.get_mut(&channel);
        let connection = connection.ok_or(tcp::Failure::Refused)?;
        let (id, _) = connection.open(self.stack)?;
        let ends = self.stack.ends(connection.owner, id);
        let (port, peer) = ends.ok_or(tcp::Failure::Reset)?;
        let here = self.stack.lease().map_or([0; 4], |lease| lease.address);
        Ok(((here, port), peer))
    }

    /// Ends what the client writes.
    fn finish(&mut self, channel: u64) -> Result<FinishResponse, tcp::Failure> {
        let connection = self.sockets.connections.get_mut(&channel);
        let connection = connection.ok_or(tcp::Failure::Refused)?;
        let (id, status) = connection.open(self.stack)?;
        if let Some(broken) = status.broken {
            return Err(failure(broken));
        }
        if status.has_finished {
            return Err(tcp::Failure::Closed);
        }
        let mut frame = [0; FRAME];
        let sent = self.stack.finish(connection.owner, id, &mut frame);
        self.send_frame(&frame, sent);
        Ok(FinishResponse::default())
    }

    /// Reads to `data`, and returns how many bytes and whether no more come. Of a
    /// connection that broke off, one who keeps the bytes learns how when it asks
    /// for more than there are.
    fn read(
        &mut self,
        channel: u64,
        asked: ReadRequest,
        data: &mut [u8; MAX_DATA],
    ) -> Result<(usize, bool), tcp::Failure> {
        let connection = self.sockets.connections.get_mut(&channel);
        let connection = connection.ok_or(tcp::Failure::Refused)?;
        let owner = connection.owner;
        let (id, status) = connection.open(self.stack)?;
        let most = usize::try_from(asked.most).unwrap_or(MAX_DATA);
        let len = most.min(MAX_DATA).min(status.unread);
        if most == 0 {
            return Err(tcp::Failure::Refused);
        }
        let wants_more = asked.keep && len < most;
        if !status.has_ended
            && (status.unread == 0 || wants_more)
            && let Some(broken) = status.broken
        {
            return Err(failure(broken));
        }
        let ended = len == status.unread && status.has_ended;
        connection.waits_to_read |= len < most && !ended;
        let data = data.get_mut(..len).ok_or(tcp::Failure::Refused)?;
        if asked.keep {
            let unread = self.stack.unread(owner, id).get(..len);
            data.copy_from_slice(unread.ok_or(tcp::Failure::Refused)?);
            connection.seen = connection.seen.max(len);
        } else {
            connection.seen = connection.seen.saturating_sub(len);
            let mut frame = [0; FRAME];
            let (_, sent) = self.stack.read(owner, id, data, &mut frame);
            self.send_frame(&frame, sent);
        }
        Ok((len, ended))
    }

    /// Takes as much as there is room for.
    fn write(
        &mut self,
        channel: u64,
        asked: &WriteRequest<'_>,
    ) -> Result<WriteResponse, tcp::Failure> {
        let connection = self.sockets.connections.get_mut(&channel);
        let connection = connection.ok_or(tcp::Failure::Refused)?;
        let owner = connection.owner;
        let (id, status) = connection.open(self.stack)?;
        if let Some(broken) = status.broken {
            return Err(failure(broken));
        }
        if status.has_finished {
            return Err(tcp::Failure::Closed);
        }
        let (taken, rest) = asked.data.0.split_at(status.room.min(asked.data.0.len()));
        connection.waits_to_write |= !rest.is_empty();
        let mut written = 0_usize;
        for segment in taken.chunks(MSS) {
            let mut frame = [0; FRAME];
            let (more, sent) = self.stack.write(owner, id, segment, &mut frame);
            self.send_frame(&frame, sent);
            written = written.saturating_add(more.unwrap_or(0));
        }
        Ok(WriteResponse::default().with_written(u32::try_from(written).unwrap_or(u32::MAX)))
    }

    /// Ends a connection whose client closed its channel. What was written is
    /// still sent.
    pub(crate) fn end_connection(&mut self, connection: &Connection) {
        let mut frame = [0; FRAME];
        if let Phase::Has(id) = connection.phase {
            let (sent, _) = self.stack.close(connection.owner, id, &mut frame);
            self.send_frame(&frame, sent);
        }
    }

    /// Takes no more connections on a port whose client closed its channel, and
    /// breaks off those that nobody took.
    pub(crate) fn end_listener(&mut self, listener: &Listener) {
        self.stack.unlisten(listener.owner, listener.port);
        let mut frame = [0; FRAME];
        while let Some(sent) = self.stack.reset_unheard(&mut frame) {
            self.send_frame(&frame, sent);
        }
    }

    /// Sends the first `len` bytes of `frame`, if there are any.
    pub(crate) fn send_frame(&mut self, frame: &[u8; FRAME], len: usize) {
        if let Some(frame) = frame.get(..len).filter(|frame| !frame.is_empty()) {
            self.pairs.send(frame);
        }
    }
}
