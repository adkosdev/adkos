//! The `internet` protocol, which opens sockets that are each a channel of its
//! own, served by `net` over its TCP/IP stack. `connect`,
//! `connect_name`, `listen`, `bind`, `lend` and `resolve` are served yet, the last one by
//! [`Questions`](crate::resolver::Questions), as it waits for its answer.
//!
//! Attack: `fuzz serve_internet`

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use adkos_net::dns::names::Names;
use adkos_net::{Address, Limit, Owner, Stack};
use adkos_protocols::internet::{
    BindResponse, ConnectNameRequest, ConnectNameResponse, ConnectResponse, Failure, LendResponse,
    ListenRequest, ListenResponse, Place, Request, Share,
};
use adkos_wire::{self as wire, Handle, Header, status};

use crate::directory::Pairs;
use crate::resolver::given;
use crate::tcp::{Connection, Listener};
use crate::udp::Socket;

/// The first of the ports that a program gets when it asks for any.
pub const EPHEMERAL: u16 = 49152;

/// How long what goes out waits for the network to be up, in milliseconds.
pub const NO_NETWORK: u64 = 10_000;

/// Whether what `method` asks for needs an address of the machine: a channel
/// that is lent does not until somebody uses it.
#[must_use]
pub const fn needs_network(method: u32) -> bool {
    use adkos_protocols::internet::{BIND, CONNECT, CONNECT_NAME, LISTEN, RESOLVE};
    matches!(method, BIND | CONNECT | CONNECT_NAME | LISTEN | RESOLVE)
}

/// Where frames for the network go.
pub trait Link {
    fn send(&mut self, frame: &[u8]);
}

/// Who asks for a socket, and who the socket is going to be for the stack: what
/// it holds is lent by the first one, so it may outlive it.
#[derive(Debug, Clone, Copy)]
pub struct Opener {
    pub owner: Owner,
    pub socket: Owner,
    /// A number that nobody can guess, other each time.
    pub seed: u32,
    /// Why it may not lend channels, if it may not.
    pub lends: Result<(), Failure>,
}

/// A new client, to which another lent a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lent {
    pub channel: u64,
    pub owner: Owner,
}

/// What is open, by its channel.
#[derive(Debug, Default)]
pub struct Sockets {
    pub(crate) udp: BTreeMap<u64, Socket>,
    pub(crate) listeners: BTreeMap<u64, Listener>,
    pub(crate) connections: BTreeMap<u64, Connection>,
    /// The owners of ports and connections that closed, which keep their share
    /// until their last connection ends.
    pub(crate) ending: Vec<Owner>,
    /// The owners of sockets whose program ended, which give their share back as
    /// soon as they close.
    left: Vec<Owner>,
    /// The clients that were lent a channel since somebody took them from here.
    pub lent: Vec<Lent>,
}

/// What the channel of a socket speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Udp,
    Listener,
    Connection,
}

impl Sockets {
    #[must_use]
    pub fn kind(&self, channel: u64) -> Option<Kind> {
        if self.udp.contains_key(&channel) {
            Some(Kind::Udp)
        } else if self.listeners.contains_key(&channel) {
            Some(Kind::Listener)
        } else {
            let is_open = self.connections.contains_key(&channel);
            is_open.then_some(Kind::Connection)
        }
    }

    pub fn channels(&self) -> impl Iterator<Item = u64> {
        let (udp, listeners) = (self.udp.keys(), self.listeners.keys());
        udp.chain(listeners).chain(self.connections.keys()).copied()
    }

    /// Whether `owner` is that of a socket, for the stack.
    #[must_use]
    pub fn has(&self, owner: Owner) -> bool {
        self.udp.values().any(|socket| socket.owner == owner)
            || self
                .listeners
                .values()
                .any(|listener| listener.owner == owner)
            || self
                .connections
                .values()
                .any(|connection| connection.owner == owner)
            || self.ending.contains(&owner)
    }

    /// What the connections to a name asked for, for the answers that come.
    pub fn names(&mut self) -> impl Iterator<Item = &mut Names> {
        let connections = self.connections.values_mut();
        connections.filter_map(Connection::names)
    }

    /// Tells each client that waits to try again that it may, through `send`,
    /// which is false for one that does not take its messages: it is told the
    /// next time.
    pub fn tell(&mut self, stack: &Stack, now: u64, send: impl Fn(u64, Kind) -> bool) {
        for (channel, socket) in &mut self.udp {
            socket.tell(stack, now, || send(*channel, Kind::Udp));
        }
        for (channel, listener) in &mut self.listeners {
            listener.tell(stack, now, || send(*channel, Kind::Listener));
        }
        for (channel, connection) in &mut self.connections {
            connection.tell(stack, || send(*channel, Kind::Connection));
        }
    }

    /// When [`Self::tell`] or [`Service::look`] has something to do next, if no
    /// message and no frame comes before; in the past if it can go on at once.
    #[must_use]
    pub fn due(&self, stack: &Stack, now: u64) -> Option<u64> {
        let udp = self.udp.values().map(|socket| socket.due(stack, now));
        let listeners = self.listeners.values().map(|listener| listener.due(stack));
        let connections = self.connections.values();
        let connections = connections.map(|connection| connection.due(stack));
        udp.chain(listeners).chain(connections).flatten().min()
    }

    /// The program `gone` ended, before `stack` releases it: nobody waits for the
    /// connections that it leaves closing, which finish on their own, and their
    /// share goes back at once.
    pub fn leave(&mut self, stack: &mut Stack, gone: Owner) {
        let sockets = self.udp.values().map(|socket| socket.owner);
        let listeners = self.listeners.values().map(|listener| listener.owner);
        let connections = self.connections.values().map(|connection| connection.owner);
        let owners = sockets.chain(listeners).chain(connections);
        let owners = owners.chain(self.ending.iter().copied());
        let lent = owners.filter(|owner| stack.lender(*owner) == Some(gone));
        self.left.extend(lent.collect::<BTreeSet<Owner>>());
        self.settle(stack);
    }

    /// Remembers that `owner` has one thing less open, and gives back its share
    /// later if that was the last.
    fn ends(&mut self, owner: Owner) {
        if !self.has(owner) {
            self.ending.push(owner);
        }
    }

    /// Gives back the share of each port and connection that closed, once the
    /// last connection ended.
    pub fn settle(&mut self, stack: &mut Stack) {
        self.ending.retain(|owner| {
            let is_used = stack.connections_of(*owner) > 0 && !self.left.contains(owner);
            if !is_used {
                stack.release(*owner);
            }
            is_used
        });
        let left = core::mem::take(&mut self.left).into_iter();
        self.left = left.filter(|owner| self.has(*owner)).collect();
    }
}

/// What answers a request: the stack, the sockets, and what goes out.
#[derive(Debug)]
pub struct Service<'s, P> {
    pub stack: &'s mut Stack,
    pub sockets: &'s mut Sockets,
    pub pairs: &'s mut P,
    /// Now, in milliseconds.
    pub now: u64,
}

/// What the bytes of an address are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ip {
    Any,
    V4(Address),
    V6,
}

impl Ip {
    /// `None` when they are not an address.
    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            0 => Some(Self::Any),
            4 => bytes.try_into().ok().map(Self::V4),
            16 => Some(Self::V6),
            _ => None,
        }
    }
}

impl<P: Pairs + Link> Service<'_, P> {
    /// Answers `request`, which came with `header` from `opener`, into `bytes`
    /// and `handles`, and returns how many of each it used.
    ///
    /// # Errors
    ///
    /// When there is no room for the answer.
    pub fn answer(
        &mut self,
        opener: Opener,
        (header, request): (&Header, &Request<'_>),
        (level, bytes, handles): (u32, &mut [u8], &mut [u64]),
    ) -> Result<(usize, usize), wire::Error> {
        match request {
            Request::Connect(connect) => {
                let connection = self.connect(opener, &connect.to).map(|channel| {
                    ConnectResponse::default().with_connection(Handle::new(channel))
                });
                let connection = connection.as_ref().map_err(|failure| failure.value());
                wire::answer(header, connection, level, bytes, handles)
            }
            Request::ConnectName(connect) => {
                let connection = self.connect_name(opener, connect).map(|channel| {
                    ConnectNameResponse::default().with_connection(Handle::new(channel))
                });
                let connection = connection.as_ref().map_err(|failure| failure.value());
                wire::answer(header, connection, level, bytes, handles)
            }
            Request::Bind(bind) => {
                let bound = self.bind(opener, &bind.at).map(|(channel, port)| {
                    BindResponse::default()
                        .with_socket(Handle::new(channel))
                        .with_port(port)
                });
                let bound = bound.as_ref().map_err(|failure| failure.value());
                wire::answer(header, bound, level, bytes, handles)
            }
            Request::Listen(listen) => {
                let listener = self.listen(opener, listen).map(|(channel, port)| {
                    ListenResponse::default()
                        .with_listener(Handle::new(channel))
                        .with_port(port)
                });
                let listener = listener.as_ref().map_err(|failure| failure.value());
                wire::answer(header, listener, level, bytes, handles)
            }
            Request::Lend(asked) => {
                let given = self
                    .lend(opener, &asked.share)
                    .map(|channel| LendResponse::default().with_internet(Handle::new(channel)));
                let given = given.as_ref().map_err(|failure| failure.value());
                wire::answer(header, given, level, bytes, handles)
            }
            _ => {
                let unknown = Err::<&u32, _>(status::UNKNOWN_METHOD);
                wire::answer(header, unknown, level, bytes, handles)
            }
        }
    }

    /// Opens another channel, whose client has `share` at most of what the one of
    /// `opener` has and does not use: its end for the client.
    fn lend(&mut self, opener: Opener, share: &Share) -> Result<u64, Failure> {
        opener.lends?;
        let most = |asked: Option<u32>| {
            asked.map_or(u8::MAX, |asked| u8::try_from(asked).unwrap_or(u8::MAX))
        };
        let ports = most(share.listeners).saturating_add(most(share.others));
        let [channel, given] = self.pairs.pair().ok_or(Failure::Full)?;
        let share = Limit::new(most(share.connections), ports);
        self.stack.lend(opener.owner, opener.socket, share);
        let owner = opener.socket;
        self.sockets.lent.push(Lent { channel, owner });
        Ok(given)
    }

    /// Starts a connection `to` a place: the end of its channel for the client,
    /// which is told there how it goes.
    fn connect(&mut self, opener: Opener, to: &Place<'_>) -> Result<u64, Failure> {
        let connection = match Ip::read(to.address.ip.0).ok_or(Failure::Refused)? {
            Ip::Any | Ip::V4([0 | 224..=255, ..]) => return Err(Failure::Refused),
            _ if to.port == 0 => return Err(Failure::Refused),
            Ip::V4(address) if to.address.network == 0 => {
                Connection::outgoing(opener.socket, (address, to.port), self.now)
            }
            Ip::V4(_) | Ip::V6 => Connection::unreachable(opener.socket),
        };
        self.start(opener, connection)
    }

    /// As [`Self::connect`], to a port of a name.
    fn connect_name(
        &mut self,
        opener: Opener,
        asked: &ConnectNameRequest<'_>,
    ) -> Result<u64, Failure> {
        let name = asked.name.0;
        if asked.port == 0 || given(name) == Err(Failure::Refused) {
            return Err(Failure::Refused);
        }
        let connection = Connection::to_name(opener.socket, (name, asked.port), self.now);
        self.start(opener, connection)
    }

    /// Opens the channel of a `connection` that goes out, with a share of that of
    /// its client.
    fn start(&mut self, opener: Opener, connection: Connection) -> Result<u64, Failure> {
        let share = Limit::new(1, 0);
        let lent = self.stack.lend(opener.owner, opener.socket, share);
        let pair = (lent == share).then(|| self.pairs.pair());
        let Some([own, given]) = pair.flatten() else {
            self.stack.release(opener.socket);
            return Err(Failure::Full);
        };
        self.sockets.connections.insert(own, connection);
        Ok(given)
    }

    /// Opens a port for connections: the end of its channel for the client, and
    /// its number. No `keep` is served yet.
    fn listen(&mut self, opener: Opener, asked: &ListenRequest<'_>) -> Result<(u64, u16), Failure> {
        self.is_here(&asked.at)?;
        let connections = u8::try_from(asked.connections).unwrap_or(u8::MAX);
        if asked.keep != 0 || connections == 0 {
            return Err(Failure::Refused);
        }
        let port = self.free_port(asked.at.port, opener.seed, Stack::is_listening)?;
        let share = Limit::new(connections, 1);
        let lent = self.stack.lend(opener.owner, opener.socket, share);
        let is_whole = u32::from(lent.connections) == asked.connections && lent.ports == 1;
        let pair = if is_whole && self.stack.listen(opener.socket, port) {
            self.pairs.pair()
        } else {
            None
        };
        let Some([own, given]) = pair else {
            self.stack.unlisten(opener.socket, port);
            self.stack.release(opener.socket);
            return Err(Failure::Full);
        };
        let listener = Listener::new(opener.socket, port);
        self.sockets.listeners.insert(own, listener);
        Ok((given, port))
    }

    /// Opens a socket at `at`, a port of the share of the client: the end of its
    /// channel for the client, and its port.
    fn bind(&mut self, opener: Opener, at: &Place<'_>) -> Result<(u64, u16), Failure> {
        self.is_here(at)?;
        let port = self.free_port(at.port, opener.seed, Stack::is_bound)?;
        self.stack
            .lend(opener.owner, opener.socket, Limit::new(0, 1));
        let pair = if self.stack.bind(opener.socket, port) {
            self.pairs.pair()
        } else {
            None
        };
        let Some([own, given]) = pair else {
            self.release(opener.socket, port);
            return Err(Failure::Full);
        };
        let socket = Socket::new(opener.socket, port);
        self.sockets.udp.insert(own, socket);
        Ok((given, port))
    }

    /// Whether a socket can be at `at`, an address of this machine or any.
    fn is_here(&self, at: &Place<'_>) -> Result<(), Failure> {
        let own = self.stack.lease().map(|lease| lease.address);
        let is_own = match Ip::read(at.address.ip.0).ok_or(Failure::Refused)? {
            Ip::Any => true,
            Ip::V4(address) => address == [0; 4] || Some(address) == own,
            Ip::V6 => false,
        };
        if is_own && at.address.network == 0 {
            Ok(())
        } else {
            Err(Failure::NotHere)
        }
    }

    /// The port `asked` for, or if it is 0 one that others cannot guess, unless
    /// it `is_used`.
    fn free_port(
        &self,
        asked: u16,
        seed: u32,
        is_used: impl Fn(&Stack, u16) -> bool,
    ) -> Result<u16, Failure> {
        if asked != 0 {
            let is_free = !is_used(self.stack, asked);
            return is_free.then_some(asked).ok_or(Failure::InUse);
        }
        let first = u16::try_from(seed >> 16).unwrap_or_default() | EPHEMERAL;
        (first..=u16::MAX)
            .chain(EPHEMERAL..first)
            .find(|port| !is_used(self.stack, *port))
            .ok_or(Failure::Full)
    }

    /// Ends what was open on a channel that its client closed.
    pub fn close(&mut self, channel: u64) {
        if let Some(socket) = self.sockets.udp.remove(&channel) {
            self.release(socket.owner, socket.port);
        }
        if let Some(connection) = self.sockets.connections.remove(&channel) {
            self.end_connection(&connection);
            self.sockets.ends(connection.owner);
        }
        if let Some(listener) = self.sockets.listeners.remove(&channel) {
            self.end_listener(&listener);
            self.sockets.ends(listener.owner);
        }
        self.pairs.close(channel);
        self.sockets.settle(self.stack);
    }

    fn release(&mut self, socket: Owner, port: u16) {
        self.stack.unbind(socket, port);
        self.stack.release(socket);
    }
}
