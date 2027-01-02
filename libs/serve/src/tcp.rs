//! The `tcp_listener` and `tcp` protocols of the ports and connections that
//! `internet` opened. `accept`, `read`, `write` and `ready` are served yet.
//!
//! Attack: `fuzz serve_internet`

use adkos_net::{Broken, FRAME, Owner, Stack};
use adkos_protocols::tcp::{
    self, MAX_DATA, ReadRequest, ReadResponse, WriteRequest, WriteResponse,
};
use adkos_protocols::tcp_listener::{self, AcceptResponse, Address, Place};
use adkos_wire::{self as wire, Bytes, Handle, Header, status};

use crate::directory::Pairs;
use crate::internet::{Link, Service};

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

    /// Tells the client through `send` that it is worth trying again, if it is.
    /// What could not be sent is told the next time.
    pub(crate) fn tell(&mut self, stack: &Stack, now: u64, send: impl FnOnce() -> bool) {
        let is_ready = self.waits
            && now >= self.not_before
            && stack.is_waited_for(self.owner, self.port)
            && stack.connections_of(self.owner) < usize::from(stack.limit(self.owner).connections);
        if is_ready && send() {
            self.waits = false;
        }
    }
}

/// A connection that a client has.
#[derive(Debug)]
pub struct Connection {
    /// The owner of the port that it came to.
    pub(crate) owner: Owner,
    pub(crate) id: u16,
    /// Whether the client waits for bytes to read or for an end, and for room to
    /// write.
    waits_to_read: bool,
    waits_to_write: bool,
    /// How many of the bytes that wait it read and kept.
    seen: usize,
}

impl Connection {
    const fn new(owner: Owner, id: u16) -> Self {
        Self {
            owner,
            id,
            waits_to_read: true,
            waits_to_write: true,
            seen: 0,
        }
    }

    /// As [`Listener::tell`]. Room is told once half of it is free, so that the
    /// client does not write a little at a time.
    pub(crate) fn tell(&mut self, stack: &Stack, send: impl FnOnce() -> bool) {
        let is_ready = stack.status(self.owner, self.id).is_none_or(|status| {
            let has_news = status.unread > self.seen || status.has_ended;
            let has_room = status.room >= adkos_net::BUFFER / 2 || status.broken.is_some();
            (self.waits_to_read && has_news) || (self.waits_to_write && has_room)
        });
        let waits = self.waits_to_read || self.waits_to_write;
        if waits && is_ready && send() {
            (self.waits_to_read, self.waits_to_write) = (false, false);
        }
    }
}

/// Why nothing more can be done with a connection that broke off.
const fn failure(broken: Broken) -> tcp::Failure {
    match broken {
        Broken::Reset => tcp::Failure::Reset,
        Broken::TimedOut => tcp::Failure::TimedOut,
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
        let connection = Connection::new(owner, id);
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
            _ => {
                let unknown = Err::<&u32, _>(status::UNKNOWN_METHOD);
                wire::answer(header, unknown, level, bytes, &mut [])
            }
        }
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
        let (owner, id) = (connection.owner, connection.id);
        let status = self.stack.status(owner, id).ok_or(tcp::Failure::Reset)?;
        let most = usize::try_from(asked.most).unwrap_or(MAX_DATA);
        let len = most.min(MAX_DATA).min(status.unread);
        if most == 0 {
            return Err(tcp::Failure::Refused);
        }
        let wants_more = asked.keep && len < most;
        if (status.unread == 0 || wants_more)
            && let Some(broken) = status.broken
        {
            return Err(failure(broken));
        }
        let ended = len == status.unread && status.has_ended && status.broken.is_none();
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
        let (owner, id) = (connection.owner, connection.id);
        let status = self.stack.status(owner, id).ok_or(tcp::Failure::Reset)?;
        if let Some(broken) = status.broken {
            return Err(failure(broken));
        }
        let (taken, rest) = asked.data.0.split_at(status.room.min(asked.data.0.len()));
        connection.waits_to_write |= !rest.is_empty();
        let mut written = 0;
        while let Some(left) = taken.get(written..).filter(|left| !left.is_empty()) {
            let mut frame = [0; FRAME];
            let (more, sent) = self.stack.write(owner, id, left, &mut frame);
            self.send_frame(&frame, sent);
            match more {
                Ok(more) if more > 0 => written = written.saturating_add(more),
                _ => break,
            }
        }
        Ok(WriteResponse::default().with_written(u32::try_from(written).unwrap_or(u32::MAX)))
    }

    /// Ends a connection whose client closed its channel. What was written is
    /// still sent.
    pub(crate) fn end_connection(&mut self, connection: &Connection) {
        let mut frame = [0; FRAME];
        let (owner, id) = (connection.owner, connection.id);
        let (sent, _) = self.stack.close(owner, id, &mut frame);
        self.send_frame(&frame, sent);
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
