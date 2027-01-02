//! The ports and connections of this program for TCP, over the `internet`,
//! `tcp_listener` and `tcp` protocols.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

use adkos_protocols::internet::Address;
use adkos_protocols::internet::{
    self, ConnectNameRequest, ConnectNameResponse, ConnectRequest, ConnectResponse, ListenRequest,
    ListenResponse,
};
use adkos_protocols::tcp::{
    self as tcp, EndsRequest, EndsResponse, FinishRequest, FinishResponse, ReadRequest,
    ReadResponse, Request, WriteRequest, WriteResponse,
};
pub use adkos_protocols::tcp::{Failure, MAX_DATA};
use adkos_protocols::tcp_listener::{self, AcceptRequest, AcceptResponse};
use adkos_wire::{Bytes, Text, Wire};

use super::protocol::{self, patience};
use super::ready::{self, GIVE, OPEN, Ready, TAKE};
pub use super::udp::NotOpened;
use super::{Error, MAX_MESSAGE};

/// Why a call on a connection did not succeed.
pub type Fault = protocol::Fault<Failure>;

/// Why no connection was taken.
pub type NotTaken = protocol::Fault<tcp_listener::Failure>;

/// A port where connections come in, which closes when dropped.
#[derive(Debug)]
pub struct Listener(Ready);

impl Listener {
    /// Opens `port` of every address of this machine, or a free one if it is 0,
    /// through `channel`, which speaks `internet`, for as many `connections` at
    /// once. Returns which port it is too.
    pub fn open(channel: u64, port: u16, connections: u32) -> Result<(Self, u16), NotOpened> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let at = internet::Place::default().with_port(port);
        let asked = ListenRequest::default()
            .with_at(at)
            .with_connections(connections);
        let request = internet::Request::Listen(asked);
        let opened: ListenResponse = protocol::ask(
            channel,
            patience::NET,
            |call, bytes, handles| request.encode(call, internet::SINCE, bytes, handles),
            (&mut buffer, &mut slot),
            internet::SINCE,
            internet::Failure::from_value,
        )?;
        let speaks = (
            tcp_listener::PROTOCOL,
            tcp_listener::SINCE,
            tcp_listener::READY,
        );
        let ready = Ready::new(opened.listener.raw(), speaks);
        Ok((Self(ready), opened.port))
    }

    /// Takes the next connection; `None` when none waits or as many as asked
    /// for are open, and [`Self::wait`] tells when to try again.
    pub fn accept(&self) -> Result<Option<Connection>, NotTaken> {
        if self.0.is_dry(TAKE).map_err(NotTaken::Channel)? {
            return Ok(None);
        }
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = tcp_listener::Request::Accept(AcceptRequest::default());
        let taken: Result<AcceptResponse<'_>, _> = self.0.ask(
            |call, level, bytes, handles| request.encode(call, level, bytes, handles),
            (&mut buffer, &mut slot),
            tcp_listener::Failure::from_value,
        );
        match taken {
            Ok(taken) => Ok(Some(Connection::on(taken.connection.raw()))),
            Err(NotTaken::Failed(tcp_listener::Failure::None | tcp_listener::Failure::NoRoom)) => {
                self.0.dries(TAKE);
                Ok(None)
            }
            Err(fault) => Err(fault),
        }
    }

    /// Waits until it is worth trying again, or until `deadline`, which is
    /// [`Error::TimedOut`].
    pub fn wait(&self, deadline: u64) -> Result<(), Error> {
        ready::wait(&[&self.0], deadline)
    }
}

/// A connection. When dropped, what was written is still sent, unless something
/// was left to read: then the peer is told that it broke off.
#[derive(Debug)]
pub struct Connection(Ready);

impl Connection {
    /// Starts a connection to `port` of `address`, in IPv4, through `channel`,
    /// which speaks `internet`. [`Self::is_open`] tells how it goes.
    pub fn start(channel: u64, address: [u8; 4], port: u16) -> Result<Self, NotOpened> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let address = Address::default().with_ip(Bytes(&address));
        let to = internet::Place::default()
            .with_address(address)
            .with_port(port);
        let request = internet::Request::Connect(ConnectRequest::default().with_to(to));
        let started: ConnectResponse = protocol::ask(
            channel,
            patience::NET,
            |call, bytes, handles| request.encode(call, internet::SINCE, bytes, handles),
            (&mut buffer, &mut slot),
            internet::SINCE,
            internet::Failure::from_value,
        )?;
        Ok(Self::on(started.connection.raw()))
    }

    /// As [`Self::start`], to `port` of `name`. [`Self::is_open`] tells too if it
    /// has no address.
    pub fn start_to(channel: u64, name: &str, port: u16) -> Result<Self, NotOpened> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let asked = ConnectNameRequest::default()
            .with_name(Text(name))
            .with_port(port);
        let request = internet::Request::ConnectName(asked);
        let started: ConnectNameResponse = protocol::ask(
            channel,
            patience::NET,
            |call, bytes, handles| request.encode(call, internet::SINCE, bytes, handles),
            (&mut buffer, &mut slot),
            internet::SINCE,
            internet::Failure::from_value,
        )?;
        Ok(Self::on(started.connection.raw()))
    }

    const fn on(channel: u64) -> Self {
        Self(Ready::new(channel, (tcp::PROTOCOL, tcp::SINCE, tcp::READY)))
    }

    /// Whether it opened, or why it never will. Until then [`Self::wait`] tells
    /// when to ask again.
    pub fn is_open(&self) -> Result<bool, Fault> {
        if self.0.is_dry(OPEN).map_err(Fault::Channel)? {
            return Ok(false);
        }
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = Request::Ends(EndsRequest::default());
        match self.ask::<EndsResponse<'_>>(&request, (&mut buffer, &mut slot)) {
            Ok(_) => Ok(true),
            Err(Fault::Failed(Failure::Opening)) => {
                self.0.dries(OPEN | GIVE | TAKE);
                Ok(false)
            }
            Err(fault) => Err(fault),
        }
    }

    /// Ends what this side writes, which the peer reads to its end. It can still
    /// be read.
    pub fn finish(&self) -> Result<(), Fault> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = Request::Finish(FinishRequest::default());
        let finished = self.ask(&request, (&mut buffer, &mut slot));
        finished.map(|FinishResponse { .. }| self.0.asks_again(GIVE))
    }

    /// Reads as many bytes as there are into `data`, at most [`MAX_DATA`], and
    /// returns how many and whether no more come after them. When they are fewer
    /// than it has room for, [`Self::wait`] tells when more came.
    pub fn read(&self, data: &mut [u8]) -> Result<(usize, bool), Fault> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let room = data.len().min(MAX_DATA);
        if room == 0 || self.0.is_dry(TAKE).map_err(Fault::Channel)? {
            return Ok((0, false));
        }
        let most = u32::try_from(room).unwrap_or(u32::MAX);
        let request = Request::Read(ReadRequest::default().with_most(most));
        let read: ReadResponse<'_> = self.ask(&request, (&mut buffer, &mut slot))?;
        let into = data.get_mut(..read.data.0.len());
        into.ok_or(Fault::Failed(Failure::Refused))?
            .copy_from_slice(read.data.0);
        if read.data.0.len() < room && !read.ended {
            self.0.dries(TAKE);
        }
        Ok((read.data.0.len(), read.ended))
    }

    /// Writes as many bytes of `data` as there is room for, at most
    /// [`MAX_DATA`], and returns how many. When they are not all that it took,
    /// [`Self::wait`] tells when there is room again.
    pub fn write(&self, data: &[u8]) -> Result<usize, Fault> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        if self.0.is_dry(GIVE).map_err(Fault::Channel)? {
            return Ok(0);
        }
        let data = data.get(..MAX_DATA).unwrap_or(data);
        let request = Request::Write(WriteRequest::default().with_data(Bytes(data)));
        let written: WriteResponse = self.ask(&request, (&mut buffer, &mut slot))?;
        let written = usize::try_from(written.written).unwrap_or(data.len());
        if written < data.len() {
            self.0.dries(GIVE);
        }
        Ok(written.min(data.len()))
    }

    /// Waits until it is worth trying again, or until `deadline`, which is
    /// [`Error::TimedOut`].
    pub fn wait(&self, deadline: u64) -> Result<(), Error> {
        ready::wait(&[&self.0], deadline)
    }

    fn ask<'b, T: Wire<'b>>(
        &self,
        request: &Request<'_>,
        answer: (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    ) -> Result<T, Fault> {
        let encode = |call, level, bytes: &mut [u8], handles: &mut [u64]| {
            request.encode(call, level, bytes, handles)
        };
        self.0.ask(encode, answer, Failure::from_value)
    }
}

/// To wait for it along with others, in [`ready::wait`].
impl AsRef<Ready> for Listener {
    fn as_ref(&self) -> &Ready {
        &self.0
    }
}

/// To wait for it along with others, in [`ready::wait`].
impl AsRef<Ready> for Connection {
    fn as_ref(&self) -> &Ready {
        &self.0
    }
}
