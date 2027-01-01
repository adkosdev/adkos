//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_bytes::le;
use adkos_protocols::program;
use adkos_wire::{Bytes, Text, Wire};

use crate::files::File;
use crate::protocol::{self, patience};
use crate::time::{self, Dates};
use crate::{
    Error, MAX_MESSAGE,
    lane::{self, Lane},
    log, release, socket,
};

pub const CONSOLE: u64 = 0;
pub const PARENT: u64 = 1;
const PATIENCE_MS: u32 = 5000;
const LARGEST: usize = 1 << 20;

#[macro_export]
macro_rules! say {
    ($($text:tt)*) => {
        $crate::app::say(format_args!($($text)*))
    };
}

pub fn say(text: fmt::Arguments<'_>) {
    let mut line = String::new();
    if line.write_fmt(text).is_ok() {
        log(CONSOLE, line.as_bytes());
    }
}

#[derive(Debug)]
pub struct Handle(u64);

impl Handle {
    #[must_use]
    pub const fn raw(&self) -> u64 {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        release(self.0);
    }
}

/// The name under which a program asks for what its line lends after `with`.
pub const LENT: &str = "adkos.file";

/// The file or the item that the line lends after `with`, to read and write.
/// It is handed over once, so the program keeps it, and without one this is
/// [`Error::NotFound`].
pub fn file() -> Result<File, Error> {
    lent(LENT).map(File::on)
}

/// The channel of what the parent lent under `name`, which it gives once.
pub fn lent(name: &str) -> Result<u64, Error> {
    let ask = program::Request::Lent(program::LentRequest::default().with_name(Text(name)));
    given(&ask, |given: program::LentResponse| given.object.raw())
}

/// The dates by the time of day, or [`Error::NotFound`] when the program is not
/// told it: `app::dates()?.now()` is the date of now.
pub fn dates() -> Result<Dates, Error> {
    let ask = program::Request::Time(program::TimeRequest::default());
    let channel = given(&ask, |given: program::TimeResponse| given.time.raw())?;
    time::read(Handle(channel).raw()).map(Dates)
}

/// The handle that `raw` finds in what the parent answers to `ask`.
fn given<T: for<'s> Wire<'s>>(
    ask: &program::Request<'_>,
    raw: impl FnOnce(T) -> u64,
) -> Result<u64, Error> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let given: Result<T, _> = protocol::ask(
        PARENT,
        patience::USERS,
        |call, bytes, handles| ask.encode(call, program::SINCE, bytes, handles),
        (&mut buffer, &mut slot),
        program::SINCE,
        program::Failure::from_value,
    );
    match given {
        Ok(given) => Ok(raw(given)),
        Err(protocol::Fault::Channel(error)) => Err(error),
        Err(_) => Err(Error::NotFound),
    }
}

pub type Address = [u8; 4];

#[derive(Debug)]
pub struct Network(Handle, Lane);

impl Network {
    /// Asks the parent for a channel to the network service and opens a lane on it.
    pub fn ask() -> Result<Self, Error> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = socket::Request::Network(socket::NetworkRequest::default());
        let answer: socket::NetworkResponse =
            socket::call(PARENT, &request, &mut buffer, &mut slot).map_err(|fault| {
                match socket::error(fault) {
                    Error::NotFound => Error::AccessDenied,
                    error => error,
                }
            })?;
        let handle = Handle(answer.channel.raw());
        let lane = Lane::open(handle.raw())?;
        Ok(Self(handle, lane))
    }

    fn call<'b, T: Wire<'b>>(
        &self,
        request: &socket::Request<'_>,
        reply: &'b mut [u8; lane::MESSAGE],
    ) -> Result<T, Error> {
        socket::call_lane((&self.1, self.0.raw()), request, reply).map_err(socket::error)
    }

    pub fn resolve(&self, name: &str) -> Result<Address, Error> {
        let request = socket::Request::Resolve(
            socket::ResolveRequest::default()
                .with_name(Text(name))
                .with_patience(PATIENCE_MS),
        );
        let found: socket::ResolveResponse = self.call(&request, &mut [0; lane::MESSAGE])?;
        Ok(found.address.to_le_bytes())
    }

    pub fn connect(&self, address: Address, port: u16) -> Result<Stream<'_>, Error> {
        let request = socket::Request::Connect(
            socket::ConnectRequest::default()
                .with_address(le::u32(address))
                .with_port(port)
                .with_patience(PATIENCE_MS),
        );
        let opened: socket::ConnectResponse = self.call(&request, &mut [0; lane::MESSAGE])?;
        Ok(Stream {
            network: self,
            id: opened.id,
        })
    }
}

#[derive(Debug)]
pub struct Stream<'a> {
    network: &'a Network,
    id: u16,
}

impl Stream<'_> {
    pub fn write_all(&self, bytes: &[u8]) -> Result<(), Error> {
        let mut reply = [0; lane::MESSAGE];
        let mut rest = bytes;
        while !rest.is_empty() {
            let chunk = rest.get(..socket::MAX_DATA).unwrap_or(rest);
            let request = socket::Request::Write(
                socket::WriteRequest::default()
                    .with_id(self.id)
                    .with_data(Bytes(chunk)),
            );
            let written: socket::WriteResponse = self
                .network
                .call(&request, &mut reply)
                .map_err(|_| Error::PeerClosed)?;
            let written = usize::from(written.written);
            if written > chunk.len() {
                return Err(Error::BadAddress);
            }
            rest = rest.get(written..).ok_or(Error::BadAddress)?;
            if !rest.is_empty() {
                let request = socket::Request::Writable(
                    socket::WritableRequest::default()
                        .with_id(self.id)
                        .with_patience(PATIENCE_MS),
                );
                let room: socket::WritableResponse = self
                    .network
                    .call(&request, &mut reply)
                    .map_err(|_| Error::PeerClosed)?;
                if room.room == 0 {
                    return Err(Error::TimedOut);
                }
            }
        }
        Ok(())
    }

    pub fn read_to_end(&self) -> Result<Vec<u8>, Error> {
        let mut received = Vec::new();
        let mut reply = [0; lane::MESSAGE];
        let request = socket::Request::Read(
            socket::ReadRequest::default()
                .with_id(self.id)
                .with_patience(PATIENCE_MS),
        );
        loop {
            match self
                .network
                .call::<socket::ReadResponse<'_>>(&request, &mut reply)
            {
                Ok(read) if read.data.0.is_empty() => return Err(Error::TimedOut),
                Ok(read) if read.data.0.len() <= LARGEST.saturating_sub(received.len()) => {
                    received.extend_from_slice(read.data.0);
                }
                Ok(_) => return Err(Error::NoMemory),
                Err(_) => return Ok(received),
            }
        }
    }
}

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        let request = socket::Request::Close(socket::CloseRequest::default().with_id(self.id));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the network service also closes the connection when its channel does"
        )]
        let _ = self
            .network
            .call::<socket::CloseResponse>(&request, &mut [0; lane::MESSAGE]);
    }
}
