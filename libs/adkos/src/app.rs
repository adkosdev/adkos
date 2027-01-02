//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_protocols::{internet, program};
use adkos_wire::{Text, Wire};

use crate::files::File;
use crate::protocol::{self, Fault, patience};
use crate::tcp::{self, Connection};
use crate::time::{self, Dates};
use crate::{
    Error, MAX_MESSAGE, clock,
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

    /// Opens a connection to `port` of `address`, which the peer took when this
    /// returns.
    pub fn connect(&self, address: Address, port: u16) -> Result<Stream, Error> {
        let started = Connection::start(self.0.raw(), address, port);
        let connection = started.map_err(|fault| match fault {
            Fault::Channel(error) => error,
            Fault::Failed(internet::Failure::Full) => Error::NoMemory,
            _ => Error::AccessDenied,
        })?;
        let until = clock().saturating_add(PATIENCE_MS.into());
        while !connection.is_open().map_err(error)? {
            connection.wait(until)?;
        }
        Ok(Stream(connection))
    }
}

/// An open connection, closed when dropped.
#[derive(Debug)]
pub struct Stream(Connection);

impl Stream {
    pub fn write_all(&self, bytes: &[u8]) -> Result<(), Error> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let written = self.0.write(rest).map_err(error)?;
            rest = rest.get(written..).ok_or(Error::BadAddress)?;
            if written == 0 {
                self.wait()?;
            }
        }
        Ok(())
    }

    /// What the peer writes until it ends, at most 1 MiB.
    pub fn read_to_end(&self) -> Result<Vec<u8>, Error> {
        let mut received = Vec::new();
        let mut data = [0; tcp::MAX_DATA];
        loop {
            let (len, has_ended) = self.0.read(&mut data).map_err(error)?;
            if len > LARGEST.saturating_sub(received.len()) {
                return Err(Error::NoMemory);
            }
            received.extend(data.iter().take(len));
            if has_ended {
                return Ok(received);
            }
            if len == 0 {
                self.wait()?;
            }
        }
    }

    fn wait(&self) -> Result<(), Error> {
        self.0.wait(clock().saturating_add(PATIENCE_MS.into()))
    }
}

/// What a program is told when a call on a connection fails.
fn error(fault: tcp::Fault) -> Error {
    match fault {
        Fault::Channel(error) => error,
        Fault::Failed(tcp::Failure::TimedOut | tcp::Failure::NoNetwork) => Error::TimedOut,
        Fault::Failed(tcp::Failure::Unreachable | tcp::Failure::NotFound) => Error::NotFound,
        Fault::Failed(tcp::Failure::Full) => Error::NoMemory,
        Fault::Failed(tcp::Failure::Refused) => Error::AccessDenied,
        _ => Error::PeerClosed,
    }
}
