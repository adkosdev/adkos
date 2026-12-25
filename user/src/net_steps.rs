//! The steps of a line on the network at the shell: a name looked up, a DNS
//! server set, a text sent to a peer, and the share of the network a program
//! is lent.
//!
//! Attack: `mutants user/src/net_steps.rs`

use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_bytes::le;
use adkos_shell::steps::LARGEST;
use adkos_shell::{Host, Names, Peer};
use adkos_wire::{Bytes, Handle, Text, Wire};

use crate::socket::{self, Failure, Fault};
use crate::{Error, MAX_MESSAGE};

/// The most a lookup or a whole exchange, its lookup included, waits, in
/// milliseconds.
const PATIENCE: u32 = 5000;

const TIMED_OUT: Fault = Fault::Failed(Failure::TimedOut);

/// The connections and ports a program gets of the shell's share.
const LENT: (u8, u8) = (4, 4);

/// The network service.
pub trait Network {
    /// Sends `request` and decodes its answer as `T`.
    fn call<'b, T: Wire<'b>>(
        &self,
        request: &socket::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, Fault>;
    /// Milliseconds since the start.
    fn clock(&self) -> u64;
    /// The two ends of a new channel.
    fn channel(&self) -> Option<(u64, u64)>;
    /// Closes a handle.
    fn release(&self, handle: u64);
}

/// Sends `request` for an answer that borrows nothing.
fn ask<T: for<'b> Wire<'b>>(
    network: &impl Network,
    request: &socket::Request<'_>,
) -> Result<T, Fault> {
    network.call(request, &mut [0; MAX_MESSAGE], &mut 0)
}

/// A new channel to the network service, with a share of the shell's. A
/// request that did not reach the service leaves both ends with the shell.
pub fn share(network: &impl Network) -> Option<u64> {
    let (near, far) = network.channel()?;
    let request = socket::Request::Open(
        socket::OpenRequest::default()
            .with_connections(LENT.0)
            .with_ports(LENT.1)
            .with_channel(Handle::new(far)),
    );
    let Err(fault) = ask::<socket::OpenResponse>(network, &request) else {
        return Some(near);
    };
    network.release(near);
    if matches!(fault, Fault::Channel(_)) {
        network.release(far);
    }
    None
}

/// Looks a name up or sets the DNS server, and says how it went.
pub fn names(network: &impl Network, found: Names<'_>, console: &mut impl Write) -> fmt::Result {
    match found {
        Names::Lookup(name) => match resolve(network, name) {
            Ok([a, b, c, d]) => writeln!(console, "{name} {a}.{b}.{c}.{d}"),
            Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
        },
        Names::Server(address, port) => {
            let request = socket::Request::Server(
                socket::ServerRequest::default()
                    .with_address(le::u32(address))
                    .with_port(port),
            );
            match ask::<socket::ServerResponse>(network, &request) {
                Ok(_) => writeln!(console, "ok"),
                Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
            }
        }
    }
}

/// Sends `text` to `peer` and prints what comes back until it closes.
pub fn send(
    network: &impl Network,
    peer: Peer<'_>,
    text: &str,
    console: &mut impl Write,
) -> fmt::Result {
    match exchange(network, peer, text) {
        Ok(bytes) => {
            let text = core::str::from_utf8(&bytes).unwrap_or("<binary reply>");
            for line in text.lines() {
                writeln!(console, "{line}")?;
            }
            Ok(())
        }
        Err(Fault::Channel(Error::NoMemory)) => writeln!(
            console,
            "error: the answer does not fit in the 1 MiB the shell holds for it"
        ),
        Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
    }
}

fn resolve(network: &impl Network, name: &str) -> Result<[u8; 4], Fault> {
    let request = socket::Request::Resolve(
        socket::ResolveRequest::default()
            .with_name(Text(name))
            .with_patience(PATIENCE),
    );
    ask::<socket::ResolveResponse>(network, &request).map(|found| found.address.to_le_bytes())
}

/// Opens a connection to the peer, talks on it and closes it.
fn exchange(network: &impl Network, (host, port): Peer<'_>, text: &str) -> Result<Vec<u8>, Fault> {
    let deadline = network.clock().saturating_add(u64::from(PATIENCE));
    let address = match host {
        Host::Address(address) => address,
        Host::Name(name) => resolve(network, name)?,
    };
    let request = socket::Request::Connect(
        socket::ConnectRequest::default()
            .with_address(le::u32(address))
            .with_port(port)
            .with_patience(left(network, deadline)),
    );
    let id = ask::<socket::ConnectResponse>(network, &request)?.id;
    let talk = Talk {
        network,
        id,
        deadline,
    };
    let received = talk.write(text).and_then(|()| talk.read());
    let close = socket::Request::Close(socket::CloseRequest::default().with_id(id));
    #[expect(
        clippy::let_underscore_must_use,
        reason = "what the exchange gave is what counts, and a connection that cannot be closed is gone or ends with the shell"
    )]
    let _ = ask::<socket::CloseResponse>(network, &close);
    received
}

/// The patience left until `deadline`, in milliseconds.
fn left(network: &impl Network, deadline: u64) -> u32 {
    let left = deadline.saturating_sub(network.clock());
    u32::try_from(left).unwrap_or(PATIENCE)
}

/// An open connection, and the moment on the clock to give up at.
struct Talk<'n, N> {
    network: &'n N,
    id: u16,
    deadline: u64,
}

impl<N: Network> Talk<'_, N> {
    /// The patience left, or the failure once there is none.
    fn left(&self) -> Result<u32, Fault> {
        match left(self.network, self.deadline) {
            0 => Err(TIMED_OUT),
            left => Ok(left),
        }
    }

    /// Sends `text` and a newline.
    fn write(&self, text: &str) -> Result<(), Fault> {
        let mut message = Vec::from(text.as_bytes());
        message.push(b'\n');
        let mut rest = message.as_slice();
        loop {
            let chunk = rest.get(..socket::MAX_DATA).unwrap_or(rest);
            let request = socket::Request::Write(
                socket::WriteRequest::default()
                    .with_id(self.id)
                    .with_data(Bytes(chunk)),
            );
            let written = ask::<socket::WriteResponse>(self.network, &request)?.written;
            let written = usize::from(written);
            if written > chunk.len() {
                return Err(Fault::Channel(Error::BadAddress));
            }
            rest = rest.get(written..).unwrap_or_default();
            if rest.is_empty() {
                return Ok(());
            }
            self.wait_for_room()?;
        }
    }

    /// Waits until the connection takes more bytes.
    fn wait_for_room(&self) -> Result<(), Fault> {
        let left = self.left()?;
        let request = socket::Request::Writable(
            socket::WritableRequest::default()
                .with_id(self.id)
                .with_patience(left),
        );
        match ask::<socket::WritableResponse>(self.network, &request)?.room {
            0 => Err(TIMED_OUT),
            _ => Ok(()),
        }
    }

    /// What the peer sends until it closes, up to [`LARGEST`] bytes.
    fn read(&self) -> Result<Vec<u8>, Fault> {
        let mut received = Vec::new();
        let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
        loop {
            let request = socket::Request::Read(
                socket::ReadRequest::default()
                    .with_id(self.id)
                    .with_patience(self.left()?),
            );
            let read: Result<socket::ReadResponse<'_>, _> =
                self.network.call(&request, &mut reply, &mut slot);
            match read {
                Ok(read) if read.data.0.is_empty() => return Err(TIMED_OUT),
                Ok(read) if read.data.0.len() <= LARGEST.saturating_sub(received.len()) => {
                    received.extend_from_slice(read.data.0);
                }
                Ok(_) => return Err(Fault::Channel(Error::NoMemory)),
                Err(Fault::Failed(Failure::Closed)) => return Ok(received),
                Err(fault) => return Err(fault),
            }
        }
    }
}

#[cfg(test)]
mod tests;
