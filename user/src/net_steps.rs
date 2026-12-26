//! The steps of a line on the network at the shell: a name looked up, a DNS
//! server set, a port that is asked to answer, and the share of the network a
//! program is lent.
//!
//! Attack: `mutants user/src/net_steps.rs`

use core::fmt::{self, Write};

use adkos_bytes::le;
use adkos_shell::net::{Ask, Host, Peer};
use adkos_wire::{Handle, Text, Wire};

use crate::MAX_MESSAGE;
use crate::socket::{self, Fault};

/// The most a lookup or a `ping` waits, in milliseconds.
const PATIENCE: u32 = 5000;

/// The answer to a peer that did not answer in time.
const TIMED_OUT: Fault = Fault::Failed(socket::Failure::TimedOut);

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
fn call<T: for<'b> Wire<'b>>(
    network: &impl Network,
    request: &socket::Request<'_>,
) -> Result<T, Fault> {
    network.call(request, &mut [0; MAX_MESSAGE], &mut 0)
}

/// A new channel to the network service, with a share of the shell's. Both
/// ends are closed when that fails: the far one is still the shell's if the
/// request was not sent.
pub fn share(network: &impl Network) -> Option<u64> {
    let (near, far) = network.channel()?;
    let request = socket::Request::Open(
        socket::OpenRequest::default()
            .with_connections(LENT.0)
            .with_ports(LENT.1)
            .with_channel(Handle::new(far)),
    );
    let Err(fault) = call::<socket::OpenResponse>(network, &request) else {
        return Some(near);
    };
    network.release(near);
    if matches!(fault, Fault::Channel(_)) {
        network.release(far);
    }
    None
}

/// Does what `asked` asks of the network and says how it went.
pub fn on_net(network: &impl Network, asked: Ask<'_>, console: &mut impl Write) -> fmt::Result {
    let done = match asked {
        Ask::Lookup(name) => match resolve(network, name, PATIENCE) {
            Ok([a, b, c, d]) => return writeln!(console, "{name} {a}.{b}.{c}.{d}"),
            Err(fault) => Err(fault),
        },
        Ask::Server { address, port } => {
            let request = socket::Request::Server(
                socket::ServerRequest::default()
                    .with_address(le::u32(address))
                    .with_port(port),
            );
            call::<socket::ServerResponse>(network, &request).map(drop)
        }
        Ask::Ping(peer) => match ping(network, peer) {
            Ok(took) => return writeln!(console, "port {} answered in {took} ms", peer.port),
            Err(fault) => Err(fault),
        },
    };
    match done {
        Ok(()) => writeln!(console, "ok"),
        Err(fault) => writeln!(console, "error: {}", socket::explain(fault)),
    }
}

fn resolve(network: &impl Network, name: &str, patience: u32) -> Result<[u8; 4], Fault> {
    let request = socket::Request::Resolve(
        socket::ResolveRequest::default()
            .with_name(Text(name))
            .with_patience(patience),
    );
    call::<socket::ResolveResponse>(network, &request).map(|found| found.address.to_le_bytes())
}

/// The moment on the clock when a step gives up.
struct Deadline(u64);

impl Deadline {
    fn new(network: &impl Network) -> Self {
        Self(network.clock().saturating_add(u64::from(PATIENCE)))
    }

    /// The patience left, or the failure once there is none.
    fn left(&self, network: &impl Network) -> Result<u32, Fault> {
        match self.0.saturating_sub(network.clock()) {
            0 => Err(TIMED_OUT),
            left => Ok(u32::try_from(left).unwrap_or(PATIENCE)),
        }
    }
}

/// Opens a connection to `peer` and closes it; gives how long the peer took
/// to take it, in milliseconds, without looking the name up.
fn ping(network: &impl Network, peer: Peer<'_>) -> Result<u64, Fault> {
    let deadline = Deadline::new(network);
    let address = match peer.host {
        Host::Address(address) => address,
        Host::Name(name) => resolve(network, name, PATIENCE)?,
    };
    let start = network.clock();
    let request = socket::Request::Connect(
        socket::ConnectRequest::default()
            .with_address(le::u32(address))
            .with_port(peer.port)
            .with_patience(deadline.left(network)?),
    );
    let id = call::<socket::ConnectResponse>(network, &request)?.id;
    let taken = is_taken(network, id, &deadline);
    let took = network.clock().saturating_sub(start);
    let close = socket::Request::Close(socket::CloseRequest::default().with_id(id));
    let closed = call::<socket::CloseResponse>(network, &close);
    taken.and(closed).map(|_| took)
}

/// Waits until the peer takes the connection `id`, which `connect` only
/// starts: until then it has no room for what would be written.
fn is_taken(network: &impl Network, id: u16, deadline: &Deadline) -> Result<(), Fault> {
    let request = socket::Request::Writable(
        socket::WritableRequest::default()
            .with_id(id)
            .with_patience(deadline.left(network)?),
    );
    match call::<socket::WritableResponse>(network, &request)?.room {
        0 => Err(TIMED_OUT),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
