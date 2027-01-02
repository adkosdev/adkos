//! The steps of a line on the network at the shell: a name looked up, a DNS
//! server set, a port that is asked to answer, and the share of the network a
//! program is lent.
//!
//! Attack: `mutants user/src/net_steps.rs`

use core::fmt::{self, Write};

use adkos_shell::net::{Ask, Host, Peer};

use crate::internet::{self, Share};
use crate::{Error, socket, tcp};

/// The connections, the ports for connections that come in and the others that
/// a program gets of the shell's share.
const LENT: (u32, u32, u32) = (4, 2, 2);

/// Why a step did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Setting the name server.
    Server(socket::Fault),
    /// Looking a name up, or starting a connection.
    Internet(internet::Fault),
    /// Opening it.
    Connection(tcp::Fault),
}

/// The network service.
pub trait Network {
    /// The address of `name`.
    fn resolve(&self, name: &str) -> Result<[u8; 4], Fault>;
    /// Opens a connection to `port` of `address`, which the peer took when this
    /// returns, and closes it.
    fn reach(&self, address: [u8; 4], port: u16) -> Result<(), Fault>;
    /// Has names asked to `port` of `address`, or to the server of the lease if it
    /// is 0.
    fn set_server(&self, address: [u8; 4], port: u16) -> Result<(), Fault>;
    /// A new channel with `share` of what this one may have.
    fn lend(&self, share: Share) -> Option<u64>;
    /// Milliseconds since the start.
    fn clock(&self) -> u64;
}

/// A new channel to the network service, with a share of the shell's.
pub fn share(network: &impl Network) -> Option<u64> {
    let (connections, listeners, others) = LENT;
    let share = Share::default()
        .with_connections(Some(connections))
        .with_listeners(Some(listeners))
        .with_others(Some(others));
    network.lend(share)
}

/// Does what `asked` asks of the network and says how it went.
pub fn on_net(network: &impl Network, asked: Ask<'_>, console: &mut impl Write) -> fmt::Result {
    let done = match asked {
        Ask::Lookup(name) => match network.resolve(name) {
            Ok([a, b, c, d]) => return writeln!(console, "{name} {a}.{b}.{c}.{d}"),
            Err(fault) => Err(fault),
        },
        Ask::Server { address, port } => network.set_server(address, port),
        Ask::Ping(peer) => match ping(network, peer) {
            Ok(took) => return writeln!(console, "port {} answered in {took} ms", peer.port),
            Err(fault) => Err(fault),
        },
    };
    match done {
        Ok(()) => writeln!(console, "ok"),
        Err(fault) => writeln!(console, "error: {}", explain(fault)),
    }
}

/// How long `peer` took to take a connection, in milliseconds, without looking
/// its name up.
fn ping(network: &impl Network, peer: Peer<'_>) -> Result<u64, Fault> {
    let address = match peer.host {
        Host::Address(address) => address,
        Host::Name(name) => network.resolve(name)?,
    };
    let start = network.clock();
    network.reach(address, peer.port)?;
    Ok(network.clock().saturating_sub(start))
}

/// What `fault` means to the person who typed the line, and what to type next.
const fn explain(fault: Fault) -> &'static str {
    use crate::protocol::Fault::{Channel, Failed};
    use internet::Failure as Internet;
    use tcp::Failure as Tcp;
    match fault {
        Fault::Server(Failed(socket::Failure::Refused))
        | Fault::Internet(Failed(Internet::Refused))
        | Fault::Connection(Failed(Tcp::Refused)) => "the network service refused it",
        Fault::Internet(Failed(Internet::NotFound)) => "the name has no address that may be used",
        Fault::Internet(Failed(Internet::TimedOut)) => {
            "the DNS server did not answer; to ask another, type set net dns server=<address>:<port>"
        }
        Fault::Internet(Failed(Internet::NoNetwork)) => {
            "there is no network, or no DNS server is known; type set net dns server=<address>:<port>"
        }
        Fault::Connection(Failed(Tcp::NoNetwork)) => {
            "the machine has no address on any network; check the cable and try again"
        }
        Fault::Internet(Failed(Internet::Full)) | Fault::Connection(Failed(Tcp::Full)) => {
            "too much is open on the network; end a program that uses it"
        }
        Fault::Connection(Failed(Tcp::Rejected)) => "nothing takes connections at that port",
        Fault::Connection(Failed(Tcp::Reset)) => "the peer closed the connection",
        Fault::Connection(Failed(Tcp::Unreachable)) => {
            "there is no way to that address, or no machine has it"
        }
        Fault::Connection(Failed(Tcp::TimedOut)) => {
            "the peer did not answer in time; check the address and port"
        }
        Fault::Server(Channel(Error::TimedOut))
        | Fault::Internet(Channel(Error::TimedOut))
        | Fault::Connection(Channel(Error::TimedOut)) => {
            "the network service did not answer in time"
        }
        Fault::Server(Channel(_)) | Fault::Internet(Channel(_)) | Fault::Connection(Channel(_)) => {
            "the network service could not be reached, or its answer was not understood"
        }
        _ => "the network service answered in a way this shell does not know",
    }
}

#[cfg(test)]
mod tests;
