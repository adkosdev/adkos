//! The network in the grammar: `get net dns <name>` looks a name up, `set net
//! dns server=<address>:<port>` replaces the DNS server and `ping
//! <host>:<port>` checks that a TCP port answers.
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter};

use crate::grammar::{self, Action, Head, Kind, Line, Object, Own, Verb};

/// Who a line names on the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host<'a> {
    Address([u8; 4]),
    Name(&'a str),
}

/// A host and a TCP port of it, above zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer<'a> {
    pub host: Host<'a>,
    pub port: u16,
}

/// What a line asks of the network service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ask<'a> {
    /// `get net dns <name>`.
    Lookup(&'a str),
    /// `set net dns server=<address>:<port>`.
    Server { address: [u8; 4], port: u16 },
    /// `ping <host>:<port>`.
    Ping(Peer<'a>),
}

/// Why a line on the network cannot run. Its text says what to type instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused<'a> {
    /// The line does not follow the grammar.
    Grammar(grammar::Error<'a>),
    /// None of the lines on the network that are built.
    NotBuilt,
    /// `ping` without one host and port.
    Peer,
    /// `set net dns` without one server.
    Server,
    /// A part of the grammar these lines do not take.
    NotHere,
}

impl Display for Refused<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Grammar(error) => error.fmt(f),
            Self::NotBuilt => f.write_str(
                "only get net dns <name>, set net dns server=<address>:<port> and ping <host>:<port> are built",
            ),
            Self::Peer => {
                f.write_str("ping needs a host and a TCP port, as in ping example.org:443")
            }
            Self::Server => f.write_str(
                "the DNS server is an address and a port, as in set net dns server=9.9.9.9:53",
            ),
            Self::NotHere => f.write_str("options, | and > do not go with a line on the network yet"),
        }
    }
}

/// What `text` asks of the network, or `None` when it is no line on it.
#[must_use]
pub fn ask(text: &str) -> Option<Result<Ask<'_>, Refused<'_>>> {
    match Line::parse(text) {
        Ok(line) => request(&line),
        Err(error) => is_on_the_net(text).then_some(Err(Refused::Grammar(error))),
    }
}

/// Whether `text`, which the grammar refuses, is a line on the network.
fn is_on_the_net(text: &str) -> bool {
    let mut words = text.split_whitespace();
    let first = words.next().unwrap_or_default();
    let second = words.next().unwrap_or_default();
    first == "ping" || (first != "help" && Kind::named(second) == Some(Kind::Net))
}

fn request<'a>(line: &Line<'a>) -> Option<Result<Ask<'a>, Refused<'a>>> {
    let Some(Object::System {
        kind: Kind::Net,
        words,
    }) = line.object
    else {
        return None;
    };
    if line.head == Head::Own(Own::Help) {
        return None;
    }
    let mut words = words.iter();
    let words = [words.next(), words.next(), words.next()];
    Some(asked(line, words))
}

fn asked<'a>(line: &Line<'a>, words: [Option<&'a str>; 3]) -> Result<Ask<'a>, Refused<'a>> {
    if line.options.has_other_than(&[]) || !line.filters.is_empty() || line.save.is_some() {
        return Err(Refused::NotHere);
    }
    let mut fields = line.fields.iter();
    let fields = [fields.next(), fields.next()];
    match (line.head, words, fields) {
        (Head::Action(Action::Ping), [Some(text), None, None], [None, None]) => {
            peer(text).map(Ask::Ping).ok_or(Refused::Peer)
        }
        (Head::Action(Action::Ping), ..) => Err(Refused::Peer),
        (Head::Verb(Verb::Get), [Some("dns"), Some(name), None], [None, None])
            if !name.contains('/') =>
        {
            Ok(Ask::Lookup(name))
        }
        (Head::Verb(Verb::Set), [Some("dns"), None, None], [Some(("server", server)), None]) => {
            match peer(server) {
                Some(Peer {
                    host: Host::Address(address),
                    port,
                }) => Ok(Ask::Server { address, port }),
                _ => Err(Refused::Server),
            }
        }
        (Head::Verb(Verb::Set), [Some("dns"), ..], _) => Err(Refused::Server),
        _ => Err(Refused::NotBuilt),
    }
}

/// `<host>:<port>`, the host an IPv4 address or a name.
fn peer(text: &str) -> Option<Peer<'_>> {
    let (host, port) = text.split_once(':')?;
    let port = port.parse().ok().filter(|&port| port != 0)?;
    let numeric = host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.');
    let host = if numeric {
        Host::Address(address(host)?)
    } else {
        Host::Name(Some(host).filter(|host| !host.contains('/'))?)
    };
    Some(Peer { host, port })
}

fn address(text: &str) -> Option<[u8; 4]> {
    let mut octets = text.split('.').map(str::parse::<u8>);
    let mut address = [0; 4];
    for octet in &mut address {
        *octet = octets.next()?.ok()?;
    }
    octets.next().is_none().then_some(address)
}

#[cfg(test)]
mod tests;
