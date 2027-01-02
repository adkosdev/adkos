use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use super::*;
use crate::protocol;

const PEER: Peer<'static> = Peer {
    host: Host::Address([10, 0, 2, 2]),
    port: 80,
};
const MISSING: Fault = Fault::Internet(protocol::Fault::Failed(internet::Failure::NotFound));
const REJECTED: Fault = Fault::Connection(protocol::Fault::Failed(tcp::Failure::Rejected));
const REFUSED: Fault = Fault::Server(protocol::Fault::Failed(socket::Failure::Refused));

/// A network service that fails as told, on a clock that each call moves by 7.
#[derive(Default)]
struct Scripted {
    no_name: Option<Fault>,
    no_way: Option<Fault>,
    no_server: Option<Fault>,
    calls: RefCell<Vec<String>>,
    clock: Cell<u64>,
}

impl Scripted {
    fn note(&self, call: String) {
        self.calls.borrow_mut().push(call);
        self.clock.set(self.clock.get().strict_add(7));
    }
}

impl Network for Scripted {
    fn resolve(&self, name: &str) -> Result<[u8; 4], Fault> {
        self.note(format!("resolve {name}"));
        self.no_name.map_or(Ok([10, 0, 2, 2]), Err)
    }

    fn reach(&self, address: [u8; 4], port: u16) -> Result<(), Fault> {
        self.note(format!("reach {address:?} {port}"));
        self.no_way.map_or(Ok(()), Err)
    }

    fn set_server(&self, address: [u8; 4], port: u16) -> Result<(), Fault> {
        self.note(format!("server {address:?} {port}"));
        self.no_server.map_or(Ok(()), Err)
    }

    fn lend(&self, share: Share) -> Option<u64> {
        let Share {
            connections,
            listeners,
            others,
            ..
        } = share;
        self.note(format!("lend {connections:?} {listeners:?} {others:?}"));
        Some(9)
    }

    fn clock(&self) -> u64 {
        self.clock.get()
    }
}

/// What the shell says after it asks `network` what a line asks, and the calls
/// that it made.
fn said(network: &Scripted, asked: Ask<'_>) -> (String, Vec<String>) {
    let mut seen = String::new();
    on_net(network, asked, &mut seen).unwrap();
    (seen, network.calls.take())
}

fn error(fault: Fault) -> String {
    format!("error: {}\n", explain(fault))
}

#[test]
fn a_program_gets_a_share_of_the_shells() {
    let network = Scripted::default();
    assert_eq!(share(&network), Some(9));
    assert_eq!(network.calls.take(), ["lend Some(4) Some(2) Some(2)"]);
}

#[test]
fn a_name_is_looked_up_and_a_server_set() {
    let server = Ask::Server {
        address: [10, 0, 2, 2],
        port: 53,
    };
    let lookup = Ask::Lookup("adkos.test");
    let network = Scripted::default();
    let (seen, calls) = said(&network, lookup);
    assert_eq!(seen, "adkos.test 10.0.2.2\n");
    assert_eq!(calls, ["resolve adkos.test"]);
    let (seen, calls) = said(&network, server);
    assert_eq!(seen, "ok\n");
    assert_eq!(calls, ["server [10, 0, 2, 2] 53"]);
    let network = Scripted {
        no_name: Some(MISSING),
        no_server: Some(REFUSED),
        ..Scripted::default()
    };
    assert_eq!(said(&network, lookup).0, error(MISSING));
    assert_eq!(said(&network, server).0, error(REFUSED));
}

#[test]
fn a_port_that_answers_is_timed_without_looking_its_name_up() {
    let named = Peer {
        host: Host::Name("adkos.test"),
        ..PEER
    };
    let network = Scripted::default();
    for (peer, looked_up) in [(PEER, None), (named, Some("resolve adkos.test"))] {
        let (seen, calls) = said(&network, Ask::Ping(peer));
        assert_eq!(seen, "port 80 answered in 7 ms\n");
        let expected: Vec<&str> = looked_up
            .into_iter()
            .chain(["reach [10, 0, 2, 2] 80"])
            .collect();
        assert_eq!(calls, expected);
    }
    let network = Scripted {
        no_name: Some(MISSING),
        no_way: Some(REJECTED),
        ..Scripted::default()
    };
    assert_eq!(said(&network, Ask::Ping(PEER)).0, error(REJECTED));
    let (seen, calls) = said(&network, Ask::Ping(named));
    assert_eq!((seen, calls.len()), (error(MISSING), 1));
}

#[test]
fn every_fault_says_what_happened() {
    use protocol::Fault::{Channel, Failed, Status};
    let internet = [
        internet::Failure::Refused,
        internet::Failure::NotFound,
        internet::Failure::TimedOut,
        internet::Failure::NoNetwork,
        internet::Failure::Full,
    ];
    let connection = [
        tcp::Failure::Rejected,
        tcp::Failure::Reset,
        tcp::Failure::Unreachable,
        tcp::Failure::TimedOut,
    ];
    let internet = internet.map(|failure| Fault::Internet(Failed(failure)));
    let connection = connection.map(|failure| Fault::Connection(Failed(failure)));
    let others = [
        Fault::Internet(Channel(Error::TimedOut)),
        Fault::Internet(Channel(Error::PeerClosed)),
        Fault::Internet(Status(u32::MAX)),
    ];
    let all = internet.into_iter().chain(connection).chain(others);
    let texts: Vec<&str> = all.map(explain).collect();
    assert!(
        texts
            .iter()
            .all(|text| text.is_ascii() && !text.contains('\n'))
    );
    let different: BTreeSet<&str> = texts.iter().copied().collect();
    assert_eq!(different.len(), texts.len());
    for (one, same) in [
        (REFUSED, internet[0]),
        (
            Fault::Connection(Failed(tcp::Failure::Refused)),
            internet[0],
        ),
        (
            Fault::Connection(Failed(tcp::Failure::NoNetwork)),
            internet[3],
        ),
        (Fault::Connection(Failed(tcp::Failure::Full)), internet[4]),
        (Fault::Server(Channel(Error::TimedOut)), others[0]),
        (Fault::Connection(Channel(Error::TimedOut)), others[0]),
        (Fault::Server(Channel(Error::PeerClosed)), others[1]),
        (Fault::Connection(Channel(Error::PeerClosed)), others[1]),
        (Fault::Server(Status(7)), others[2]),
    ] {
        assert_eq!(explain(one), explain(same), "{one:?}");
    }
    assert!(explain(internet[2]).contains("set net dns server="));
}
