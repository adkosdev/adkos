use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use super::*;
use crate::Error;
use crate::socket::Failure;

const NEAR: u64 = 10;
const FAR: u64 = 11;
const LEVEL: u32 = socket::SINCE;
const PEER: Peer<'static> = Peer {
    host: Host::Address([10, 0, 2, 2]),
    port: 80,
};

/// Writes an answer over the call, as the service does, or fails.
type Answer = Box<dyn Fn(&mut [u8]) -> Result<usize, Fault>>;

/// A network service that gives `answers` one after the other, on a clock
/// that each call moves by `step`.
#[derive(Default)]
struct Scripted {
    answers: RefCell<VecDeque<Answer>>,
    calls: RefCell<Vec<String>>,
    released: RefCell<Vec<u64>>,
    clock: Cell<u64>,
    step: u64,
    full: bool,
}

impl Network for Scripted {
    fn call<'b, T: Wire<'b>>(
        &self,
        request: &socket::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        _slot: &'b mut u64,
    ) -> Result<T, Fault> {
        self.calls.borrow_mut().push(format!("{request:?}"));
        self.clock
            .set(self.clock.get().checked_add(self.step).unwrap());
        let next = self.answers.borrow_mut().pop_front();
        let len = next.expect("no more answers")(reply)?;
        Ok(adkos_wire::decode(&reply[..len], &[], LEVEL).unwrap())
    }

    fn clock(&self) -> u64 {
        self.clock.get()
    }

    fn channel(&self) -> Option<(u64, u64)> {
        (!self.full).then_some((NEAR, FAR))
    }

    fn release(&self, handle: u64) {
        self.released.borrow_mut().push(handle);
    }
}

fn scripted(answers: impl IntoIterator<Item = Answer>) -> Scripted {
    Scripted {
        answers: RefCell::new(answers.into_iter().collect()),
        ..Scripted::default()
    }
}

fn answer<T: for<'a> Wire<'a> + 'static>(value: T) -> Answer {
    Box::new(move |bytes| Ok(adkos_wire::encode(&value, LEVEL, bytes, &mut []).unwrap().0))
}

fn failed(failure: Failure) -> Answer {
    Box::new(move |_| Err(Fault::Failed(failure)))
}

fn connected() -> Answer {
    answer(socket::ConnectResponse::default().with_id(3))
}

fn room(room: u16) -> Answer {
    answer(socket::WritableResponse::default().with_room(room))
}

fn closed() -> Answer {
    answer(socket::CloseResponse::default())
}

/// What the shell says after it asks `network` what a line asks.
fn said(network: &Scripted, asked: Ask<'_>) -> String {
    let mut seen = String::new();
    on_net(network, asked, &mut seen).unwrap();
    seen
}

fn error(fault: Fault) -> String {
    format!("error: {}\n", socket::explain(fault))
}

#[test]
fn a_program_gets_its_share_on_a_channel_of_its_own() {
    let network = scripted([answer(socket::OpenResponse::default())]);
    assert_eq!(share(&network), Some(NEAR));
    let open = socket::OpenRequest::default()
        .with_connections(4)
        .with_ports(4)
        .with_channel(Handle::new(FAR));
    let open = format!("{:?}", socket::Request::Open(open));
    assert_eq!(*network.calls.borrow(), [open]);
    assert!(network.released.borrow().is_empty());
}

#[test]
fn a_share_that_is_refused_or_never_sent_leaves_no_end_open() {
    let unsent: Answer = Box::new(|_| Err(Fault::Channel(Error::PeerClosed)));
    for (answer, open) in [
        (failed(Failure::Refused), &[NEAR][..]),
        (unsent, &[NEAR, FAR]),
    ] {
        let network = scripted([answer]);
        assert_eq!(share(&network), None);
        assert_eq!(*network.released.borrow(), open);
    }
    let network = Scripted {
        full: true,
        ..Scripted::default()
    };
    assert_eq!(share(&network), None);
    assert!(network.calls.borrow().is_empty());
}

#[test]
fn a_name_is_looked_up_and_a_server_set() {
    let address = le::u32([10, 0, 2, 2]);
    let found = || answer(socket::ResolveResponse::default().with_address(address));
    for (found, answer, call, expected) in [
        (
            Ask::Lookup("adkos.test"),
            found(),
            socket::Request::Resolve(
                socket::ResolveRequest::default()
                    .with_name(Text("adkos.test"))
                    .with_patience(5000),
            ),
            String::from("adkos.test 10.0.2.2\n"),
        ),
        (
            Ask::Lookup("adkos.test"),
            failed(Failure::NotFound),
            socket::Request::Resolve(
                socket::ResolveRequest::default()
                    .with_name(Text("adkos.test"))
                    .with_patience(5000),
            ),
            error(Fault::Failed(Failure::NotFound)),
        ),
        (
            Ask::Server {
                address: [10, 0, 2, 2],
                port: 53,
            },
            answer(socket::ServerResponse::default()),
            socket::Request::Server(
                socket::ServerRequest::default()
                    .with_address(address)
                    .with_port(53),
            ),
            String::from("ok\n"),
        ),
        (
            Ask::Server {
                address: [10, 0, 2, 2],
                port: 53,
            },
            failed(Failure::Refused),
            socket::Request::Server(
                socket::ServerRequest::default()
                    .with_address(address)
                    .with_port(53),
            ),
            error(Fault::Failed(Failure::Refused)),
        ),
    ] {
        let network = scripted([answer]);
        assert_eq!(said(&network, found), expected);
        assert_eq!(*network.calls.borrow(), [format!("{call:?}")]);
    }
}

/// The calls of a `ping` that starts with `left` milliseconds, on a clock
/// that each call moves by `step`.
fn pinged(left: u32, step: u16) -> [String; 3] {
    let connect = socket::ConnectRequest::default()
        .with_address(le::u32([10, 0, 2, 2]))
        .with_port(80)
        .with_patience(left);
    let taken = socket::WritableRequest::default()
        .with_id(3)
        .with_patience(left.strict_sub(step.into()));
    [
        socket::Request::Connect(connect),
        socket::Request::Writable(taken),
        socket::Request::Close(socket::CloseRequest::default().with_id(3)),
    ]
    .map(|call| format!("{call:?}"))
}

#[test]
fn a_port_that_answers_is_timed_and_closed() {
    let resolved = answer(socket::ResolveResponse::default().with_address(le::u32([10, 0, 2, 2])));
    for (host, answers, looked_up) in [
        (PEER.host, vec![connected(), room(1), closed()], 0),
        (
            Host::Name("adkos.test"),
            vec![resolved, connected(), room(1), closed()],
            1,
        ),
    ] {
        let network = Scripted {
            step: 7,
            ..scripted(answers)
        };
        let peer = Peer { host, ..PEER };
        assert_eq!(
            said(&network, Ask::Ping(peer)),
            "port 80 answered in 14 ms\n"
        );
        let calls = network.calls.borrow();
        let left = PATIENCE - 7 * u32::try_from(looked_up).unwrap();
        assert_eq!(calls[looked_up..], pinged(left, 7));
    }
}

#[test]
fn a_ping_waits_no_longer_than_its_patience_in_all() {
    let network = Scripted {
        step: PATIENCE.into(),
        ..scripted([connected(), closed()])
    };
    let seen = said(&network, Ask::Ping(PEER));
    assert_eq!(seen, error(TIMED_OUT));
    assert!(network.answers.borrow().is_empty());
}

#[test]
fn a_port_that_does_not_answer_says_why() {
    for (answers, failure) in [
        (vec![failed(Failure::TimedOut)], Failure::TimedOut),
        (vec![failed(Failure::Closed)], Failure::Closed),
        (
            vec![connected(), failed(Failure::Closed), closed()],
            Failure::Closed,
        ),
        (vec![connected(), room(0), closed()], Failure::TimedOut),
        (
            vec![connected(), room(1), failed(Failure::Closed)],
            Failure::Closed,
        ),
    ] {
        let network = scripted(answers);
        let seen = said(&network, Ask::Ping(PEER));
        assert_eq!(seen, error(Fault::Failed(failure)));
        assert!(network.answers.borrow().is_empty());
    }
    let network = scripted([failed(Failure::TimedOut)]);
    let named = Peer {
        host: Host::Name("adkos.test"),
        ..PEER
    };
    let seen = said(&network, Ask::Ping(named));
    assert_eq!(seen, error(Fault::Failed(Failure::TimedOut)));
    assert_eq!(network.calls.borrow().len(), 1);
}
