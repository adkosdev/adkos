use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use core::cell::{Cell, RefCell};

use super::*;

const NEAR: u64 = 10;
const FAR: u64 = 11;
const LEVEL: u32 = socket::SINCE;
const PEER: Peer<'static> = (Host::Address([10, 0, 2, 2]), 80);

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

fn wrote(written: u16) -> Answer {
    answer(socket::WriteResponse::default().with_written(written))
}

fn room(room: u16) -> Answer {
    answer(socket::WritableResponse::default().with_room(room))
}

fn sends(data: Vec<u8>) -> Answer {
    Box::new(move |bytes| {
        let read = socket::ReadResponse::default().with_data(Bytes(&data));
        Ok(adkos_wire::encode(&read, LEVEL, bytes, &mut []).unwrap().0)
    })
}

fn closed() -> Answer {
    answer(socket::CloseResponse::default())
}

/// The call that closes the connection every exchange here opens.
fn closes() -> String {
    let close = socket::CloseRequest::default().with_id(3);
    format!("{:?}", socket::Request::Close(close))
}

/// What `network` makes the shell print for a text sent to `peer`, which
/// takes every answer and closes the connection it opened last.
fn sent(network: &Scripted, peer: Peer<'_>, text: &str) -> String {
    let mut seen = String::new();
    send(network, peer, text, &mut seen).unwrap();
    assert!(
        network.answers.borrow().is_empty(),
        "an answer was not read"
    );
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
            Names::Lookup("adkos.test"),
            found(),
            socket::Request::Resolve(
                socket::ResolveRequest::default()
                    .with_name(Text("adkos.test"))
                    .with_patience(5000),
            ),
            String::from("adkos.test 10.0.2.2\n"),
        ),
        (
            Names::Lookup("adkos.test"),
            failed(Failure::NotFound),
            socket::Request::Resolve(
                socket::ResolveRequest::default()
                    .with_name(Text("adkos.test"))
                    .with_patience(5000),
            ),
            error(Fault::Failed(Failure::NotFound)),
        ),
        (
            Names::Server([10, 0, 2, 2], 53),
            answer(socket::ServerResponse::default()),
            socket::Request::Server(
                socket::ServerRequest::default()
                    .with_address(address)
                    .with_port(53),
            ),
            String::from("ok\n"),
        ),
        (
            Names::Server([10, 0, 2, 2], 53),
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
        let mut seen = String::new();
        names(&network, found, &mut seen).unwrap();
        assert_eq!(seen, expected);
        assert_eq!(*network.calls.borrow(), [format!("{call:?}")]);
    }
}

#[test]
fn a_text_is_sent_and_the_answer_printed_until_the_peer_closes() {
    let network = scripted([
        connected(),
        wrote(5),
        sends(b"one\ntw".to_vec()),
        sends(b"o".to_vec()),
        failed(Failure::Closed),
        closed(),
    ]);
    assert_eq!(sent(&network, PEER, "hola"), "one\ntwo\n");
    let connect = socket::ConnectRequest::default()
        .with_address(le::u32([10, 0, 2, 2]))
        .with_port(80)
        .with_patience(5000);
    let write = socket::WriteRequest::default()
        .with_id(3)
        .with_data(Bytes(b"hola\n"));
    let read = socket::ReadRequest::default()
        .with_id(3)
        .with_patience(5000);
    let read = format!("{:?}", socket::Request::Read(read));
    assert_eq!(
        *network.calls.borrow(),
        [
            format!("{:?}", socket::Request::Connect(connect)),
            format!("{:?}", socket::Request::Write(write)),
            read.clone(),
            read.clone(),
            read,
            closes(),
        ]
    );
}

#[test]
fn a_peer_with_a_name_is_looked_up_first() {
    let address = le::u32([10, 0, 2, 9]);
    let network = Scripted {
        step: 2000,
        ..scripted([
            answer(socket::ResolveResponse::default().with_address(address)),
            failed(Failure::Unreachable),
        ])
    };
    let peer = (Host::Name("adkos.test"), 80);
    let unreachable = error(Fault::Failed(Failure::Unreachable));
    assert_eq!(sent(&network, peer, "hola"), unreachable);
    let connect = socket::ConnectRequest::default()
        .with_address(address)
        .with_port(80)
        .with_patience(3000);
    let connect = format!("{:?}", socket::Request::Connect(connect));
    assert_eq!(network.calls.borrow()[1], connect);

    let network = scripted([failed(Failure::NotFound)]);
    let unknown = error(Fault::Failed(Failure::NotFound));
    assert_eq!(sent(&network, peer, "hola"), unknown);
}

#[test]
fn a_long_text_goes_in_pieces_as_the_connection_takes_them() {
    let text: String = ('a'..='z').cycle().take(socket::MAX_DATA + 9).collect();
    let network = scripted([
        connected(),
        wrote(6),
        room(1),
        wrote(4000),
        room(1),
        wrote(4),
        failed(Failure::Closed),
        closed(),
    ]);
    assert_eq!(sent(&network, PEER, &text), "");
    let whole = format!("{text}\n").into_bytes();
    let pieces = [&whole[..4000], &whole[6..4006], &whole[4006..]];
    let calls = network.calls.borrow();
    for (call, piece) in calls.iter().skip(1).step_by(2).zip(pieces) {
        let write = socket::WriteRequest::default()
            .with_id(3)
            .with_data(Bytes(piece));
        assert_eq!(*call, format!("{:?}", socket::Request::Write(write)));
    }
    let room = socket::WritableRequest::default()
        .with_id(3)
        .with_patience(5000);
    assert_eq!(calls[2], format!("{:?}", socket::Request::Writable(room)));
}

#[test]
fn the_whole_exchange_gives_up_at_its_deadline() {
    let timed_out = error(Fault::Failed(Failure::TimedOut));
    // With nothing written, a connection that always has room is asked for
    // it only while there is time left.
    let network = Scripted {
        step: 2000,
        ..scripted([connected(), wrote(0), room(1), wrote(0), closed()])
    };
    assert_eq!(sent(&network, PEER, "hola"), timed_out);
    assert!(network.calls.borrow()[2].contains("patience: 1000"));

    for answers in [
        vec![connected(), wrote(0), room(0), closed()],
        vec![connected(), wrote(5), sends(Vec::new()), closed()],
    ] {
        let network = scripted(answers);
        assert_eq!(sent(&network, PEER, "hola"), timed_out);
        assert_eq!(network.calls.borrow().last(), Some(&closes()));
    }

    // A peer that never stops sending is read only while there is time.
    let network = Scripted {
        step: 1000,
        ..scripted([
            connected(),
            wrote(5),
            sends(b"a".to_vec()),
            sends(b"b".to_vec()),
            sends(b"c".to_vec()),
            closed(),
        ])
    };
    assert_eq!(sent(&network, PEER, "hola"), timed_out);
    let calls = network.calls.borrow();
    for (call, patience) in calls.iter().skip(2).zip([3000, 2000, 1000]) {
        assert!(call.contains(&format!("patience: {patience}")));
    }
}

#[test]
fn an_answer_that_makes_no_sense_ends_the_exchange() {
    let network = scripted([connected(), wrote(6), closed()]);
    let nonsense = error(Fault::Channel(Error::BadAddress));
    assert_eq!(sent(&network, PEER, "hola"), nonsense);

    let network = scripted([connected(), wrote(5), failed(Failure::Refused), closed()]);
    let refused = error(Fault::Failed(Failure::Refused));
    assert_eq!(sent(&network, PEER, "hola"), refused);

    let network = scripted([
        connected(),
        wrote(5),
        sends(vec![0xff]),
        failed(Failure::Closed),
        failed(Failure::Closed),
    ]);
    assert_eq!(sent(&network, PEER, "hola"), "<binary reply>\n");
}

#[test]
#[cfg_attr(miri, ignore = "a whole MiB takes too long")]
fn an_answer_is_kept_up_to_the_largest_the_shell_holds() {
    let exchange = |last: usize| {
        let full = LARGEST / socket::MAX_DATA;
        let mut answers = vec![connected(), wrote(5)];
        answers.extend((0..full).map(|_| sends(vec![b'a'; socket::MAX_DATA])));
        answers.push(sends(vec![b'a'; last]));
        answers
    };
    let rest = LARGEST % socket::MAX_DATA;
    let mut answers = exchange(rest);
    answers.extend([failed(Failure::Closed), closed()]);
    let network = scripted(answers);
    assert_eq!(sent(&network, PEER, "hola").len(), LARGEST + 1);

    let mut answers = exchange(rest + 1);
    answers.push(closed());
    let network = scripted(answers);
    assert_eq!(
        sent(&network, PEER, "hola"),
        "error: the answer does not fit in the 1 MiB the shell holds for it\n"
    );
}
