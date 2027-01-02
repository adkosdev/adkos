use core::cell::{Cell, RefCell};

use adkos_shell::files::Place;
use adkos_wire::control::{HELLO, Hello, Welcome};
use adkos_wire::{Bytes, Text};

use super::*;

/// The transaction of the program's requests.
pub(crate) const ASKED: u32 = 9;
/// The program's channel to the shell.
const OWN: u64 = 21;
/// A handle the program moves with its request.
const MOVED: u64 = 40;
/// The channel to the network service.
const NETWORK: u64 = 60;
/// The channel to the open file the line lends.
const FILE: u64 = 70;
/// The shell's end of the first channel it makes; the program's is the next
/// number, and so on.
pub(crate) const FIRST: u64 = 80;
pub(crate) const SESSION: u64 = 7;

/// A message the program got: its channel, or `None` for its own, its header,
/// its body and its handle.
type Told = (Option<u64>, Header, Vec<u8>, Option<u64>);

/// A shell whose services do as told, and what it sent and closed.
#[derive(Default)]
pub(crate) struct Shell {
    /// The program ended: nothing reaches it.
    pub gone: Cell<bool>,
    /// The bytes of the item `notes`.
    pub item: RefCell<Vec<u8>>,
    /// Why the users service does not give it.
    pub hides: Cell<Option<accounts::Failure>>,
    /// Why the users service does not set it.
    pub fails: Cell<Option<accounts::Failure>>,
    /// How many times a part of the item was written, which leaves it as
    /// readable as it was.
    pub writes: Cell<u64>,
    /// The channel the network service gives.
    pub network: Option<u64>,
    /// What the time service tells.
    pub time: Option<Reading>,
    /// How many channels it made.
    pub made: Cell<u64>,
    /// It has no handle left for a channel.
    pub full: Cell<bool>,
    pub sent: RefCell<Vec<Told>>,
    pub released: RefCell<Vec<u64>>,
}

impl Shell {
    fn send(&self, channel: Option<u64>, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        if self.gone.get() {
            return Err(Error::PeerClosed);
        }
        let (header, body) = Header::decode(message).unwrap();
        let told = (channel, header, Vec::from(body), handle);
        self.sent.borrow_mut().push(told);
        Ok(())
    }

    /// The one answer that the program got since the last, on `channel`.
    pub fn answer(&self, channel: Option<u64>) -> (Header, Vec<u8>, Option<u64>) {
        let mut sent = self.sent.borrow_mut();
        assert_eq!(sent.len(), 1, "one answer: {sent:?}");
        let (on, header, body, handle) = sent.pop().unwrap();
        assert_eq!((on, header.transaction), (channel, ASKED));
        (header, body, handle)
    }

    /// The error code of that answer.
    fn error(&self) -> u32 {
        let (header, body, handle) = self.answer(None);
        assert_eq!((header.kind, handle), (Kind::Error, None));
        wire::decode(&body, &[], 0).unwrap()
    }
}

impl Client for &Shell {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        self.send(None, message, handle)
    }

    fn release(&self, handle: u64) {
        self.released.borrow_mut().push(handle);
    }
}

impl Lender for &Shell {
    fn account<'b, T: Wire<'b>>(
        &self,
        session: u64,
        request: &accounts::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        _slot: &'b mut u64,
    ) -> Result<T, accounts::Fault> {
        assert_eq!(session, SESSION);
        let (len, _) = match request {
            accounts::Request::Get(get) => {
                assert_eq!(get.item.0, "notes");
                let item = self.item.borrow();
                if let Some(why) = self.hides.get() {
                    return Err(accounts::Fault::Failed(why));
                }
                let got = accounts::GetResponse::default().with_data(Bytes(&item));
                wire::encode(&got, 0, reply, &mut [])
            }
            accounts::Request::Set(set) => {
                assert_eq!(set.item.0, "notes");
                if let Some(why) = self.fails.get() {
                    return Err(accounts::Fault::Failed(why));
                }
                *self.item.borrow_mut() = Vec::from(set.text.0.as_bytes());
                wire::encode(&accounts::SetResponse::default(), 0, reply, &mut [])
            }
            accounts::Request::Write(write) => {
                assert_eq!(write.item.0, "notes");
                if let Some(why) = self.fails.get() {
                    return Err(accounts::Fault::Failed(why));
                }
                let mut item = self.item.borrow_mut();
                let (at, data) = (usize::try_from(write.offset).unwrap(), write.text.0);
                let end = item.len().min(at.saturating_add(data.len()));
                item.splice(at..end, data.bytes());
                self.writes.set(self.writes.get().wrapping_add(1));
                wire::encode(&accounts::WriteResponse::default(), 0, reply, &mut [])
            }
            other => panic!("asked for {other:?}"),
        }
        .unwrap();
        Ok(wire::decode(&reply[..len], &[], 0).unwrap())
    }

    fn own(&self) -> u64 {
        OWN
    }

    fn channel(&self) -> Option<(u64, u64)> {
        let made = self.made.get();
        self.made.set(made.wrapping_add(1));
        let end = FIRST.wrapping_add(made.wrapping_mul(2));
        (!self.full.get()).then_some((end, end.wrapping_add(1)))
    }

    fn answer_on(&self, channel: u64, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        self.send(Some(channel), message, handle)
    }

    fn network(&self) -> Option<u64> {
        self.network
    }

    fn time(&self) -> Option<Reading> {
        self.time
    }
}

pub(crate) fn with_item(item: &[u8]) -> Shell {
    let shell = Shell::default();
    *shell.item.borrow_mut() = Vec::from(item);
    shell
}

const ITEM: Option<&Grant<'static>> = Some(&Grant::Item("notes"));

/// The file at `/docs/a`, lent.
fn lent_file() -> Grant<'static> {
    Grant::File(Place::root().join("/docs/a").unwrap())
}

/// The message of a program's `request`.
fn asks(request: &program::Request<'_>, transaction: u32) -> Vec<u8> {
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = request
        .encode(transaction, program::SINCE, &mut bytes, &mut [0])
        .unwrap();
    Vec::from(&bytes[..len])
}

fn lent(name: &str) -> program::Request<'_> {
    program::Request::Lent(program::LentRequest::default().with_name(Text(name)))
}

/// The handle that a program lent `loan` gets when it asks for it.
fn given(shell: &Shell, loan: &mut Lent<'_, &Shell>) -> Result<u64, u32> {
    loan.serve(OWN, &asks(&lent(LENT), ASKED), None);
    if shell.sent.borrow()[0].1.kind == Kind::Error {
        return Err(shell.error());
    }
    let (_, body, handle) = shell.answer(None);
    let handles = [handle.unwrap()];
    let given: program::LentResponse = wire::decode(&body, &handles, 0).unwrap();
    Ok(given.object.raw())
}

const ABSENT: u32 = program::Failure::Absent.value();
const TAKEN: u32 = program::Failure::Taken.value();

#[test]
fn a_program_gets_the_open_file_once() {
    let shell = Shell::default();
    let mut loan = Lent::new(&shell, Some(&lent_file()), Some(FILE), None);
    assert_eq!(given(&shell, &mut loan), Ok(FILE));
    assert_eq!(given(&shell, &mut loan), Err(TAKEN));
    assert_eq!(loan.channels(), [OWN]);
    loan.close();
    assert!(shell.released.borrow().is_empty());
}

#[test]
fn a_file_that_the_program_did_not_take_is_closed() {
    let shell = Shell::default();
    let mut loan = Lent::new(&shell, Some(&lent_file()), Some(FILE), None);
    loan.close();
    loan.close();
    assert_eq!(*shell.released.borrow(), [FILE]);
}

#[test]
fn a_file_that_does_not_reach_the_program_is_closed() {
    for (gone, transaction) in [(true, ASKED), (false, 0)] {
        let shell = Shell::default();
        shell.gone.set(gone);
        let mut loan = Lent::new(&shell, Some(&lent_file()), Some(FILE), None);
        loan.serve(OWN, &asks(&lent(LENT), transaction), None);
        assert!(shell.sent.borrow().is_empty());
        assert_eq!(*shell.released.borrow(), [FILE]);
    }
}

#[test]
fn a_program_lent_nothing_or_something_else_gets_none() {
    for (grant, user) in [
        (None, Some(SESSION)),
        (Some(&Grant::Network), None),
        (ITEM, None),
    ] {
        let shell = with_item(b"words");
        let mut loan = Lent::new(&shell, grant, None, user);
        assert_eq!(given(&shell, &mut loan), Err(ABSENT), "{grant:?}");
        assert_eq!(shell.made.get(), 0);
    }
}

#[test]
fn a_program_gets_only_what_it_asks_for_by_its_name() {
    let shell = Shell::default();
    let mut loan = Lent::new(&shell, Some(&lent_file()), Some(FILE), None);
    for name in ["", "/docs/a", "adkos.launch", "adkos.file/"] {
        loan.serve(OWN, &asks(&lent(name), ASKED), None);
        assert_eq!(shell.error(), ABSENT, "{name}");
    }
    for (request, told) in [
        (program::Request::Directory(<_>::default()), ABSENT),
        (program::Request::Stream(<_>::default()), ABSENT),
        (program::Request::Time(<_>::default()), ABSENT),
        (
            program::Request::Arguments(<_>::default()),
            status::UNKNOWN_METHOD,
        ),
        (
            program::Request::Settings(<_>::default()),
            status::UNKNOWN_METHOD,
        ),
    ] {
        loan.serve(OWN, &asks(&request, ASKED), None);
        assert_eq!(shell.error(), told, "{request:?}");
    }
    assert_eq!(given(&shell, &mut loan), Ok(FILE));
}

#[test]
fn a_program_gets_a_channel_to_an_item_once() {
    let shell = with_item(b"words");
    let mut loan = Lent::new(&shell, ITEM, None, Some(SESSION));
    assert_eq!(given(&shell, &mut loan), Ok(FIRST + 1));
    assert_eq!(loan.channels(), [OWN, FIRST]);
    assert_eq!(given(&shell, &mut loan), Err(TAKEN));
    loan.closed(FIRST);
    assert_eq!(loan.channels(), [OWN]);
    assert_eq!(given(&shell, &mut loan), Err(TAKEN));
    assert_eq!(*shell.released.borrow(), [FIRST]);
}

#[test]
fn an_item_that_is_missing_or_has_no_channel_can_be_asked_for_again() {
    let shell = Shell::default();
    shell.hides.set(Some(accounts::Failure::NotFound));
    let mut loan = Lent::new(&shell, ITEM, None, Some(SESSION));
    assert_eq!(given(&shell, &mut loan), Err(ABSENT));
    assert_eq!(shell.made.get(), 0);
    shell.hides.set(None);
    shell.full.set(true);
    assert_eq!(given(&shell, &mut loan), Err(ABSENT));
    shell.full.set(false);
    assert!(given(&shell, &mut loan).is_ok());
}

#[test]
fn the_channels_of_an_item_close_with_the_program() {
    let shell = with_item(b"words");
    let mut loan = Lent::new(&shell, ITEM, None, Some(SESSION));
    given(&shell, &mut loan).unwrap();
    loan.close();
    assert_eq!(*shell.released.borrow(), [FIRST]);
    assert_eq!(loan.channels(), [OWN]);
}

/// The program's end of the channel to the time that it gets.
fn given_time(shell: &Shell, loan: &mut Lent<'_, &Shell>) -> Result<u64, u32> {
    loan.serve(
        OWN,
        &asks(&program::Request::Time(<_>::default()), ASKED),
        None,
    );
    if shell.sent.borrow()[0].1.kind == Kind::Error {
        return Err(shell.error());
    }
    let (_, body, handle) = shell.answer(None);
    let given: program::TimeResponse = wire::decode(&body, &[handle.unwrap()], 0).unwrap();
    Ok(given.time.raw())
}

#[test]
fn any_program_gets_the_time_and_only_its_last_channel_to_it_is_served() {
    let shell = Shell {
        time: Some(Reading::default()),
        ..Shell::default()
    };
    let mut loan = Lent::new(&shell, None, None, None);
    assert_eq!(given_time(&shell, &mut loan), Ok(FIRST + 1));
    assert_eq!(loan.channels(), [OWN, FIRST]);
    assert_eq!(given_time(&shell, &mut loan), Ok(FIRST + 3));
    assert_eq!(*shell.released.borrow(), [FIRST]);
    assert_eq!(loan.channels(), [OWN, FIRST + 2]);
    let now = adkos_protocols::time::Request::Now(<_>::default());
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = now.encode(ASKED, 0, &mut bytes, &mut []).unwrap();
    loan.serve(FIRST, &bytes[..len], None);
    assert!(shell.sent.borrow().is_empty());
    loan.serve(FIRST + 2, &bytes[..len], None);
    assert_eq!(shell.answer(Some(FIRST + 2)).0.kind, Kind::Response);
    shell.full.set(true);
    assert_eq!(given_time(&shell, &mut loan), Err(ABSENT));
    assert_eq!(loan.channels(), [OWN, FIRST + 2]);
    shell.full.set(false);
    loan.closed(FIRST + 2);
    assert_eq!(loan.channels(), [OWN]);
    assert_eq!(given_time(&shell, &mut loan), Ok(FIRST + 7));
    loan.close();
    assert_eq!(loan.channels(), [OWN]);
    assert_eq!(*shell.released.borrow(), [FIRST, FIRST + 2, FIRST + 6]);
}

#[test]
fn a_handle_that_comes_with_a_message_is_closed() {
    let shell = with_item(b"words");
    let mut loan = Lent::new(&shell, ITEM, None, Some(SESSION));
    loan.serve(OWN, b"", Some(MOVED));
    loan.serve(OWN, &asks(&lent(LENT), ASKED), Some(MOVED));
    loan.serve(FIRST, b"", Some(MOVED));
    assert_eq!(*shell.released.borrow(), [MOVED; 3]);
}

/// A `socket` request for the network, answered to a program lent `grant`.
fn network_request(shell: &Shell, grant: Option<&Grant<'static>>, transaction: u32) {
    let request = socket::Request::Network(socket::NetworkRequest::default());
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = request
        .encode(transaction, socket::SINCE, &mut bytes, &mut [0])
        .unwrap();
    Lent::new(shell, grant, None, None).serve(OWN, &bytes[..len], None);
}

fn with_network(network: Option<u64>) -> Shell {
    Shell {
        network,
        ..Shell::default()
    }
}

#[test]
fn a_program_lent_the_network_gets_a_channel_of_its_own() {
    let shell = with_network(Some(NETWORK));
    network_request(&shell, Some(&Grant::Network), ASKED);
    let (header, body, handle) = shell.answer(None);
    assert_eq!((header.kind, handle), (Kind::Response, Some(NETWORK)));
    let given: socket::NetworkResponse = wire::decode(&body, &[NETWORK], 0).unwrap();
    assert_eq!(given.channel.raw(), NETWORK);
    assert!(shell.released.borrow().is_empty());

    for (gone, transaction) in [(true, ASKED), (false, 0)] {
        let shell = with_network(Some(NETWORK));
        shell.gone.set(gone);
        network_request(&shell, Some(&Grant::Network), transaction);
        assert!(shell.sent.borrow().is_empty());
        assert_eq!(*shell.released.borrow(), [NETWORK]);
    }
}

#[test]
fn a_program_lent_something_else_gets_no_network() {
    let refused = socket::Failure::Refused.value();
    for grant in [None, Some(&lent_file()), ITEM] {
        let shell = with_network(Some(NETWORK));
        network_request(&shell, grant, ASKED);
        assert_eq!(shell.error(), refused, "{grant:?}");
    }
    let shell = with_network(None);
    network_request(&shell, Some(&Grant::Network), ASKED);
    assert_eq!(shell.error(), refused);
    let shell = with_network(Some(NETWORK));
    let request = socket::Request::Server(socket::ServerRequest::default());
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = request
        .encode(ASKED, socket::SINCE, &mut bytes, &mut [0])
        .unwrap();
    Lent::new(&shell, Some(&Grant::Network), None, None).serve(OWN, &bytes[..len], None);
    assert_eq!(shell.error(), refused);
}

const fn head(kind: Kind, protocol: u32, method: u32) -> Header {
    Header {
        kind,
        protocol,
        method,
        transaction: ASKED,
    }
}

#[test]
fn each_protocol_agrees_on_its_level() {
    for (protocol, since) in [
        (program::PROTOCOL, program::SINCE),
        (socket::PROTOCOL, socket::SINCE),
    ] {
        let shell = Shell::default();
        let mut bytes = [0; 64];
        let hello = Hello::default();
        let (len, _) = wire::encode(&hello, 0, &mut bytes, &mut []).unwrap();
        let header = head(Kind::Request, protocol, HELLO);
        let message = [&header.encode()[..], &bytes[..len]].concat();
        Lent::new(&shell, None, None, None).serve(OWN, &message, None);
        let (header, body, _) = shell.answer(None);
        assert_eq!(header.kind, Kind::Response);
        let welcome: Welcome = wire::decode(&body, &[], 0).unwrap();
        assert_eq!(welcome.level, since);
    }
}

#[test]
fn what_is_no_request_gets_no_answer() {
    let shell = Shell::default();
    let mut loan = Lent::new(&shell, Some(&lent_file()), Some(FILE), None);
    let method = asks(&lent(LENT), ASKED);
    let (header, body) = Header::decode(&method).unwrap();
    for header in [
        Header {
            kind: Kind::Response,
            ..header
        },
        Header {
            protocol: accounts::PROTOCOL,
            ..header
        },
        Header {
            method: HELLO,
            transaction: 0,
            ..header
        },
    ] {
        loan.serve(OWN, &[&header.encode()[..], body].concat(), None);
    }
    assert!(shell.sent.borrow().is_empty());
}

#[test]
fn a_request_that_does_not_decode_is_told_so() {
    for protocol in [program::PROTOCOL, socket::PROTOCOL] {
        for (method, told) in [(99, status::UNKNOWN_METHOD), (1, status::BAD_MESSAGE)] {
            let shell = Shell::default();
            let message = [&head(Kind::Request, protocol, method).encode()[..], &[7]].concat();
            Lent::new(&shell, None, None, None).serve(OWN, &message, None);
            assert_eq!(shell.error(), told, "{protocol} {method}");
        }
    }
}

#[test]
fn a_program_that_closed_its_own_channel_goes_on_with_its_item() {
    let shell = with_item(b"words");
    let mut loan = Lent::new(&shell, ITEM, None, Some(SESSION));
    given(&shell, &mut loan).unwrap();
    loan.closed(OWN);
    assert_eq!(loan.channels(), [FIRST]);
    loan.serve(OWN, &asks(&lent(LENT), ASKED), None);
    assert!(shell.sent.borrow().is_empty());
    assert!(shell.released.borrow().is_empty());
}
