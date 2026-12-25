use alloc::format;
use alloc::string::String;
use core::cell::RefCell;

use adkos_shell::files::Place;
use adkos_wire::control::{HELLO, Hello, Welcome};

use super::*;

/// The transaction of the program's requests.
const ASKED: u32 = 9;
/// A handle the program moves with its request.
const MOVED: u64 = 40;
/// The handle the files service answers with, when it does.
const GIVEN: u64 = 50;
/// The channel to the network service.
const NETWORK: u64 = 60;
const SESSION: u64 = 7;

const fn denied() -> u32 {
    file::Failure::Denied.value()
}

/// A shell whose services do as told, and what it sent, asked and closed.
#[derive(Default)]
struct Shell {
    /// The program ended: nothing reaches it.
    gone: bool,
    files: bool,
    /// The handle the files service gives with its answers.
    gives: Option<u64>,
    /// The files service answers with an error.
    fails: bool,
    /// The bytes of the item, while the users service answers.
    item: Option<&'static [u8]>,
    /// The channel the network service gives.
    network: Option<u64>,
    sent: RefCell<Vec<(Vec<u8>, Option<u64>)>>,
    asked: RefCell<Vec<String>>,
    released: RefCell<Vec<u64>>,
}

impl Client for &Shell {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        if self.gone {
            return Err(Error::PeerClosed);
        }
        self.sent.borrow_mut().push((Vec::from(message), handle));
        Ok(())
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
        self.asked
            .borrow_mut()
            .push(format!("{session} {request:?}"));
        let item = self
            .item
            .ok_or(accounts::Fault::Failed(accounts::Failure::Locked))?;
        let (len, _) = if matches!(request, accounts::Request::Get(_)) {
            let got = accounts::GetResponse::default().with_data(Bytes(item));
            wire::encode(&got, 0, reply, &mut [])
        } else {
            wire::encode(&accounts::SetResponse::default(), 0, reply, &mut [])
        }
        .unwrap();
        Ok(wire::decode(&reply[..len], &[], 0).unwrap())
    }

    fn files<'b>(
        &self,
        request: &file::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(Header, &'b [u8], Option<u64>), Error> {
        self.asked.borrow_mut().push(format!("{request:?}"));
        if !self.files {
            return Err(Error::PeerClosed);
        }
        reply[..5].copy_from_slice(b"bytes");
        let header = Header {
            transaction: 1,
            ..answered(self.files_kind(), file::PROTOCOL, 3)
        };
        Ok((header, &reply[..5], self.gives))
    }

    fn network(&self) -> Option<u64> {
        self.network
    }
}

impl Shell {
    const fn files_kind(&self) -> Kind {
        if self.fails {
            Kind::Error
        } else {
            Kind::Response
        }
    }

    /// The one answer the program got.
    fn only(&self) -> (Header, Vec<u8>, Option<u64>) {
        let sent = self.sent.borrow();
        assert_eq!(sent.len(), 1, "one answer: {sent:?}");
        let (message, handle) = &sent[0];
        let (header, body) = Header::decode(message).unwrap();
        (header, Vec::from(body), *handle)
    }

    /// The error code of the one answer the program got.
    fn error(&self) -> u32 {
        let (header, body, handle) = self.only();
        assert_eq!((header.kind, header.transaction), (Kind::Error, ASKED));
        assert_eq!(handle, None);
        wire::decode(&body, &[], 0).unwrap()
    }
}

/// With the files service, which gives no handle.
fn with_files() -> Shell {
    Shell {
        files: true,
        ..Shell::default()
    }
}

fn with_item(item: &'static [u8]) -> Shell {
    Shell {
        item: Some(item),
        ..Shell::default()
    }
}

const fn answered(kind: Kind, protocol: u32, method: u32) -> Header {
    Header {
        kind,
        protocol,
        method,
        transaction: ASKED,
    }
}

/// The message of a file request, as a program sends it.
fn asks(request: &file::Request<'_>, transaction: u32) -> (Vec<u8>, Option<u64>) {
    let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
    let (len, count) = request
        .encode(transaction, file::SINCE, &mut bytes, &mut handles)
        .unwrap();
    (Vec::from(&bytes[..len]), (count == 1).then_some(handles[0]))
}

/// Serves one file `request` of a program lent `grant` with ana unlocked.
fn file_request(shell: &Shell, grant: Option<&Grant<'_>>, request: &file::Request<'_>) {
    let (message, moved) = asks(request, ASKED);
    Lent::new(shell, grant.copied(), Some(SESSION)).serve(&message, moved);
}

fn get(offset: u64) -> file::Request<'static> {
    file::Request::Get(file::GetRequest::default().with_offset(offset))
}

fn set(data: &[u8]) -> file::Request<'_> {
    file::Request::Set(file::SetRequest::default().with_data(Bytes(data)))
}

fn write(data: &[u8]) -> file::Request<'_> {
    file::Request::Write(
        file::WriteRequest::default()
            .with_offset(4)
            .with_data(Bytes(data)),
    )
}

fn map() -> file::Request<'static> {
    file::Request::Map(file::MapRequest::default().with_into(Handle::new(MOVED)))
}

const ITEM: Option<Grant<'static>> = Some(Grant::Item("notes"));

/// The file at `/docs/a`, lent.
fn lent_file() -> Grant<'static> {
    Grant::File(Place::root().join("/docs/a").unwrap())
}

#[test]
fn a_program_lent_nothing_or_something_else_reaches_no_file() {
    for grant in [None, Some(Grant::Network)] {
        let shell = Shell {
            files: true,
            item: Some(b"words"),
            ..Shell::default()
        };
        file_request(&shell, grant.as_ref(), &get(0));
        assert_eq!(shell.error(), denied(), "{grant:?}");
        assert!(shell.asked.borrow().is_empty(), "{grant:?}");
    }
}

#[test]
fn a_program_names_no_file_of_its_own() {
    for grant in [Some(lent_file()), ITEM] {
        let shell = Shell {
            files: true,
            item: Some(b"words"),
            ..Shell::default()
        };
        let other = file::GetRequest::default().with_path(Text("/docs/b"));
        file_request(&shell, grant.as_ref(), &file::Request::Get(other));
        assert_eq!(shell.error(), denied());
        assert!(shell.asked.borrow().is_empty());
    }
}

#[test]
fn requests_on_a_lent_file_go_to_the_files_service_with_its_path() {
    let requests = [get(3), set(b"new"), write(b"more"), map()];
    for (request, fails) in requests.iter().flat_map(|r| [(r, false), (r, true)]) {
        let shell = Shell {
            fails,
            ..with_files()
        };
        file_request(&shell, Some(&lent_file()), request);
        let expected = format!("{request:?}").replacen("Text(\"\")", "Text(\"/docs/a\")", 1);
        assert_eq!(*shell.asked.borrow(), [expected]);
        let (header, body, handle) = shell.only();
        assert_eq!(header, answered(shell.files_kind(), file::PROTOCOL, 3));
        assert_eq!((body.as_slice(), handle), (&b"bytes"[..], None));
    }
}

#[test]
fn only_reading_writing_and_mapping_a_lent_file_are_allowed() {
    for grant in [Some(lent_file()), ITEM] {
        for request in [
            file::Request::List(file::ListRequest::default()),
            file::Request::New(file::NewRequest::default()),
            file::Request::NewDirectory(file::NewDirectoryRequest::default()),
            file::Request::Remove(file::RemoveRequest::default()),
            file::Request::Rename(file::RenameRequest::default()),
        ] {
            let shell = Shell {
                files: true,
                item: Some(b"words"),
                ..Shell::default()
            };
            file_request(&shell, grant.as_ref(), &request);
            assert_eq!(shell.error(), denied(), "{request:?}");
            assert!(shell.asked.borrow().is_empty(), "{request:?}");
        }
    }
}

#[test]
fn a_handle_goes_on_only_with_a_map_the_files_service_took() {
    let shell = with_files();
    file_request(&shell, Some(&lent_file()), &map());
    assert!(shell.released.borrow().is_empty());

    let shell = with_files();
    let (message, moved) = asks(&map(), 0);
    Lent::new(&shell, Some(lent_file()), None).serve(&message, moved);
    assert_eq!(shell.asked.borrow().len(), 1);
    assert!(shell.released.borrow().is_empty());

    for (shell, grant, code) in [
        (
            Shell::default(),
            Some(lent_file()),
            file::Failure::Device.value(),
        ),
        (with_files(), None, denied()),
        (with_item(b"words"), ITEM, denied()),
    ] {
        file_request(&shell, grant.as_ref(), &map());
        assert_eq!(shell.error(), code);
        assert_eq!(*shell.released.borrow(), [MOVED]);
    }

    let shell = with_files();
    let (message, _) = asks(&get(0), ASKED);
    Lent::new(&shell, Some(lent_file()), None).serve(&message, Some(MOVED));
    assert_eq!(shell.error(), status::BAD_MESSAGE);
    assert_eq!(*shell.released.borrow(), [MOVED]);
}

#[test]
fn a_handle_the_files_service_gives_reaches_the_program_or_is_closed() {
    let gives = |gone| Shell {
        gone,
        files: true,
        gives: Some(GIVEN),
        ..Shell::default()
    };
    let shell = gives(false);
    file_request(&shell, Some(&lent_file()), &get(0));
    assert_eq!(shell.only().2, Some(GIVEN));
    assert!(shell.released.borrow().is_empty());

    let shell = gives(true);
    file_request(&shell, Some(&lent_file()), &get(0));
    assert_eq!(*shell.released.borrow(), [GIVEN]);

    let shell = gives(false);
    let (message, moved) = asks(&get(0), 0);
    Lent::new(&shell, Some(lent_file()), None).serve(&message, moved);
    assert!(shell.sent.borrow().is_empty());
    assert_eq!(*shell.released.borrow(), [GIVEN]);
}

#[test]
fn a_lent_item_is_read_from_the_offset_through_its_accounts_session() {
    for (offset, rest) in [(0, &b"words"[..]), (2, b"rds"), (5, b"")] {
        let shell = with_item(b"words");
        file_request(&shell, ITEM.as_ref(), &get(offset));
        let call = accounts::Request::Get(GetRequest::default().with_item(Text("notes")));
        assert_eq!(*shell.asked.borrow(), [format!("{SESSION} {call:?}")]);
        let (header, body, _) = shell.only();
        assert_eq!((header.kind, header.transaction), (Kind::Response, ASKED));
        let got: file::GetResponse<'_> = wire::decode(&body, &[], 0).unwrap();
        assert_eq!(got.data.0, rest);
    }
    for offset in [6, u64::MAX] {
        let shell = with_item(b"words");
        file_request(&shell, ITEM.as_ref(), &get(offset));
        assert_eq!(shell.error(), file::Failure::TooLarge.value());
    }
}

#[test]
fn a_lent_item_is_set_and_written_through_its_accounts_session() {
    let item = Text("notes");
    let sets = SetRequest::default().with_item(item).with_text(Text("new"));
    let writes = WriteRequest::default()
        .with_item(item)
        .with_offset(4)
        .with_text(Text("new"));
    for (request, call) in [
        (set(b"new"), accounts::Request::Set(sets)),
        (write(b"new"), accounts::Request::Write(writes)),
    ] {
        let shell = with_item(b"words");
        file_request(&shell, ITEM.as_ref(), &request);
        assert_eq!(*shell.asked.borrow(), [format!("{SESSION} {call:?}")]);
        let (header, body, _) = shell.only();
        assert_eq!((header.kind, header.transaction), (Kind::Response, ASKED));
        assert!(body.is_empty());
    }
}

#[test]
fn an_item_takes_only_text() {
    for data in [&b"\xff"[..], b"a\0b"] {
        for request in [set(data), write(data)] {
            let shell = with_item(b"words");
            file_request(&shell, ITEM.as_ref(), &request);
            assert_eq!(shell.error(), denied());
            assert!(shell.asked.borrow().is_empty());
        }
    }
}

#[test]
fn an_item_is_denied_while_its_account_is_locked_or_the_service_refuses() {
    for request in [get(0), set(b"new"), write(b"new")] {
        let shell = with_item(b"words");
        let (message, moved) = asks(&request, ASKED);
        Lent::new(&shell, ITEM, None).serve(&message, moved);
        assert_eq!(shell.error(), denied());
        assert!(shell.asked.borrow().is_empty());

        let shell = Shell::default();
        file_request(&shell, ITEM.as_ref(), &request);
        assert_eq!(shell.error(), denied());
        assert_eq!(shell.asked.borrow().len(), 1);
    }
}

#[test]
fn a_request_that_wants_no_answer_is_done_without_one() {
    for (grant, asked) in [(Some(lent_file()), 1), (ITEM, 1), (None, 0)] {
        for request in [get(0), set(b"new")] {
            let shell = Shell {
                files: true,
                item: Some(b"words"),
                ..Shell::default()
            };
            let (message, moved) = asks(&request, 0);
            Lent::new(&shell, grant, Some(SESSION)).serve(&message, moved);
            assert_eq!(shell.asked.borrow().len(), asked);
            assert!(shell.sent.borrow().is_empty());
        }
    }
}

/// Asks for the network with `transaction` from a program lent `grant`.
fn network_request(shell: &Shell, grant: Option<&Grant<'_>>, transaction: u32) {
    let request = socket::Request::Network(socket::NetworkRequest::default());
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = request
        .encode(transaction, socket::SINCE, &mut bytes, &mut [])
        .unwrap();
    Lent::new(shell, grant.copied(), None).serve(&bytes[..len], None);
}

#[test]
fn the_network_is_lent_only_with_its_grant() {
    let refused = socket::Failure::Refused.value();
    let networked = || Shell {
        network: Some(NETWORK),
        ..Shell::default()
    };
    let shell = networked();
    network_request(&shell, Some(&Grant::Network), ASKED);
    let (header, body, handle) = shell.only();
    assert_eq!((header.kind, header.transaction), (Kind::Response, ASKED));
    assert_eq!(handle, Some(NETWORK));
    let handles = [NETWORK];
    let lent: socket::NetworkResponse = wire::decode(&body, &handles, 0).unwrap();
    assert_eq!(lent.channel.raw(), NETWORK);
    assert!(shell.released.borrow().is_empty());

    for (shell, grant) in [
        (networked(), None),
        (networked(), Some(lent_file())),
        (Shell::default(), Some(Grant::Network)),
    ] {
        network_request(&shell, grant.as_ref(), ASKED);
        assert_eq!(shell.error(), refused);
    }

    let shell = networked();
    network_request(&shell, None, 0);
    assert!(shell.sent.borrow().is_empty());
}

#[test]
fn a_network_channel_that_reaches_no_program_is_closed() {
    for (gone, transaction) in [(true, ASKED), (false, 0)] {
        let shell = Shell {
            gone,
            network: Some(NETWORK),
            ..Shell::default()
        };
        network_request(&shell, Some(&Grant::Network), transaction);
        assert!(shell.sent.borrow().is_empty());
        assert_eq!(*shell.released.borrow(), [NETWORK]);
    }
}

#[test]
fn only_the_network_is_asked_of_the_shell_through_sockets() {
    let shell = Shell {
        network: Some(NETWORK),
        ..Shell::default()
    };
    let request = socket::Request::Listen(socket::ListenRequest::default());
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = request
        .encode(ASKED, socket::SINCE, &mut bytes, &mut [])
        .unwrap();
    Lent::new(&shell, Some(Grant::Network), None).serve(&bytes[..len], None);
    assert_eq!(shell.error(), socket::Failure::Refused.value());
}

/// A message with `header` and `body`.
fn message(header: Header, body: &[u8]) -> Vec<u8> {
    let mut message = Vec::from(header.encode());
    message.extend_from_slice(body);
    message
}

#[test]
fn a_request_that_does_not_decode_gets_its_reason() {
    for protocol in [file::PROTOCOL, socket::PROTOCOL] {
        for (method, code) in [(999, status::UNKNOWN_METHOD), (1, status::BAD_MESSAGE)] {
            let shell = Shell::default();
            let garbage = message(answered(Kind::Request, protocol, method), &[0xff; 3]);
            Lent::new(&shell, None, None).serve(&garbage, None);
            assert_eq!(shell.error(), code, "{protocol} {method}");
        }
    }
}

#[test]
fn a_message_that_is_no_request_to_a_lent_service_goes_unanswered() {
    let request = asks(&get(0), ASKED).0;
    let mut response = request.clone();
    response[..16].copy_from_slice(&answered(Kind::Response, file::PROTOCOL, 2).encode());
    let other = message(answered(Kind::Request, accounts::PROTOCOL, 1), &[]);
    for ignored in [&request[..15], &response, &other, &[]] {
        let shell = with_files();
        Lent::new(&shell, Some(lent_file()), None).serve(ignored, Some(MOVED));
        assert!(shell.sent.borrow().is_empty());
        assert!(shell.asked.borrow().is_empty());
        assert_eq!(*shell.released.borrow(), [MOVED]);
    }
}

#[test]
fn each_service_agrees_its_own_level_once() {
    let shell = Shell::default();
    let mut lent = Lent::new(&shell, None, None);
    let mut body = [0; 32];
    let (len, _) = wire::encode(&Hello::default(), 0, &mut body, &mut []).unwrap();
    for protocol in [file::PROTOCOL, socket::PROTOCOL] {
        let hello = message(answered(Kind::Request, protocol, HELLO), &body[..len]);
        lent.serve(&hello, Some(MOVED));
        let (header, answer, _) = shell.only();
        assert_eq!(header, answered(Kind::Response, protocol, HELLO));
        assert_eq!(wire::decode(&answer, &[], 0), Ok(Welcome { level: 0 }));
        assert_eq!(shell.released.take(), [MOVED]);
        shell.sent.borrow_mut().clear();

        lent.serve(&hello, None);
        assert_eq!(shell.error(), status::LATE_HELLO);
        shell.sent.borrow_mut().clear();
    }
}
