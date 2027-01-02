use alloc::string::ToString;
use alloc::vec;
use core::cell::RefCell;

use adkos_wire::control::{HELLO, Hello, Welcome};

use super::*;
use crate::MAX_MESSAGE;
use crate::account::{Disk, DiskRequest, MAX_LISTED, MAX_NAME, State, UnlockRequest};

const ASKED: u32 = 9;
/// The far end of a new session's channel.
const SESSION: u64 = 11;

/// The shell or a session's holder, and what reached it.
#[derive(Default)]
struct Asker {
    gone: bool,
    got: RefCell<Vec<(Vec<u8>, Option<u64>)>>,
    released: RefCell<Vec<u64>>,
}

impl Client for Asker {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        if self.gone {
            return Err(Error::PeerClosed);
        }
        self.got.borrow_mut().push((Vec::from(message), handle));
        Ok(())
    }

    fn release(&self, handle: u64) {
        self.released.borrow_mut().push(handle);
    }
}

impl Asker {
    /// The kind and body of the one answer it got, and the handle with it.
    fn only(&self) -> (Kind, Vec<u8>, Option<u64>) {
        let got = self.got.borrow();
        assert_eq!(got.len(), 1, "one answer: {got:?}");
        let (message, handle) = &got[0];
        let (header, body) = Header::decode(message).unwrap();
        assert_eq!(header.protocol, account::PROTOCOL);
        assert_eq!(header.transaction, ASKED);
        (header.kind, Vec::from(body), *handle)
    }

    fn error(&self) -> u32 {
        let (kind, body, handle) = self.only();
        assert_eq!((kind, handle), (Kind::Error, None));
        wire::decode(&body, &[], 0).unwrap()
    }
}

const fn header(kind: Kind, method: u32, transaction: u32) -> Header {
    Header {
        kind,
        protocol: account::PROTOCOL,
        method,
        transaction,
    }
}

/// Asks `asker`'s request for the state of the disk, which gets `answer`.
fn asks(asker: &Asker, transaction: u32, answer: Result<Answer, Failure>) -> Result<(), Error> {
    let request = Request::Disk(DiskRequest::default());
    let header = header(Kind::Request, request.method(), transaction);
    let mut session = Session::default();
    answer_message(asker, &mut session, (&header, &[]), |asked| {
        assert!(matches!(asked, Request::Disk(_)));
        answer
    })
}

fn secret(text: &str) -> Secret<String> {
    Secret::new(text.to_string())
}

/// The body `value` has on the wire, with `handle` in it if it takes one.
fn body<'a, T: Wire<'a>>(value: &T) -> Vec<u8> {
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = wire::encode(value, 0, &mut bytes, &mut [0; 1]).unwrap();
    Vec::from(&bytes[..len])
}

#[test]
fn each_answer_reaches_the_client_whole() {
    let claimed = ClaimResponse::default()
        .with_recovery(Text("code"))
        .with_session(Handle::new(SESSION));
    let setup = SetupResponse::default()
        .with_recovery(Text("one"))
        .with_secret(Text("two"));
    let unlocked = UnlockResponse::default().with_session(Handle::new(SESSION));
    let ana = account::Account::default()
        .with_name(Text("ana"))
        .with_state(State::Locked);
    let listed = ListResponse::default()
        .with_accounts(List::from_slice(&[ana]).unwrap())
        .with_more(true);
    for (answer, expected, handle) in [
        (
            Answer::Accounts(vec![("ana".to_string(), State::Locked)], true),
            body(&listed),
            None,
        ),
        (Answer::Done, body(&PasswordResponse::default()), None),
        (
            Answer::Pending(secret("code")),
            body(&CreateResponse::default().with_code(Text("code"))),
            None,
        ),
        (
            Answer::Claimed(secret("code"), SESSION),
            body(&claimed),
            Some(SESSION),
        ),
        (Answer::Session(SESSION), body(&unlocked), Some(SESSION)),
        (
            Answer::Data(Secret::new(b"words".to_vec())),
            body(&GetResponse::default().with_data(Bytes(b"words"))),
            None,
        ),
        (
            Answer::Sealed(70),
            body(&SetResponse::default().with_sealed(70)),
            None,
        ),
        (
            Answer::Disk {
                state: Disk::Locked,
                keyboard: 2,
            },
            body(
                &DiskResponse::default()
                    .with_state(Disk::Locked)
                    .with_keyboard(2),
            ),
            None,
        ),
        (
            Answer::Setup {
                recovery: secret("one"),
                secret: secret("two"),
            },
            body(&setup),
            None,
        ),
        (
            Answer::Confirmed(secret("key")),
            body(&ConfirmResponse::default().with_account(Text("key"))),
            None,
        ),
        (
            Answer::Resealed(secret("new")),
            body(&ResealResponse::default().with_secret(Text("new"))),
            None,
        ),
        (
            Answer::Renewed(secret("code")),
            body(&RenewRecoveryResponse::default().with_recovery(Text("code"))),
            None,
        ),
    ] {
        let asker = Asker::default();
        assert_eq!(asks(&asker, ASKED, Ok(answer)), Ok(()));
        assert_eq!(asker.only(), (Kind::Response, expected, handle));
        assert!(asker.released.borrow().is_empty());
    }
}

#[test]
fn a_request_is_served_with_all_it_says() {
    let unlock = UnlockRequest::default()
        .with_name(Text("ana"))
        .with_password(Text("a long password"));
    let request = Request::Unlock(unlock);
    let header = header(Kind::Request, request.method(), ASKED);
    let asker = Asker::default();
    let mut session = Session::default();
    let served = |got: &Request<'_>| {
        assert!(matches!(got, Request::Unlock(got) if *got == unlock));
        Ok(Answer::Done)
    };
    answer_message(&asker, &mut session, (&header, &body(&unlock)), served).unwrap();
    assert_eq!(asker.only().0, Kind::Response);
}

#[test]
fn a_failure_reaches_the_client_as_its_code_alone() {
    let asker = Asker::default();
    assert_eq!(asks(&asker, ASKED, Err("tampered")), Ok(()));
    assert_eq!(asker.error(), account::Failure::Tampered.value());
}

#[test]
fn a_session_nobody_receives_is_closed() {
    for answer in [
        || Answer::Session(SESSION),
        || Answer::Claimed(secret("code"), SESSION),
    ] {
        let asker = Asker::default();
        assert_eq!(asks(&asker, 0, Ok(answer())), Ok(()));
        assert!(asker.got.borrow().is_empty());
        assert_eq!(*asker.released.borrow(), [SESSION]);

        let gone = Asker {
            gone: true,
            ..Asker::default()
        };
        assert_eq!(
            asks(&gone, ASKED, Ok(answer())),
            Err(Error::PeerClosed),
            "the channel failed"
        );
        assert_eq!(*gone.released.borrow(), [SESSION]);
    }
}

#[test]
fn a_message_that_is_no_request_is_not_served() {
    let unserved = |_: &Request<'_>| -> Result<Answer, Failure> { panic!("served") };
    let disk = Request::Disk(DiskRequest::default()).method();
    let unlock = Request::Unlock(UnlockRequest::default()).method();
    for (header, body, code) in [
        (header(Kind::Response, disk, ASKED), vec![], None),
        (header(Kind::Request, disk, 0), vec![1], None),
        (header(Kind::Request, 999, 0), vec![], None),
        (
            header(Kind::Request, 999, ASKED),
            vec![],
            Some(status::UNKNOWN_METHOD),
        ),
        (
            header(Kind::Request, unlock, ASKED),
            vec![0xff; 3],
            Some(status::BAD_MESSAGE),
        ),
    ] {
        let asker = Asker::default();
        let mut session = Session::default();
        let served = answer_message(&asker, &mut session, (&header, &body), unserved);
        assert_eq!(served, Ok(()));
        match code {
            Some(code) => assert_eq!(asker.error(), code),
            None => assert!(asker.got.borrow().is_empty()),
        }
    }
}

#[test]
fn a_channel_agrees_its_level_once() {
    let unserved = |_: &Request<'_>| -> Result<Answer, Failure> { panic!("served") };
    let hello = body(&Hello::default());
    let header = header(Kind::Request, HELLO, ASKED);
    let mut session = Session::default();
    let asker = Asker::default();
    answer_message(&asker, &mut session, (&header, &hello), unserved).unwrap();
    let (kind, answer, _) = asker.only();
    assert_eq!(kind, Kind::Response);
    assert_eq!(wire::decode(&answer, &[], 0), Ok(Welcome { level: 0 }));

    let asker = Asker::default();
    answer_message(&asker, &mut session, (&header, &hello), unserved).unwrap();
    assert_eq!(asker.error(), status::LATE_HELLO);

    let asker = Asker::default();
    let one_way = Header {
        transaction: 0,
        ..header
    };
    answer_message(&asker, &mut session, (&one_way, &hello), unserved).unwrap();
    assert!(asker.got.borrow().is_empty());
}

#[test]
fn the_longest_list_of_accounts_fits_one_message() {
    let account = ("a".repeat(MAX_NAME), State::FirstUnlock);
    let asker = Asker::default();
    let longest = vec![account; MAX_LISTED];
    asks(&asker, ASKED, Ok(Answer::Accounts(longest, true))).unwrap();
    assert_eq!(asker.only().0, Kind::Response);
}
