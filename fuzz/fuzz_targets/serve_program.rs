//! Any message of a program to the shell, on the channel it was started with
//! or on those of the item it was lent and of the time, answered by the code the shell runs.
//! Nothing may panic, a request gets one answer at most and none when it asks
//! for none, the item stays text within its limit, and every handle the
//! program sends or the shell makes is given or closed once.
#![no_main]

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;

use adkos_protocols::time::{self, Reading};
use adkos_protocols::{account, open_file, program, socket};
use adkos_shell::files::Place;
use adkos_shell::run::Grant;
use adkos_user::app::LENT;
use adkos_user::client::Client;
use adkos_user::lending::{Lender, Lent};
use adkos_user::{Error, MAX_MESSAGE};
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Bytes, Header, Kind, Wire, control, decode, encode};
use libfuzzer_sys::fuzz_target;

const OWN: u64 = 1;
const SESSION: u64 = 2;
const FILE: u64 = 3;
const ITEM: &str = "notes";

/// The shell's services, and the handles that nobody closed or gave yet.
struct Shell {
    item: RefCell<Vec<u8>>,
    /// The users service fails for the rest of the run.
    is_down: bool,
    /// The program takes no answer now, or there is no room for a channel.
    is_full: Cell<bool>,
    next: RefCell<u64>,
    held: RefCell<BTreeSet<u64>>,
    /// The channel, header and handle of what the program was sent.
    sent: RefCell<Vec<(u64, Header)>>,
}

impl Shell {
    fn hold(&self) -> u64 {
        let mut next = self.next.borrow_mut();
        *next += 1;
        assert!(self.held.borrow_mut().insert(*next));
        *next
    }

    fn lose(&self, handle: u64) {
        assert!(self.held.borrow_mut().remove(&handle), "{handle} twice");
    }

    fn send(&self, on: u64, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        let (header, _) = Header::decode(message).expect("an answer has a header");
        self.sent.borrow_mut().push((on, header));
        if self.is_full.get() {
            return Err(Error::PeerClosed);
        }
        handle.into_iter().for_each(|handle| self.lose(handle));
        Ok(())
    }
}

impl Client for &Shell {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        self.send(OWN, message, handle)
    }

    fn release(&self, handle: u64) {
        self.lose(handle);
    }
}

impl Lender for &Shell {
    fn account<'b, T: Wire<'b>>(
        &self,
        session: u64,
        request: &account::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        _: &'b mut u64,
    ) -> Result<T, adkos_user::account::Fault> {
        assert_eq!(session, SESSION);
        if self.is_down {
            return Err(adkos_user::account::Fault::Failed(account::Failure::Locked));
        }
        let mut item = self.item.borrow_mut();
        let written = match request {
            account::Request::Get(get) => {
                assert_eq!(get.item.0, ITEM);
                let got = account::GetResponse::default().with_data(Bytes(&item));
                encode(&got, 0, reply, &mut [])
            }
            account::Request::Set(set) => {
                assert_eq!(set.item.0, ITEM);
                *item = set.text.0.into();
                encode(&account::SetResponse::default(), 0, reply, &mut [])
            }
            account::Request::Write(write) => {
                assert_eq!(write.item.0, ITEM);
                let at = write.offset as usize;
                assert!(at <= item.len());
                let end = item.len().min(at + write.text.0.len());
                item.splice(at..end, write.text.0.bytes());
                encode(&account::WriteResponse::default(), 0, reply, &mut [])
            }
            other => panic!("asked for {other:?}"),
        };
        let (len, _) = written.expect("the item fits");
        Ok(decode(&reply[..len], &[], 0).expect("it is what was asked"))
    }

    fn own(&self) -> u64 {
        OWN
    }

    fn channel(&self) -> Option<(u64, u64)> {
        (!self.is_full.get()).then(|| (self.hold(), self.hold()))
    }

    fn answer_on(&self, channel: u64, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        self.send(channel, message, handle)
    }

    fn network(&self) -> Option<u64> {
        (!self.is_full.get()).then(|| self.hold())
    }

    fn time(&self) -> Option<Reading> {
        (!self.is_down).then_some(Reading::default())
    }
}

/// A message to one of the services, well formed or not, and the transaction
/// it asks an answer to.
fn message(source: &mut Source<'_>, bytes: &mut [u8; MAX_MESSAGE]) -> (usize, u32) {
    let transaction = source.below(3) as u32;
    let handles = &mut [0; 1];
    let written = match source.below(9) {
        0 => {
            let raw = source.bytes(MAX_MESSAGE);
            bytes[..raw.len()].copy_from_slice(raw);
            let asked = Header::decode(raw).map_or(0, |(header, _)| header.transaction);
            return (raw.len(), asked);
        }
        1 => {
            let hello = control::Hello {
                min: source.below(3) as u32,
                max: source.below(3) as u32,
                name: None,
            };
            let protocols = [
                program::PROTOCOL,
                socket::PROTOCOL,
                open_file::PROTOCOL,
                time::PROTOCOL,
            ];
            let header = Header {
                kind: Kind::Request,
                protocol: protocols[source.below(4)],
                method: control::HELLO,
                transaction,
            };
            adkos_wire::message(header, &hello, 0, bytes, handles)
        }
        2 => {
            let lent = program::LentRequest::default().with_name(adkos_wire::Text(LENT));
            program::Request::Lent(lent).encode(transaction, 0, bytes, handles)
        }
        3 => program::Request::arbitrary(source, 0).encode(transaction, 0, bytes, handles),
        4 => socket::Request::arbitrary(source, 0).encode(transaction, 0, bytes, handles),
        5 => {
            let write = open_file::WriteRequest::default()
                .with_offset((source.below(2) == 0).then_some(source.below(9000) as u64))
                .with_data(Bytes(source.bytes(open_file::MAX_DATA)));
            open_file::Request::Write(write).encode(transaction, 0, bytes, handles)
        }
        6 => open_file::Request::Aside(open_file::AsideRequest::default()).encode(
            transaction,
            0,
            bytes,
            handles,
        ),
        7 => time::Request::arbitrary(source, 0).encode(transaction, 0, bytes, handles),
        _ => open_file::Request::arbitrary(source, 0).encode(transaction, 0, bytes, handles),
    };
    written.map_or((0, transaction), |(len, _)| (len, transaction))
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let shell = Shell {
        item: RefCell::new(b"what was kept".to_vec()),
        is_down: source.below(8) == 0,
        is_full: Cell::default(),
        next: RefCell::new(FILE),
        held: RefCell::default(),
        sent: RefCell::default(),
    };
    let place = Place::root().join("/a").expect("it is a path");
    let grant = [Grant::Item(ITEM), Grant::Network, Grant::File(place)];
    let grant = grant.get(source.below(4));
    let file = matches!(grant, Some(Grant::File(_))).then(|| shell.hold());
    let mut lent = Lent::new(&shell, grant, file, Some(SESSION));
    while !source.is_empty() {
        let channels = lent.channels();
        let Some(&on) = channels.get(source.below(channels.len())) else {
            break;
        };
        if source.below(16) == 0 {
            lent.closed(on);
            continue;
        }
        let mut bytes = [0; MAX_MESSAGE];
        let (len, transaction) = message(&mut source, &mut bytes);
        let moved = (source.below(4) == 0).then(|| shell.hold());
        shell.is_full.set(source.below(8) == 0);
        lent.serve(on, &bytes[..len], moved);
        let sent = shell.sent.take();
        assert!(sent.len() <= usize::from(transaction != 0));
        for (to, header) in sent {
            assert_eq!((to, header.transaction), (on, transaction));
        }
        let item = shell.item.borrow();
        assert!(item.len() <= account::MAX_ITEM && !item.contains(&0));
        assert!(std::str::from_utf8(&item).is_ok());
    }
    lent.close();
    assert!(shell.held.borrow().is_empty(), "{:?}", shell.held);
});
