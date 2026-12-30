//! Any message of the shell to the users service, about accounts or on the
//! session of one, answered by the code the service runs over files in memory.
//! Nothing may panic, a request gets one answer at most and none when it asks
//! for none, only a right password or code opens a session, and every channel
//! made is given, kept with its session or closed once.
#![no_main]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use adkos_crypto::Cost;
use adkos_protocols::account::{
    ClaimRequest, CreateRequest, GetRequest, KeepRequest, PasswordRequest, RecoverRequest,
    RemoveRequest, Request, SetRequest, UnlockRequest, WriteRequest,
};
use adkos_user::account_answers::{Answer, answer_message};
use adkos_user::account_desk::{Desk, Files, System};
use adkos_user::client::Client;
use adkos_user::protocol::Session;
use adkos_user::{Error, MAX_MESSAGE};
use adkos_vault::account::manage::Homes;
use adkos_vault::account::{NOT_FOUND, ROOT, Store};
use adkos_vault::header::Suite;
use adkos_vault::home::memory;
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Header, Text};
use libfuzzer_sys::fuzz_target;

type Failure = &'static str;

const CHEAP: Cost = Cost {
    memory_kib: 8,
    passes: 1,
    lanes: 1,
};
const NAMES: [&str; 4] = ["ana", "eva", "../ana", ""];
const ITEMS: [&str; 3] = ["note", "mail", "../note"];
const SECRETS: [&str; 4] = ["opal7hinge", "tern4gravel", "short", ""];
const OWNER: &str = "the owner's";

#[derive(Default)]
struct Shelf {
    entries: RefCell<BTreeMap<String, Option<Vec<u8>>>>,
    items: memory::Shelf,
}

impl Store for Shelf {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        let entries = self.entries.borrow();
        entries.get(path).cloned().flatten().ok_or(NOT_FOUND)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        let (parent, _) = path.rsplit_once('/').expect("a path has a parent");
        let mut entries = self.entries.borrow_mut();
        assert_eq!(entries.get(parent), Some(&None), "{parent}");
        entries.insert(path.into(), Some(data.into()));
        Ok(())
    }
}

impl Homes for Shelf {
    fn directory(&self, path: &str) -> Result<(), Failure> {
        assert!(!path.contains(".."), "{path} leaves the accounts");
        self.entries.borrow_mut().insert(path.into(), None);
        Ok(())
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        self.entries.borrow_mut().remove(path);
        self.items.remove_directory(path);
        Ok(())
    }

    fn empty(&self, path: &str) -> Result<(), Failure> {
        self.items.empty(path);
        Ok(())
    }
}

impl Files for Shelf {
    type Items = memory::Shelf;

    fn items(&self) -> &memory::Shelf {
        &self.items
    }
}

/// The kernel and the shell's end: the channels held, and the answers sent.
#[derive(Default)]
struct Machine {
    now: Cell<u64>,
    next: Cell<u64>,
    held: RefCell<BTreeSet<u64>>,
    sent: RefCell<Vec<Header>>,
}

impl System for &Machine {
    fn clock(&self) -> u64 {
        self.now.get()
    }

    fn channel(&self) -> Option<(u64, u64)> {
        let near = self.next.get() + 10;
        self.next.set(near);
        self.held.borrow_mut().extend([near, near + 1]);
        Some((near, near + 1))
    }

    fn release(&self, handle: u64) {
        assert!(self.held.borrow_mut().remove(&handle), "{handle} twice");
    }

    fn say(&self, line: fmt::Arguments<'_>) {
        let _ = line.to_string();
    }
}

impl Client for &Machine {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        let (header, _) = Header::decode(message).expect("an answer has a header");
        self.sent.borrow_mut().push(header);
        if self.now.get() % 7 == 6 && handle.is_some() {
            return Err(Error::PeerClosed);
        }
        handle
            .into_iter()
            .for_each(|handle| System::release(self, handle));
        Ok(())
    }

    fn release(&self, handle: u64) {
        System::release(self, handle);
    }
}

/// What the shell may ask, more often about the few names and secrets in use;
/// `code` is one that the service gave.
fn request<'s: 'a, 'a>(source: &mut Source<'s>, code: &'a str) -> Request<'a> {
    let name = Text(NAMES[source.below(NAMES.len())]);
    let item = Text(ITEMS[source.below(ITEMS.len())]);
    let secret = Text(SECRETS[source.below(SECRETS.len())]);
    let new = Text(SECRETS[source.below(SECRETS.len())]);
    let code = Text(code);
    match source.below(14) {
        0 | 1 => Request::Create(
            CreateRequest::default()
                .with_name(name)
                .with_proof(Text(OWNER)),
        ),
        2 | 3 => Request::Claim(
            ClaimRequest::default()
                .with_name(name)
                .with_code(code)
                .with_password(secret),
        ),
        4 => Request::Unlock(
            UnlockRequest::default()
                .with_name(name)
                .with_password(secret),
        ),
        5 => Request::Password(
            PasswordRequest::default()
                .with_name(name)
                .with_old(secret)
                .with_new(new),
        ),
        6 => Request::Recover(
            RecoverRequest::default()
                .with_name(name)
                .with_code(code)
                .with_new(new),
        ),
        7 => Request::Remove(RemoveRequest::default().with_name(name).with_proof(secret)),
        8 => Request::Set(
            SetRequest::default()
                .with_item(item)
                .with_text(Text(source.text(4096))),
        ),
        9 => Request::Keep(
            KeepRequest::default()
                .with_item(item)
                .with_text(Text(source.text(64))),
        ),
        10 => Request::Write(
            WriteRequest::default()
                .with_item(item)
                .with_offset(source.below(5000) as u64)
                .with_text(Text(source.text(4096))),
        ),
        11 => Request::Get(GetRequest::default().with_item(item)),
        _ => Request::arbitrary(source, 0),
    }
}

/// Keeps the codes that `answer` tells the person.
fn keep(answer: &Answer, codes: &mut Vec<String>) {
    match answer {
        Answer::Pending(code) | Answer::Claimed(code, _) | Answer::Renewed(code) => {
            codes.push(code.expose().clone());
        }
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let machine = Machine::default();
    let mut desk = Desk::new(Shelf::default(), &machine, CHEAP);
    desk.files.directory(ROOT).expect("the root is made");
    let mut drawn = 0_u8;
    let mut draw = |bytes: &mut [u8]| {
        drawn = drawn.checked_add(1).ok_or("entropy")?;
        bytes.fill(drawn);
        Ok(())
    };
    let mut shell = Session::default();
    let (mut codes, mut told) = (Vec::<String>::new(), Vec::new());
    while !source.is_empty() {
        machine
            .now
            .set(machine.now.get() + source.below(100_000) as u64);
        let code = codes.get(source.below(codes.len() + 1)).cloned();
        let code = code.unwrap_or_default();
        let mut bytes = [0; MAX_MESSAGE];
        let transaction = source.below(4) as u32;
        let len = if source.below(8) == 0 {
            let raw = source.bytes(MAX_MESSAGE);
            bytes[..raw.len()].copy_from_slice(raw);
            raw.len()
        } else {
            let asked = request(&mut source, &code);
            let written = asked.encode(transaction, 0, &mut bytes, &mut []);
            written.map_or(0, |(len, _)| len)
        };
        let Ok((header, body)) = Header::decode(&bytes[..len]) else {
            continue;
        };
        let open = desk.sessions().len();
        let at = source.below(open + 1);
        let session = desk
            .sessions()
            .get(at)
            .map(|s| (s.channel, s.name.clone(), s.wire));
        let mut is_right = false;
        let is_shell = session.is_none();
        let sent = match session {
            Some((channel, name, mut wire)) => {
                let sent = answer_message(&&machine, &mut wire, (&header, body), |request| {
                    desk.handle_session(&name, request, (Suite::AesXts, [5; 32]), &mut draw)
                });
                desk.agree(channel, wire);
                sent
            }
            None => answer_message(&&machine, &mut shell, (&header, body), |request| {
                let owns = |proof: &str| (proof == OWNER).then_some(()).ok_or("wrong password");
                let answer = desk.handle(request, &[3; 32], &mut draw, owns);
                is_right = matches!(answer, Ok(Answer::Claimed(..) | Answer::Session(_)));
                answer.inspect(|answer| keep(answer, &mut told))
            }),
        };
        codes.append(&mut told);
        assert!(desk.sessions().len() <= open + usize::from(is_right));
        let answers = machine.sent.take();
        assert!(answers.len() <= usize::from(header.transaction != 0));
        assert!(
            answers
                .iter()
                .all(|answer| answer.transaction == header.transaction)
        );
        assert!(sent.is_ok() || machine.now.get() % 7 == 6);
        let kept: BTreeSet<u64> = desk.sessions().iter().map(|s| s.channel).collect();
        assert_eq!(*machine.held.borrow(), kept);
        if is_shell
            && source.below(4) == 0
            && let Some(first) = kept.first()
        {
            desk.end_session(*first);
        }
    }
});
