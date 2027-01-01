//! Any message of the shell to the users service, about accounts or on the
//! session of one, answered by the code the service runs over files in memory.
//! Nothing may panic, a request gets one answer at most and none when it asks
//! for none, only a right password or code opens a session or changes one, an
//! item reads as it was written, and every channel made is given, kept with
//! its session or closed once.
#![no_main]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use adkos_crypto::Cost;
use adkos_protocols::account::{
    ClaimRequest, CreateRequest, EraseRequest, GetRequest, KeepRequest, MAX_LISTED,
    PasswordRequest, RecoverRequest, RemoveRequest, RenewRecoveryRequest, Request, SetRequest,
    State, UnlockRequest, WriteRequest,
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
const NAMES: &[&str] = &["ana", "eva", "../ana", ""];
const ITEMS: &[&str] = &["note", "mail", "../note"];
const SECRETS: &[&str] = &["opal7hinge", "tern4gravel", "short", ""];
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
        assert!(matches!(entries.get(parent), Some(None)), "no directory");
        entries.insert(path.into(), Some(data.into()));
        Ok(())
    }
}

impl Homes for Shelf {
    fn directory(&self, path: &str) -> Result<(), Failure> {
        assert!(!path.contains(".."), "a path leaves the accounts");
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

    fn homes(&self) -> Result<Vec<String>, Failure> {
        let entries = self.entries.borrow();
        let directories = entries.iter().filter(|(_, data)| data.is_none());
        let homes = directories.filter_map(|(path, _)| path.strip_prefix(ROOT)?.strip_prefix('/'));
        Ok(homes.map(String::from).collect())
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
    fn limit(&self, _: u64, _: usize) {}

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

/// One of `all`, of which the first is as likely as all the others.
fn often<'a>(source: &mut Source<'_>, all: &[&'a str]) -> &'a str {
    let at = source.below(2 * all.len());
    all.get(at).unwrap_or(&all[0])
}

/// What the shell may ask about accounts, more often about the few names and
/// secrets in use; `code` is one that the service gave.
fn request<'s: 'a, 'a>(source: &mut Source<'s>, code: &'a str) -> Request<'a> {
    let name = Text(often(source, NAMES));
    let secret = Text(often(source, SECRETS));
    let new = Text(often(source, SECRETS));
    let code = Text(code);
    match source.below(10) {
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
        8 => Request::RenewRecovery(
            RenewRecoveryRequest::default()
                .with_name(name)
                .with_password(secret),
        ),
        _ => Request::arbitrary(source, 0),
    }
}

/// What the shell may ask on the session of an account.
fn session_request<'a>(source: &mut Source<'a>) -> Request<'a> {
    let item = Text(often(source, ITEMS));
    match source.below(8) {
        0 | 1 => Request::Set(
            SetRequest::default()
                .with_item(item)
                .with_text(Text(source.text(4096))),
        ),
        2 => Request::Keep(
            KeepRequest::default()
                .with_item(item)
                .with_text(Text(source.text(64))),
        ),
        3 | 4 => Request::Write(
            WriteRequest::default()
                .with_item(item)
                .with_offset(source.below(50) as u64)
                .with_text(Text(source.text(4096))),
        ),
        5 => Request::Get(GetRequest::default().with_item(item)),
        6 => Request::Erase(EraseRequest::default().with_item(item)),
        _ => Request::arbitrary(source, 0),
    }
}

/// An account as the shell knows it from what it asked and was answered.
#[derive(Default)]
struct Account {
    /// None before the first unlock.
    password: Option<String>,
    /// What proves the first unlock, and later the recovery code.
    code: String,
    items: BTreeMap<String, Vec<u8>>,
}

type Accounts = BTreeMap<String, Account>;

/// Checks that `answer` to a request about accounts was right to be given,
/// and keeps what it changed.
fn know(accounts: &mut Accounts, request: &Request<'_>, answer: &Answer) {
    match (request, answer) {
        (Request::Create(create), Answer::Pending(code)) => {
            assert_eq!(create.proof.0, OWNER);
            let account = Account {
                code: code.expose().clone(),
                ..Account::default()
            };
            accounts.insert(create.name.0.into(), account);
        }
        (Request::Claim(claim), Answer::Claimed(code, _)) => {
            let account = accounts.get_mut(claim.name.0).expect("it was made");
            assert_eq!((&account.password, &*account.code), (&None, claim.code.0));
            account.password = Some(claim.password.0.into());
            account.code = code.expose().clone();
        }
        (Request::Unlock(unlock), Answer::Session(_)) => {
            let account = &accounts[unlock.name.0];
            assert_eq!(account.password.as_deref(), Some(unlock.password.0));
        }
        (Request::Password(change), Answer::Done) => {
            let account = accounts.get_mut(change.name.0).expect("it was made");
            assert_eq!(account.password.as_deref(), Some(change.old.0));
            account.password = Some(change.new.0.into());
        }
        (Request::RenewRecovery(renew), Answer::Renewed(code)) => {
            let account = accounts.get_mut(renew.name.0).expect("it was made");
            assert_eq!(account.password.as_deref(), Some(renew.password.0));
            account.code = code.expose().clone();
        }
        (Request::Recover(recover), Answer::Session(_)) => {
            let account = accounts.get_mut(recover.name.0).expect("it was made");
            assert!(account.password.is_some());
            assert_eq!(account.code, recover.code.0);
            account.password = Some(recover.new.0.into());
        }
        (Request::Remove(remove), Answer::Done) => {
            let account = accounts.remove(remove.name.0).expect("it was made");
            let proof = remove.proof.0;
            assert!(proof == OWNER || account.password.as_deref() == Some(proof));
        }
        _ => panic!("{request:?} got the answer to something else"),
    }
}

/// Checks that the list of the accounts after `after` holds them all, each
/// waiting for what it does; `open` are the names with a session.
fn know_list(accounts: &Accounts, after: &str, open: &BTreeSet<String>, answer: &Answer) {
    let state = |name: &String, account: &Account| match account.password {
        _ if open.contains(name) => State::Unlocked,
        Some(_) => State::Locked,
        None => State::FirstUnlock,
    };
    let expected: Vec<(String, State)> = accounts
        .iter()
        .filter(|(name, _)| name.as_str() > after)
        .map(|(name, account)| (name.clone(), state(name, account)))
        .collect();
    let Answer::Accounts(listed, more) = answer else {
        panic!("a list got the answer to something else");
    };
    let shown = expected.len().min(MAX_LISTED);
    assert_eq!(
        (&listed[..], *more),
        (&expected[..shown], shown < expected.len())
    );
}

/// Checks `answer` to a request on the session of the account that has
/// `items`, and keeps what it changed.
fn know_item(
    items: &mut BTreeMap<String, Vec<u8>>,
    request: &Request<'_>,
    answer: &Result<Answer, Failure>,
) {
    match (request, answer) {
        (Request::Set(set), Ok(Answer::Sealed(_))) => {
            items.insert(set.item.0.into(), set.text.0.into());
        }
        (Request::Keep(keep), Ok(Answer::Sealed(_))) => {
            items.insert(keep.item.0.into(), keep.text.0.into());
        }
        (Request::Write(write), Ok(Answer::Sealed(_))) => {
            let (at, text) = (write.offset as usize, write.text.0.bytes());
            let item = items.get_mut(write.item.0).expect("it was made");
            let end = item.len().min(at + text.len());
            item.splice(at..end, text);
        }
        (Request::Get(get), Ok(Answer::Data(data))) => {
            assert_eq!(items.get(get.item.0), Some(data.expose()));
        }
        (Request::Get(get), Err(_)) => assert!(!items.contains_key(get.item.0)),
        (Request::Erase(erase), Ok(Answer::Done)) => {
            items.remove(erase.item.0).expect("it was made");
        }
        (_, Err(_)) => {}
        _ => panic!("{request:?} got the answer to something else"),
    }
}

/// The code to try, more often the last that the service gave.
fn code(source: &mut Source<'_>, accounts: &Accounts, old: &BTreeSet<String>) -> String {
    let now: Vec<&String> = accounts.values().map(|account| &account.code).collect();
    let codes = if source.below(4) == 0 {
        old.iter().collect()
    } else {
        now
    };
    let at = source.below(codes.len());
    codes
        .get(at)
        .map_or_else(String::new, |code| (*code).clone())
}

/// Writes the next message in `bytes`, well formed or not, and tells its
/// length.
fn message(
    source: &mut Source<'_>,
    code: &str,
    is_session: bool,
    bytes: &mut [u8; MAX_MESSAGE],
) -> usize {
    let transaction = source.below(4) as u32;
    let asked = match source.below(16) {
        0 => {
            let raw = source.bytes(MAX_MESSAGE);
            bytes[..raw.len()].copy_from_slice(raw);
            return raw.len();
        }
        1 => Request::arbitrary(source, 0),
        _ if is_session => session_request(source),
        _ => request(source, code),
    };
    let written = asked.encode(transaction, 0, bytes, &mut []);
    written.map_or(0, |(len, _)| len)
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
    let (mut accounts, mut codes) = (Accounts::new(), BTreeSet::new());
    while !source.is_empty() {
        machine
            .now
            .set(machine.now.get() + source.below(100_000) as u64);
        let open = desk.sessions().len();
        let at = source.below(open + 1);
        let session = desk
            .sessions()
            .get(at)
            .map(|s| (s.channel, s.name.clone(), s.wire));
        let is_shell = session.is_none();
        let code = code(&mut source, &accounts, &codes);
        let mut bytes = [0; MAX_MESSAGE];
        let len = message(&mut source, &code, !is_shell, &mut bytes);
        let Ok((header, body)) = Header::decode(&bytes[..len]) else {
            continue;
        };
        let mut is_right = false;
        let sent = match session {
            Some((channel, name, mut wire)) => {
                let sent = answer_message(&&machine, &mut wire, (&header, body), |request| {
                    let volume = (Suite::AesXts, [5; 32]);
                    let answer = desk.handle_session(&name, request, volume, &mut draw);
                    let account = accounts.get_mut(&name).expect("it has a session");
                    know_item(&mut account.items, request, &answer);
                    answer
                });
                desk.agree(channel, wire);
                sent
            }
            None => answer_message(&&machine, &mut shell, (&header, body), |request| {
                if let Request::List(list) = request {
                    let answer = desk.list(list.after.0)?;
                    let open = desk.sessions().iter().map(|s| s.name.clone()).collect();
                    know_list(&accounts, list.after.0, &open, &answer);
                    return Ok(answer);
                }
                let owns = |proof: &str| (proof == OWNER).then_some(()).ok_or("wrong password");
                let answer = desk.handle(request, &[3; 32], &mut draw, owns);
                is_right = matches!(answer, Ok(Answer::Claimed(..) | Answer::Session(_)));
                if let Ok(answer) = &answer {
                    know(&mut accounts, request, answer);
                    codes.extend(accounts.values().map(|account| account.code.clone()));
                }
                answer
            }),
        };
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
