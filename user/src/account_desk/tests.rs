use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::{format, vec};
use core::cell::{Cell, RefCell};

use adkos_vault::account::{DEVICE_PHRASE, MISTYPED, Store};
use adkos_vault::attempts::delay;
use adkos_vault::home::memory;
use adkos_vault::keyring::MAX_UNLOCKED;
use adkos_vault::phrase::{self, Kind};
use adkos_wire::Text;

use super::*;
use crate::account::{
    ClaimRequest, CreateRequest, DiskRequest, EraseRequest, GetRequest, KeepRequest, ListRequest,
    PasswordRequest, RecoverRequest, RemoveRequest, RenewRecoveryRequest, SetRequest,
    UnlockRequest, WriteRequest,
};

const CHEAP: Cost = Cost {
    memory_kib: 8,
    passes: 1,
    lanes: 1,
};
const MACHINE: [u8; 32] = [3; 32];
const VOLUME: (Suite, [u8; 32]) = (Suite::AesXts, [5; 32]);
const HOME: &str = "/users/ana/home";
const ROOT_PASSWORD: &str = "the owner's";
const PASSWORD: &str = "opal7hinge";
const NEW: &str = "tern4gravel";
const BOOT: u64 = 1_000_000;

/// Files and directories in memory, the latter without content.
#[derive(Default)]
struct Shelf {
    entries: RefCell<BTreeMap<String, Option<Vec<u8>>>>,
    reads_fail: Cell<bool>,
    items: memory::Shelf,
}

impl Store for Shelf {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        if self.reads_fail.get() {
            return Err("storage device");
        }
        let entries = self.entries.borrow();
        entries.get(path).cloned().flatten().ok_or("not found")
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        let (parent, _) = path.rsplit_once('/').unwrap();
        let mut entries = self.entries.borrow_mut();
        assert_eq!(entries.get(parent), Some(&None), "{parent} is a directory");
        entries.insert(path.to_string(), Some(Vec::from(data)));
        Ok(())
    }
}

impl Homes for Shelf {
    fn directory(&self, path: &str) -> Result<(), Failure> {
        self.entries.borrow_mut().insert(path.to_string(), None);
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
        let directories = entries.iter().filter(|(_, held)| held.is_none());
        let names = directories.filter_map(|(path, _)| path.strip_prefix("/users/"));
        Ok(names.rev().map(String::from).collect())
    }
}

/// A kernel that numbers channels, on a clock that stands still unless it is
/// moved.
struct Fake {
    now: Cell<u64>,
    next: Cell<u64>,
    /// No channel is left.
    full: Cell<bool>,
    released: RefCell<Vec<u64>>,
    limits: RefCell<Vec<(u64, usize)>>,
    said: RefCell<Vec<String>>,
}

impl System for &Fake {
    fn clock(&self) -> u64 {
        self.now.get()
    }

    fn channel(&self) -> Option<(u64, u64)> {
        let near = self.next.get();
        self.next.set(near.checked_add(2).unwrap());
        (!self.full.get()).then(|| (near, near.checked_add(1).unwrap()))
    }

    fn limit(&self, channel: u64, most: usize) {
        self.limits.borrow_mut().push((channel, most));
    }

    fn release(&self, handle: u64) {
        self.released.borrow_mut().push(handle);
    }

    fn say(&self, line: fmt::Arguments<'_>) {
        self.said.borrow_mut().push(line.to_string());
    }
}

const fn fake() -> Fake {
    Fake {
        now: Cell::new(BOOT),
        next: Cell::new(10),
        full: Cell::new(false),
        released: RefCell::new(Vec::new()),
        limits: RefCell::new(Vec::new()),
        said: RefCell::new(Vec::new()),
    }
}

/// A desk with no accounts, and a counter its random bytes come from.
struct Office<'s> {
    desk: Desk<Shelf, &'s Fake>,
    drawn: u8,
    /// How often the owner's secret was asked for.
    owner_asked: usize,
}

impl<'s> Office<'s> {
    fn open(system: &'s Fake) -> Self {
        let desk = Desk::new(Shelf::default(), system, CHEAP);
        desk.files.directory(records::ROOT).unwrap();
        Self {
            desk,
            drawn: 0,
            owner_asked: 0,
        }
    }

    fn ask(&mut self, request: &Request<'_>) -> Result<Answer, Failure> {
        self.ask_with(request, &MACHINE)
    }

    fn ask_with(&mut self, request: &Request<'_>, machine: &[u8]) -> Result<Answer, Failure> {
        let (drawn, asked) = (&mut self.drawn, &mut self.owner_asked);
        self.desk
            .handle(request, machine, &mut |bytes| draw(drawn, bytes), |typed| {
                *asked = asked.checked_add(1).unwrap();
                (typed == ROOT_PASSWORD)
                    .then_some(())
                    .ok_or("wrong password")
            })
    }

    fn on_item(&mut self, name: &str, request: &Request<'_>) -> Result<Answer, Failure> {
        let drawn = &mut self.drawn;
        self.desk
            .handle_session(name, request, VOLUME, &mut |bytes| draw(drawn, bytes))
    }

    /// Account `name` created and claimed with `password`; answers its
    /// recovery code and session.
    fn with(&mut self, name: &str, password: &str) -> (String, u64) {
        let code = pending(self.ask(&create(name, ROOT_PASSWORD)));
        match self.ask(&claim(name, &code, password)) {
            Ok(Answer::Claimed(recovery, session)) => (recovery.expose().clone(), session),
            _ => panic!("{name} was not claimed"),
        }
    }

    fn unlock(&mut self, name: &str, password: &str) -> Result<u64, Failure> {
        session(self.ask(&unlock(name, password)))
    }

    fn get(&mut self, name: &str, item: &str) -> Result<Vec<u8>, Failure> {
        let get = Request::Get(GetRequest::default().with_item(Text(item)));
        match self.on_item(name, &get)? {
            Answer::Data(data) => Ok(data.expose().clone()),
            _ => panic!("no data"),
        }
    }

    fn channels(&self) -> Vec<u64> {
        self.desk.sessions().iter().map(|s| s.channel).collect()
    }
}

/// Bytes that differ from every byte drawn before, until there are none left.
fn draw(drawn: &mut u8, bytes: &mut [u8]) -> Result<(), Failure> {
    *drawn = drawn.checked_add(1).ok_or("entropy")?;
    bytes.fill(*drawn);
    Ok(())
}

fn create<'a>(name: &'a str, proof: &'a str) -> Request<'a> {
    Request::Create(
        CreateRequest::default()
            .with_name(Text(name))
            .with_proof(Text(proof)),
    )
}

fn claim<'a>(name: &'a str, code: &'a str, password: &'a str) -> Request<'a> {
    Request::Claim(
        ClaimRequest::default()
            .with_name(Text(name))
            .with_code(Text(code))
            .with_password(Text(password)),
    )
}

fn unlock<'a>(name: &'a str, password: &'a str) -> Request<'a> {
    Request::Unlock(
        UnlockRequest::default()
            .with_name(Text(name))
            .with_password(Text(password)),
    )
}

fn password<'a>(name: &'a str, old: &'a str, new: &'a str) -> Request<'a> {
    Request::Password(
        PasswordRequest::default()
            .with_name(Text(name))
            .with_old(Text(old))
            .with_new(Text(new)),
    )
}

fn recover<'a>(name: &'a str, code: &'a str, new: &'a str) -> Request<'a> {
    Request::Recover(
        RecoverRequest::default()
            .with_name(Text(name))
            .with_code(Text(code))
            .with_new(Text(new)),
    )
}

fn remove<'a>(name: &'a str, proof: &'a str) -> Request<'a> {
    Request::Remove(
        RemoveRequest::default()
            .with_name(Text(name))
            .with_proof(Text(proof)),
    )
}

fn set<'a>(item: &'a str, text: &'a str) -> Request<'a> {
    Request::Set(
        SetRequest::default()
            .with_item(Text(item))
            .with_text(Text(text)),
    )
}

fn keep<'a>(item: &'a str, text: &'a str) -> Request<'a> {
    Request::Keep(
        KeepRequest::default()
            .with_item(Text(item))
            .with_text(Text(text)),
    )
}

fn pending(answer: Result<Answer, Failure>) -> String {
    match answer {
        Ok(Answer::Pending(code)) => code.expose().clone(),
        Err(failure) => panic!("{failure}"),
        Ok(_) => panic!("another answer"),
    }
}

fn session(answer: Result<Answer, Failure>) -> Result<u64, Failure> {
    match answer? {
        Answer::Session(session) => Ok(session),
        _ => panic!("another answer"),
    }
}

/// Why a request was refused.
fn refused(answer: Result<Answer, Failure>) -> Failure {
    answer.err().expect("it was refused")
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_account_is_created_by_the_owner_and_claimed_once() {
    let system = fake();
    let mut office = Office::open(&system);
    assert_eq!(
        refused(office.ask(&create("ana", "guess"))),
        "wrong password"
    );
    let code = pending(office.ask(&create("ana", ROOT_PASSWORD)));
    assert_eq!(
        *system.said.borrow(),
        [
            "users create ana refused reason=wrong password",
            "users create ana proof accepted"
        ]
    );
    assert_eq!(refused(office.ask(&create("ana", ROOT_PASSWORD))), "exists");

    assert_eq!(office.unlock("ana", "guess"), Err("wrong password"));
    assert_eq!(office.unlock("ana", &code), Err("first unlock"));
    for weak in ["", "short7", "Password1"] {
        let claimed = office.ask(&claim("ana", &code, weak));
        assert_eq!(refused(claimed), "weak password");
    }
    assert_eq!(
        refused(office.ask(&claim("ana", "no", PASSWORD))),
        "wrong password"
    );
    assert!(office.channels().is_empty());

    let Ok(Answer::Claimed(_, session)) = office.ask(&claim("ana", &code, PASSWORD)) else {
        panic!("not claimed");
    };
    assert_eq!(*system.released.borrow(), [10, 11]);
    assert_eq!((office.channels(), session), (vec![12], 13));
    assert_eq!(*system.limits.borrow(), [(12, 1)]);
    assert_eq!(refused(office.ask(&claim("ana", &code, NEW))), "exists");
    assert_eq!(office.unlock("ana", PASSWORD), Ok(17));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn unlocking_again_ends_the_session_before() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    office.with("bob", PASSWORD);
    assert_eq!(office.channels(), [10, 12]);
    assert_eq!(office.unlock("ana", PASSWORD), Ok(15));
    assert_eq!(office.channels(), [12, 14]);
    assert_eq!(*system.released.borrow(), [10]);
    assert_eq!(office.unlock("ana", "guess"), Err("wrong password"));
    assert_eq!(office.unlock("eve", PASSWORD), Err("not found"));
    assert_eq!(office.channels(), [12, 14]);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_session_that_ends_locks_its_account_and_no_other() {
    let system = fake();
    let mut office = Office::open(&system);
    for name in ["ana", "bob"] {
        office.with(name, PASSWORD);
        office.on_item(name, &set("note", name)).ok().unwrap();
        office.on_item(name, &keep("late", name)).ok().unwrap();
    }
    office.desk.end_session(99);
    assert_eq!(office.channels(), [10, 12]);
    office.desk.end_session(10);
    assert_eq!(office.channels(), [12]);
    assert_eq!(*system.released.borrow(), [10]);
    assert_eq!(office.get("ana", "note"), Err("locked"));
    assert_eq!(office.get("ana", "late").as_deref(), Ok(&b"ana"[..]));
    assert_eq!(office.get("bob", "note").as_deref(), Ok(&b"bob"[..]));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_session_without_a_channel_leaves_the_account_locked() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    office.on_item("ana", &set("note", "x")).ok().unwrap();
    system.full.set(true);
    assert_eq!(office.unlock("ana", PASSWORD), Err("no memory"));
    assert!(office.channels().is_empty());
    assert_eq!(office.get("ana", "note"), Err("locked"));
}

#[test]
fn a_claim_without_a_channel_can_be_made_again() {
    let system = fake();
    let mut office = Office::open(&system);
    let code = pending(office.ask(&create("ana", ROOT_PASSWORD)));
    system.full.set(true);
    assert_eq!(
        refused(office.ask(&claim("ana", &code, PASSWORD))),
        "no memory"
    );
    system.full.set(false);
    assert!(office.ask(&claim("ana", &code, PASSWORD)).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_account_too_many_is_refused_before_its_records_change() {
    let system = fake();
    let mut office = Office::open(&system);
    for number in 0..MAX_UNLOCKED {
        office.with(&format!("user{number}"), PASSWORD);
    }
    let full = "too many unlocked";
    let code = pending(office.ask(&create("ana", ROOT_PASSWORD)));
    assert_eq!(refused(office.ask(&claim("ana", &code, PASSWORD))), full);
    assert_eq!(office.unlock("ana", &code), Err("first unlock"));
    // Both ends of the channel its session would have had.
    assert_eq!(system.released.borrow().len(), 2);

    office.ask(&remove("user0", PASSWORD)).ok().unwrap();
    assert!(office.ask(&claim("ana", &code, PASSWORD)).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_account_too_many_is_not_recovered() {
    let system = fake();
    let mut office = Office::open(&system);
    let (recovery, _) = office.with("ana", PASSWORD);
    // A new start of the service, which keeps no key.
    let files = core::mem::take(&mut office.desk.files);
    office.desk = Desk::new(files, &system, CHEAP);
    for number in 0..MAX_UNLOCKED {
        office.with(&format!("user{number}"), PASSWORD);
    }
    let recovered = office.ask(&recover("ana", &recovery, NEW));
    assert_eq!(refused(recovered), "too many unlocked");
    office.ask(&remove("user0", PASSWORD)).ok().unwrap();
    assert!(office.unlock("ana", PASSWORD).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "asks for 4 TiB, which Miri does not refuse")]
fn a_secret_not_tried_for_want_of_memory_is_no_attempt() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    office.owner_asked = 0;
    system.said.borrow_mut().clear();
    office.desk.cost.memory_kib = u32::MAX;
    assert_eq!(office.unlock("ana", PASSWORD), Err("no memory"));
    let line = "users had no memory to check the secret; it counts as no attempt, try again";
    assert_eq!(*system.said.borrow(), [line]);
    assert_eq!(refused(office.ask(&remove("ana", "guess"))), "no memory");
    assert_eq!(office.owner_asked, 0);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn each_session_keeps_the_level_agreed_on_it() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    office.with("bob", PASSWORD);
    let mut agreed = Session::default();
    agreed.speak(account::speaks::<0>()).unwrap();
    office.desk.agree(12, agreed);
    let levels: Vec<_> = office.desk.sessions().iter().map(|s| s.wire).collect();
    assert_eq!(levels, [Session::default(), agreed]);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_password_changes_only_with_the_old_one() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    let wrong = office.ask(&password("ana", "guess", NEW));
    assert_eq!(refused(wrong), "wrong password");
    assert_eq!(
        refused(office.ask(&password("ana", PASSWORD, "Password1"))),
        "weak password"
    );
    assert!(matches!(
        office.ask(&password("ana", PASSWORD, NEW)),
        Ok(Answer::Done)
    ));
    assert_eq!(office.unlock("ana", PASSWORD), Err("wrong password"));
    assert!(office.unlock("ana", NEW).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_recovery_code_gives_the_account_back_until_it_is_renewed() {
    let system = fake();
    let mut office = Office::open(&system);
    let (first, _) = office.with("ana", PASSWORD);
    office.on_item("ana", &set("note", "kept")).ok().unwrap();
    assert_eq!(
        refused(office.ask(&recover("ana", &first, "Password1"))),
        "weak password"
    );

    let renew = |typed| {
        Request::RenewRecovery(
            RenewRecoveryRequest::default()
                .with_name(Text("ana"))
                .with_password(Text(typed)),
        )
    };
    assert_eq!(refused(office.ask(&renew("guess"))), "wrong password");
    let Ok(Answer::Renewed(second)) = office.ask(&renew(PASSWORD)) else {
        panic!("not renewed");
    };
    let old = office.ask(&recover("ana", &first, NEW));
    assert_eq!(refused(old), "wrong password");

    let elsewhere = office.ask_with(&unlock("ana", PASSWORD), &[4; 32]);
    assert_eq!(refused(elsewhere), "tpm changed");
    let recovered = office.ask_with(&recover("ana", second.expose(), NEW), &[4; 32]);
    assert!(session(recovered).is_ok());
    assert_eq!(office.get("ana", "note").as_deref(), Ok(&b"kept"[..]));
    let again = office.ask_with(&unlock("ana", NEW), &[4; 32]);
    assert!(session(again).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn words_recover_an_account_again_when_typed_in_another_way() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    let own = Owner {
        name: "ana",
        password: PASSWORD,
        machine: &MACHINE,
    };
    let key = office.desk.check(own, Record::Key).ok().unwrap();
    let words = phrase::write(&[5; 32], Kind::User).expose().clone();
    let files = &office.desk.files;
    records::set_recovery_words(files, "ana", &[5; 32], key.expose(), &[9; 32], CHEAP).unwrap();
    let short: Vec<_> = words
        .split(' ')
        .map(|word| word.get(..4).unwrap_or(word))
        .collect();
    let device = phrase::write(&[5; 32], Kind::Device).expose().clone();
    for (typed, why) in [("code", MISTYPED), (&device, DEVICE_PHRASE)] {
        assert_eq!(refused(office.ask(&recover("ana", typed, NEW))), why);
    }
    for typed in [short.join(" "), words.to_uppercase(), words] {
        let recovered = office.ask(&recover("ana", &typed, NEW));
        assert!(session(recovered).is_ok());
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_account_is_removed_by_itself_or_by_the_owner() {
    let system = fake();
    let mut office = Office::open(&system);
    for (proof, asked) in [(PASSWORD, 0), (ROOT_PASSWORD, 1)] {
        office.with("ana", PASSWORD);
        office.on_item("ana", &keep("late", "x")).ok().unwrap();
        office.owner_asked = 0;
        assert_eq!(
            refused(office.ask(&remove("ana", "guess"))),
            "wrong password"
        );
        assert_eq!(office.owner_asked, 1);
        assert_eq!(office.channels().len(), 1);

        office.owner_asked = 0;
        assert!(matches!(
            office.ask(&remove("ana", proof)),
            Ok(Answer::Done)
        ));
        assert_eq!(office.owner_asked, asked);
        assert!(office.channels().is_empty());
        assert_eq!(office.get("ana", "late"), Err("not found"));
        assert_eq!(refused(office.ask(&remove("ana", proof))), "not found");
        let entries = office.desk.files.entries.borrow();
        assert_eq!(entries.keys().collect::<Vec<_>>(), ["/users"]);
        assert!(office.desk.files.items.directories().is_empty());
    }
    let said = system.said.borrow();
    assert!(said.contains(&"users remove ana refused reason=wrong password".to_string()));
    assert_eq!(said.last().unwrap(), "users remove ana proof accepted");
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn removing_an_account_forgets_the_keys_it_kept() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    office.on_item("ana", &keep("late", "x")).ok().unwrap();
    let kept = office.desk.files.items.clone();
    office.ask(&remove("ana", PASSWORD)).ok().unwrap();
    office.desk.files.items = kept;
    assert_eq!(office.get("ana", "late"), Err("locked"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn the_owner_removes_an_account_whose_attempts_wait() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    while office.unlock("ana", "guess") == Err("wrong password") {}
    assert_eq!(
        office.unlock("ana", PASSWORD),
        Err("too many attempts, wait")
    );
    let owned = office.ask(&remove("ana", ROOT_PASSWORD));
    assert!(matches!(owned, Ok(Answer::Done)));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn attempts_wait_by_the_systems_clock() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    let mut wrong = 0;
    while office.unlock("ana", "guess") == Err("wrong password") {
        wrong += 1;
    }
    let ready = BOOT.checked_add(delay(wrong)).unwrap();
    system.now.set(ready.checked_sub(1).unwrap());
    assert_eq!(
        office.unlock("ana", PASSWORD),
        Err("too many attempts, wait")
    );
    system.now.set(ready);
    assert!(office.unlock("ana", PASSWORD).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_session_reads_and_changes_its_items() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    let Ok(Answer::Sealed(size)) = office.on_item("ana", &set("note", "words")) else {
        panic!("not stored");
    };
    assert_eq!(size, 53, "a nonce, a tag and the text");
    assert_eq!(office.desk.files.items.directories(), [HOME]);
    let write = |offset| {
        Request::Write(
            WriteRequest::default()
                .with_item(Text("note"))
                .with_offset(offset)
                .with_text(Text("ks!")),
        )
    };
    office.on_item("ana", &write(3)).ok().unwrap();
    assert_eq!(office.get("ana", "note").as_deref(), Ok(&b"works!"[..]));
    for offset in [7, u64::MAX] {
        assert_eq!(
            refused(office.on_item("ana", &write(offset))),
            "past the end"
        );
    }

    let erase = Request::Erase(EraseRequest::default().with_item(Text("note")));
    assert!(matches!(office.on_item("ana", &erase), Ok(Answer::Done)));
    assert_eq!(refused(office.on_item("ana", &erase)), "not found");
    assert_eq!(office.get("ana", "note"), Err("not found"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn nothing_is_stored_without_fresh_randomness() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    office.drawn = u8::MAX;
    assert_eq!(refused(office.on_item("ana", &set("note", "x"))), "entropy");
    assert_eq!(office.get("ana", "note"), Err("not found"));
    assert_eq!(
        refused(office.ask(&create("bob", ROOT_PASSWORD))),
        "entropy"
    );
    assert_eq!(office.unlock("bob", ""), Err("not found"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_item_is_erased_only_while_its_account_is_unlocked() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    office.on_item("ana", &set("note", "words")).ok().unwrap();
    office.desk.end_session(10);
    let erase = Request::Erase(EraseRequest::default().with_item(Text("note")));
    assert_eq!(refused(office.on_item("ana", &erase)), "locked");
    office.unlock("ana", PASSWORD).unwrap();
    assert_eq!(office.get("ana", "note").as_deref(), Ok(&b"words"[..]));
}

#[test]
fn a_name_that_could_leave_its_home_is_refused() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    for name in ["", "../ana", "a/b"] {
        for request in [
            create(name, ROOT_PASSWORD),
            unlock(name, PASSWORD),
            remove(name, ROOT_PASSWORD),
        ] {
            assert_eq!(refused(office.ask(&request)), "bad name");
        }
        let erase = Request::Erase(EraseRequest::default().with_item(Text(name)));
        assert_eq!(refused(office.on_item("ana", &erase)), "bad name");
        assert_eq!(office.get("ana", name), Err("bad name"));
    }
    assert_eq!(office.owner_asked, 1);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn each_channel_serves_only_its_own_requests() {
    let system = fake();
    let mut office = Office::open(&system);
    office.with("ana", PASSWORD);
    let disk = Request::Disk(DiskRequest::default());
    assert_eq!(
        refused(office.on_item("ana", &unlock("ana", PASSWORD))),
        "bad request"
    );
    assert_eq!(refused(office.on_item("ana", &disk)), "bad request");
    assert_eq!(refused(office.ask(&set("note", "x"))), "bad name");
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_account_never_unlocked_is_not_claimed_on_a_volume_only_read() {
    let system = fake();
    let mut office = Office::open(&system);
    let code = pending(office.ask(&create("ana", ROOT_PASSWORD)));
    office.desk.only_read();
    assert_eq!(office.unlock("ana", "guess"), Err("wrong password"));
    assert_eq!(office.unlock("ana", &code), Err(ONLY_READ));
    assert_eq!(
        refused(office.ask(&claim("ana", &code, PASSWORD))),
        ONLY_READ
    );
}

/// The machine secret is another one, as after the disk is sealed again.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_recovery_key_opens_an_account_of_a_volume_only_read_and_changes_nothing() {
    let system = fake();
    let mut office = Office::open(&system);
    let (recovery, _) = office.with("ana", PASSWORD);
    office.on_item("ana", &set("note", "kept")).ok().unwrap();
    let machine = [4; 32];
    for _ in 0..4 {
        let empty = office.ask_with(&recover("ana", "guess", ""), &machine);
        assert_eq!(
            refused(empty),
            "weak password",
            "not tried: it takes writes"
        );
    }
    assert!(office.unlock("ana", PASSWORD).is_ok(), "nor counted");

    let files = core::mem::take(&mut office.desk.files);
    office.desk = Desk::new(files, &system, CHEAP);
    office.desk.only_read();
    let by_password = office.ask_with(&unlock("ana", PASSWORD), &machine);
    assert_eq!(refused(by_password), "tpm changed");
    let changes = office.ask_with(&recover("ana", &recovery, NEW), &machine);
    assert_eq!(refused(changes), ONLY_READ);
    let recovered = office.ask_with(&recover("ana", &recovery, ""), &machine);
    assert!(session(recovered).is_ok());
    assert_eq!(office.get("ana", "note").unwrap(), b"kept");
    let set = office.on_item("ana", &set("note", "lost"));
    assert_eq!(refused(set), ONLY_READ);
    assert!(!office.desk.take_revoked());

    for _ in 0..3 {
        let wrong = office.ask_with(&recover("ana", "guess", ""), &machine);
        assert_eq!(refused(wrong), "wrong password");
    }
    let waits = office.ask_with(&recover("ana", &recovery, ""), &machine);
    assert_eq!(refused(waits), records::WAIT);

    let files = core::mem::take(&mut office.desk.files);
    office.desk = Desk::new(files, &system, CHEAP);
    assert!(office.unlock("ana", PASSWORD).is_ok(), "nothing was bound");
}

/// What `list` answers after `after`: each name with its state, and whether
/// more follow.
fn listed(office: &Office<'_>, after: &str) -> (Vec<(String, State)>, bool) {
    match office.desk.list(after) {
        Ok(Answer::Accounts(accounts, more)) => (accounts, more),
        _ => panic!("no list"),
    }
}

#[test]
fn the_accounts_are_listed_by_name_each_with_what_it_waits_for() {
    let system = fake();
    let mut office = Office::open(&system);
    assert_eq!(listed(&office, ""), (Vec::new(), false));
    office.with("eva", PASSWORD);
    let eva = office.channels()[0];
    office.with("bob", PASSWORD);
    office.desk.end_session(eva);
    pending(office.ask(&create("ana", ROOT_PASSWORD)));
    for home in ["cut", "not a name"] {
        let path = format!("{}/{home}", records::ROOT);
        office.desk.files.directory(&path).unwrap();
    }
    let all = [
        ("ana", State::FirstUnlock),
        ("bob", State::Unlocked),
        ("cut", State::Broken),
        ("eva", State::Locked),
    ]
    .map(|(name, state)| (name.to_string(), state));
    assert_eq!(listed(&office, ""), (all.to_vec(), false));
    assert_eq!(listed(&office, "bob"), (all[2..].to_vec(), false));
    assert_eq!(listed(&office, "bz"), (all[2..].to_vec(), false));
    assert_eq!(listed(&office, "eva"), (Vec::new(), false));
    let list = Request::List(ListRequest::default());
    assert_eq!(office.on_item("bob", &list).err(), Some(BAD_REQUEST));
    office.desk.files.reads_fail.set(true);
    let unread = listed(&office, "cut").0;
    assert_eq!(unread, [("eva".to_string(), State::Unread)]);
    office.desk.files.reads_fail.set(false);
    office.desk.only_read();
    assert_eq!(listed(&office, "").0.len(), 4);
}

#[test]
fn an_account_cut_short_is_removed_with_the_owners_proof() {
    let system = fake();
    let mut office = Office::open(&system);
    let home = format!("{}/cut", records::ROOT);
    office.desk.files.directory(&home).unwrap();
    let refused = office.ask(&remove("cut", PASSWORD)).err();
    assert!(refused.is_some());
    assert_eq!(listed(&office, "").0.len(), 1);
    assert!(office.ask(&remove("cut", ROOT_PASSWORD)).is_ok());
    assert_eq!(listed(&office, "").0, []);
    let gone = office.ask(&remove("cut", ROOT_PASSWORD)).err();
    assert_eq!(gone, Some(records::NOT_FOUND));
}

#[test]
fn a_list_longer_than_an_answer_goes_on_after_the_last_name() {
    const PAGES: usize = if cfg!(miri) { 3 } else { 10 };
    let system = fake();
    let office = Office::open(&system);
    let homes = |from, to| {
        for at in from..to {
            let path = format!("{}/u{at:03}", records::ROOT);
            office.desk.files.directory(&path).unwrap();
        }
    };
    homes(0, MAX_LISTED);
    let (page, more) = listed(&office, "");
    assert_eq!((page.len(), more), (MAX_LISTED, false));
    homes(MAX_LISTED, PAGES * MAX_LISTED);
    let (mut after, mut pages, mut seen) = (String::new(), 0, Vec::new());
    loop {
        let (page, more) = listed(&office, &after);
        assert_eq!(page.len(), MAX_LISTED);
        after.clone_from(&page.last().unwrap().0);
        seen.extend(page);
        pages += 1;
        if !more {
            break;
        }
    }
    assert_eq!((pages, seen.len()), (PAGES, PAGES * MAX_LISTED));
    assert!(seen.is_sorted_by(|(one, _), (other, _)| one < other));
}
