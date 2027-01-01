use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use adkos_wire::{Bytes, Handle};

use super::*;
use crate::prompt::Person;

const LEVEL: u32 = accounts::SINCE;

/// Writes an answer over the call, as the service does, or fails.
type Answer = Box<dyn Fn(&mut [u8], &mut [u64]) -> Result<(usize, usize), Fault>>;

fn encoded<'a, T: Wire<'a>>(
    value: &T,
    bytes: &mut [u8],
    handles: &mut [u64],
) -> Result<(usize, usize), Fault> {
    adkos_wire::encode(value, LEVEL, bytes, handles).map_err(|_| Fault::Channel(Error::BadCall))
}

fn answer<T: for<'a> Wire<'a> + 'static>(value: T) -> Answer {
    Box::new(move |bytes, handles| encoded(&value, bytes, handles))
}

fn failed(failure: Failure) -> Answer {
    Box::new(move |_, _| Err(Fault::Failed(failure)))
}

/// A users service that gives `answers` one after the other, and what it was
/// asked.
#[derive(Default)]
struct Scripted {
    answers: RefCell<VecDeque<Answer>>,
    /// Each call: the session it came on, if any, and the request.
    calls: RefCell<Vec<(Option<u64>, String)>>,
    ended: RefCell<Vec<u64>>,
}

impl Users for &Scripted {
    fn call<'b, T: Wire<'b>>(
        &self,
        session: Option<u64>,
        request: &accounts::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, Fault> {
        let asked = (session, format!("{request:?}"));
        self.calls.borrow_mut().push(asked);
        let next = self.answers.borrow_mut().pop_front();
        let mut handles = [0; 1];
        let (bytes, count) = next.expect("no more answers")(reply, &mut handles)?;
        *slot = handles[0];
        let slot: &'b u64 = slot;
        let handles = &core::slice::from_ref(slot)[..count];
        Ok(adkos_wire::decode(&reply[..bytes], handles, LEVEL).unwrap())
    }

    fn end(&self, session: u64) {
        self.ended.borrow_mut().push(session);
    }
}

fn scripted(answers: impl IntoIterator<Item = Answer>) -> Scripted {
    Scripted {
        answers: RefCell::new(answers.into_iter().collect()),
        ..Scripted::default()
    }
}

const ANA: Request<'static> = Request {
    action: Account::Unlock,
    name: "ana",
};

/// What a person who types `typed` at the prompts sees after `request`.
fn run(unlocked: &mut Unlocked<&Scripted>, request: Request<'_>, typed: &[&str]) -> Person {
    let mut person = Person::typing(typed);
    let reply = &mut [0; MAX_MESSAGE];
    unlocked
        .user(&request, Care::default(), reply, &mut person)
        .unwrap();
    assert!(person.is_done(), "a line was not asked for");
    person
}

/// `action` on ana's account or on their item.
fn on_ana(unlocked: &mut Unlocked<&Scripted>, action: Account, typed: &[&str]) -> Person {
    run(unlocked, Request { action, ..ANA }, typed)
}

fn session(handle: u64) -> Answer {
    answer(accounts::UnlockResponse::default().with_session(Handle::new(handle)))
}

/// Ana's account unlocked, with 7 as its session.
fn opened(users: &Scripted) -> Unlocked<&Scripted> {
    users.answers.borrow_mut().push_front(session(7));
    let mut unlocked = Unlocked::new(users);
    let person = on_ana(&mut unlocked, Account::Unlock, &["pass"]);
    assert_eq!(person.seen, "password for ana:\nunlocked ana\n");
    assert_eq!(person.shown, [false]);
    assert_eq!(unlocked.of("ana"), Some(7));
    users.calls.borrow_mut().clear();
    unlocked
}

/// The call `action` on ana makes, with the secrets `old` and `new`.
fn call(session: Option<u64>, action: Account, old: &str, new: &str) -> (Option<u64>, String) {
    let request = Request { action, ..ANA };
    let call = call_for(&request, old, new).unwrap();
    (session, format!("{call:?}"))
}

fn done() -> Answer {
    answer(accounts::PasswordResponse::default())
}

fn got() -> Answer {
    Box::new(|bytes, handles| {
        let got = accounts::GetResponse::default().with_data(Bytes("one\ntwo\u{202e}".as_bytes()));
        encoded(&got, bytes, handles)
    })
}

#[test]
fn each_action_asks_for_its_secrets_and_says_what_was_done() {
    let code = "first unlock code 1234";
    for (action, given, typed, new, seen) in [
        (
            Account::Create,
            Box::new(|bytes: &mut [u8], handles: &mut [u64]| {
                let created = accounts::CreateResponse::default().with_code(Text("1234"));
                encoded(&created, bytes, handles)
            }) as Answer,
            &["disk"][..],
            "",
            format!(
                "to create ana, the disk password or recovery code:\ncreated ana: at their first unlock they type this code, then their own password\n{code}\n"
            ),
        ),
        (
            Account::RenewRecovery,
            Box::new(|bytes: &mut [u8], handles: &mut [u64]| {
                let renewed = accounts::RenewRecoveryResponse::default().with_recovery(Text("key"));
                encoded(&renewed, bytes, handles)
            }) as Answer,
            &["pass"],
            "",
            "to replace the recovery key of ana, their password:\nnew recovery key for ana, the old one no longer works\nrecovery key key\n".into(),
        ),
        (
            Account::Password,
            done(),
            &["old", "fresh", "fresh"],
            "fresh",
            "old password for ana:\nnew password for ana:\ntype it again:\npassword changed for ana\n".into(),
        ),
        (
            Account::Recover,
            session(9),
            &["key", "fresh", "fresh"],
            "fresh",
            "recovery key for ana:\nnew password for ana:\ntype it again:\nrecovered ana\n".into(),
        ),
    ] {
        let recovers = action == Account::Recover;
        let asked = recovers.then(|| (failed(Failure::WeakPassword), ""));
        let (answers, passwords): (Vec<_>, Vec<_>) =
            asked.into_iter().chain([(given, new)]).unzip();
        let users = scripted(answers);
        let mut unlocked = Unlocked::new(&users);
        let person = on_ana(&mut unlocked, action, typed);
        assert_eq!(person.seen, seen, "{action:?}");
        assert!(person.shown.iter().all(|&shown| !shown), "{action:?}");
        let calls = passwords.iter().map(|new| call(None, action, typed[0], new));
        assert_eq!(*users.calls.borrow(), calls.collect::<Vec<_>>());
        let opens = (action == Account::Recover).then_some(9);
        assert_eq!(unlocked.of("ana"), opens, "{action:?}");
    }
}

#[test]
fn new_passwords_that_differ_set_none() {
    for action in [Account::Password, Account::Recover] {
        let users = scripted([failed(Failure::WeakPassword)]);
        let person = on_ana(
            &mut Unlocked::new(&users),
            action,
            &["old", "fresh", "frosh"],
        );
        assert!(person.seen.ends_with("error: passwords differ\n"));
        let with_a_new = |(_, call): &(_, String)| call.contains("fresh");
        assert!(!users.calls.borrow().iter().any(with_a_new));
    }
}

#[test]
fn the_longest_words_of_a_recovery_key_are_typed_whole() {
    let words = ["absolute"; 24].join(" ");
    let users = scripted([session(9)]);
    let person = on_ana(&mut Unlocked::new(&users), Account::Recover, &[&words]);
    assert!(
        person
            .seen
            .ends_with("unlocked ana to read, password unchanged\n")
    );
    let asked = [call(None, Account::Recover, &words, "")];
    assert_eq!(*users.calls.borrow(), asked);
    assert!(words.len() <= accounts::MAX_CODE);
}

#[test]
fn words_that_are_no_recovery_key_are_told_apart_from_a_wrong_one() {
    let told = [
        (Failure::MistypedKey, "misspelt"),
        (Failure::DevicePhrase, "the words of the machine"),
        (Failure::WrongPassword, "wrong password"),
    ];
    for (failure, why) in told {
        let users = scripted([failed(failure)]);
        let mut unlocked = Unlocked::new(&users);
        let person = on_ana(&mut unlocked, Account::Recover, &["words"]);
        assert!(person.seen.contains(why), "{}", person.seen);
        assert_eq!(unlocked.of("ana"), None);
    }
}

#[test]
fn a_recovery_key_opens_an_account_to_read_without_a_new_password() {
    let users = scripted([session(9)]);
    let mut unlocked = Unlocked::new(&users);
    let person = on_ana(&mut unlocked, Account::Recover, &["key"]);
    assert_eq!(
        person.seen,
        "recovery key for ana:\nunlocked ana to read, password unchanged\n"
    );
    let asked = [call(None, Account::Recover, "key", "")];
    assert_eq!(*users.calls.borrow(), asked);
    assert_eq!(unlocked.of("ana"), Some(9));

    let users = scripted([failed(Failure::WrongPassword)]);
    let mut unlocked = Unlocked::new(&users);
    let person = on_ana(&mut unlocked, Account::Recover, &["guess"]);
    assert!(person.seen.starts_with("recovery key for ana:\nerror: "));
    assert_eq!(unlocked.of("ana"), None);

    let users = scripted([session(9)]);
    let mut unlocked = Unlocked::new(&users);
    let mut person = Person::stuck(&["key"]);
    let recover = Request {
        action: Account::Recover,
        ..ANA
    };
    let reply = &mut [0; MAX_MESSAGE];
    unlocked
        .user(&recover, Care::default(), reply, &mut person)
        .unwrap();
    let told = "error: the keys typed before could not be dropped\nunlocked ana to read";
    assert!(person.seen.contains(told), "a password typed ahead");
}

const SET: Action<'static> = Action::Set {
    text: "words",
    keep: false,
};
const KEEP: Action<'static> = Action::Set {
    text: "words",
    keep: true,
};

const fn on_notes(action: Action<'static>) -> home::Request<'static> {
    home::Request {
        action,
        item: "notes",
        care: Care {
            dry: false,
            force: false,
        },
    }
}

/// What a person who types `typed` at the questions sees after `request` on
/// a file of the user unlocked.
fn run_item(unlocked: &Unlocked<&Scripted>, request: &home::Request<'_>, typed: &[&str]) -> Person {
    let mut person = Person::typing(typed);
    unlocked
        .item(request, &mut [0; MAX_MESSAGE], &mut person)
        .unwrap();
    assert!(person.is_done(), "a line was not asked for");
    person
}

/// The call `action` on the notes makes, on ana's session.
fn call_on_notes(action: Action<'static>) -> (Option<u64>, String) {
    let call = item_call(&on_notes(action));
    (Some(7), format!("{call:?}"))
}

fn stored() -> Answer {
    answer(accounts::SetResponse::default().with_sealed(16))
}

#[test]
fn a_file_of_the_user_is_reached_only_while_one_is_unlocked() {
    let users = scripted([]);
    for action in [Action::Get, SET, KEEP, Action::Remove] {
        let person = run_item(&Unlocked::new(&users), &on_notes(action), &[]);
        assert_eq!(
            person.seen, "error: no user is unlocked; unlock user <name>\n",
            "{action:?}"
        );
    }
    let unlocked = opened(&users);
    assert!(users.calls.borrow().is_empty());

    users.answers.borrow_mut().push_back(got());
    let person = run_item(&unlocked, &on_notes(Action::Get), &[]);
    assert_eq!(person.seen, "one\ntwo\\u{202e}\n");
    assert_eq!(*users.calls.borrow(), [call_on_notes(Action::Get)]);
}

#[test]
fn an_item_that_exists_changes_only_after_a_yes() {
    for (action, question, last, said) in [
        (SET, "replace it", stored(), "stored notes sealed=16\n"),
        (KEEP, "replace it", stored(), "stored notes sealed=16\n"),
        (Action::Remove, "remove it", done(), "erased notes\n"),
    ] {
        let users = scripted([]);
        let unlocked = opened(&users);
        users.answers.borrow_mut().extend([got(), got(), last]);
        let asked = format!("~/notes\n{question}? type yes\n");
        let look = call_on_notes(Action::Get);
        let request = on_notes(action);

        let person = run_item(&unlocked, &request, &["no"]);
        assert_eq!(person.seen, format!("{asked}nothing changed\n"));
        assert_eq!(
            users.calls.borrow().as_slice(),
            core::slice::from_ref(&look),
            "{action:?}"
        );

        let person = run_item(&unlocked, &request, &["yes"]);
        assert_eq!(person.seen, format!("{asked}{said}"));
        let does = call_on_notes(action);
        assert_eq!(*users.calls.borrow(), [look.clone(), look, does]);
    }
}

#[test]
fn force_is_recorded_and_dry_changes_nothing() {
    let users = scripted([]);
    let unlocked = opened(&users);
    users.answers.borrow_mut().extend([got(), done(), got()]);
    let mut request = on_notes(Action::Remove);
    request.care.force = true;
    let person = run_item(&unlocked, &request, &[]);
    assert_eq!(person.seen, "erased notes\n");
    assert_eq!(
        person.logged,
        "audit: --force: remove it without asking: ~/notes\n"
    );
    request.care.dry = true;
    let person = run_item(&unlocked, &request, &[]);
    assert_eq!(person.seen, "~/notes\n--dry: nothing changed\n");
    assert_eq!(person.logged, "");
    assert_eq!(users.calls.borrow().len(), 3);
}

#[test]
fn a_new_item_is_stored_without_a_question_and_a_missing_one_is_not_erased() {
    let users = scripted([]);
    let unlocked = opened(&users);
    users.answers.borrow_mut().extend([
        failed(Failure::NotFound),
        stored(),
        failed(Failure::NotFound),
    ]);
    let person = run_item(&unlocked, &on_notes(SET), &[]);
    assert_eq!(person.seen, "stored notes sealed=16\n");
    let person = run_item(&unlocked, &on_notes(Action::Remove), &[]);
    assert_eq!(person.seen, "error: not found\n");
    assert_eq!(users.calls.borrow().len(), 3);
}

#[test]
fn one_account_at_a_time_is_unlocked() {
    let users = scripted([session(8)]);
    let mut unlocked = opened(&users);
    let bob = Request { name: "bob", ..ANA };
    run(&mut unlocked, bob, &["pass"]);
    assert_eq!(*users.ended.borrow(), [7]);
    assert_eq!((unlocked.of("ana"), unlocked.of("bob")), (None, Some(8)));
    for (grant, session) in [
        (Some(Grant::Item("notes")), Some(8)),
        (Some(Grant::Network), None),
        (None, None),
    ] {
        assert_eq!(unlocked.of_grant(grant), session, "{grant:?}");
    }

    let person = on_ana(&mut unlocked, Account::Lock, &[]);
    assert_eq!(person.seen, "error: locked\n");
    assert_eq!(*users.ended.borrow(), [7]);
    let lock = Request {
        action: Account::Lock,
        ..bob
    };
    assert_eq!(run(&mut unlocked, lock, &[]).seen, "locked bob\n");
    assert_eq!(*users.ended.borrow(), [7, 8]);
    assert_eq!(unlocked.of("bob"), None);
    assert_eq!(unlocked.of_grant(Some(Grant::Item("notes"))), None);
}

#[test]
fn a_refused_unlock_keeps_the_account_that_was_open() {
    let users = scripted([failed(Failure::WrongPassword)]);
    let mut unlocked = opened(&users);
    let bob = Request { name: "bob", ..ANA };
    let person = run(&mut unlocked, bob, &["guess"]);
    assert_eq!(person.seen, "password for bob:\nerror: wrong password\n");
    assert_eq!(unlocked.of("ana"), Some(7));
    assert!(users.ended.borrow().is_empty());
}

#[test]
fn an_account_is_removed_after_its_name_and_a_proof() {
    let users = scripted([failed(Failure::WrongPassword), done()]);
    let mut unlocked = opened(&users);
    let person = on_ana(&mut unlocked, Account::Remove, &["yes"]);
    assert!(person.seen.ends_with("nothing changed\n"));
    assert!(users.calls.borrow().is_empty());

    let person = on_ana(&mut unlocked, Account::Remove, &["ana", "guess"]);
    assert!(person.seen.ends_with("error: wrong password\n"));
    assert_eq!(person.shown, [true, false]);
    assert_eq!(unlocked.of("ana"), Some(7));

    let person = on_ana(&mut unlocked, Account::Remove, &["ana", "pass"]);
    assert!(person.seen.ends_with("removed ana\n"));
    assert_eq!(unlocked.of("ana"), None);
    assert_eq!(*users.ended.borrow(), [7]);
}

#[test]
fn removing_another_account_keeps_the_one_that_is_open() {
    let users = scripted([done()]);
    let mut unlocked = opened(&users);
    let bob = Request {
        action: Account::Remove,
        name: "bob",
    };
    let person = run(&mut unlocked, bob, &["bob", "pass"]);
    assert!(person.seen.ends_with("removed bob\n"));
    assert_eq!(unlocked.of("ana"), Some(7));
    assert!(users.ended.borrow().is_empty());
}

#[test]
fn a_dry_removal_asks_nothing() {
    let users = scripted([]);
    let request = Request {
        action: Account::Remove,
        ..ANA
    };
    let dry = Care {
        dry: true,
        ..Care::default()
    };
    let mut person = Person::default();
    Unlocked::new(&users)
        .user(&request, dry, &mut [0; MAX_MESSAGE], &mut person)
        .unwrap();
    assert_eq!(person.seen, "user ana\n--dry: nothing changed\n");
    assert!(users.calls.borrow().is_empty());
}

#[test]
fn an_item_read_before_the_question_is_wiped() {
    let users = scripted([]);
    let unlocked = opened(&users);
    users.answers.borrow_mut().push_back(got());
    let mut reply = [0; MAX_MESSAGE];
    let mut person = Person::typing(&["no"]);
    unlocked
        .item(&on_notes(SET), &mut reply, &mut person)
        .unwrap();
    assert_eq!(reply, [0; MAX_MESSAGE]);
}

fn claimed() -> Answer {
    Box::new(|bytes, handles| {
        let claimed = accounts::ClaimResponse::default()
            .with_recovery(Text("key"))
            .with_session(Handle::new(5));
        encoded(&claimed, bytes, handles)
    })
}

#[test]
fn a_first_unlock_takes_the_code_and_a_password_of_their_own() {
    let first = || failed(Failure::FirstUnlock);
    let users = scripted([first(), first(), claimed()]);
    let mut unlocked = Unlocked::new(&users);
    let person = on_ana(&mut unlocked, Account::Unlock, &["1234", "mine", "nine"]);
    assert!(person.seen.ends_with("error: passwords differ\n"));
    assert_eq!(unlocked.of("ana"), None);

    let person = on_ana(&mut unlocked, Account::Unlock, &["1234", "mine", "mine"]);
    assert_eq!(
        person.seen,
        "password for ana:\nfirst unlock: your own password for ana:\ntype it again:\nunlocked ana\nrecovery key key\n"
    );
    assert_eq!(person.shown, [false; 3]);
    assert_eq!(unlocked.of("ana"), Some(5));
    let claim = accounts::Request::Claim(
        accounts::ClaimRequest::default()
            .with_name(Text("ana"))
            .with_code(Text("1234"))
            .with_password(Text("mine")),
    );
    let calls = users.calls.borrow();
    assert_eq!(calls.last(), Some(&(None, format!("{claim:?}"))));
}

#[test]
fn a_first_unlock_locks_the_account_that_was_open() {
    let users = scripted([failed(Failure::FirstUnlock), claimed()]);
    let mut unlocked = opened(&users);
    let bob = Request { name: "bob", ..ANA };
    run(&mut unlocked, bob, &["1234", "mine", "mine"]);
    assert_eq!(*users.ended.borrow(), [7]);
    assert_eq!((unlocked.of("ana"), unlocked.of("bob")), (None, Some(5)));
}

fn disk(state: accounts::Disk) -> Answer {
    answer(accounts::DiskResponse::default().with_state(state))
}

/// What a person who types `typed` sees while the disk is opened.
fn open(users: &Scripted, typed: &[&str]) -> Person {
    let mut person = Person::typing(typed);
    Unlocked::new(users).open_disk(&mut person).unwrap();
    assert!(person.is_done(), "a line was not asked for");
    person
}

#[test]
fn a_disk_asks_until_it_is_open() {
    let users = scripted([
        disk(accounts::Disk::Locked),
        failed(Failure::WrongPassword),
        disk(accounts::Disk::Locked),
        answer(accounts::StartResponse::default()),
        disk(accounts::Disk::Open),
    ]);
    let person = open(&users, &["guess", "right"]);
    let asked =
        "disk locked: type its password or recovery code, or forgot to set a new password\n";
    assert_eq!(
        person.seen,
        format!("{asked}error: wrong password\n{asked}disk open\n")
    );
    assert_eq!(person.shown, [false, false]);
    let start = accounts::Request::Start(
        accounts::StartRequest::default()
            .with_secret(Text("right"))
            .with_keyboard(1),
    );
    assert_eq!(users.calls.borrow()[3], (None, format!("{start:?}")));
}

#[test]
fn a_disk_is_opened_with_the_keyboard_it_records() {
    for (recorded, layout) in [
        (2, Layout::Spanish),
        (1, Layout::UnitedStates),
        (0, Layout::UnitedStates),
        (900, Layout::UnitedStates),
    ] {
        let says = |state| {
            let disk = accounts::DiskResponse::default().with_state(state);
            answer(disk.with_keyboard(recorded))
        };
        let users = scripted([
            says(accounts::Disk::Locked),
            answer(accounts::StartResponse::default()),
            says(accounts::Disk::Open),
        ]);
        let person = open(&users, &["right"]);
        assert_eq!(person.layout, layout, "{recorded}");
        let start = accounts::StartRequest::default()
            .with_secret(Text("right"))
            .with_keyboard(layout.number());
        let start = accounts::Request::Start(start);
        assert_eq!(users.calls.borrow()[1], (None, format!("{start:?}")));
    }
}

#[test]
fn a_keyboard_changed_at_the_prompt_stays_changed() {
    let spanish = |state| {
        let disk = accounts::DiskResponse::default().with_state(state);
        answer(disk.with_keyboard(2))
    };
    let users = scripted([
        disk(accounts::Disk::Locked),
        failed(Failure::WrongPassword),
        spanish(accounts::Disk::Locked),
        answer(accounts::StartResponse::default()),
        spanish(accounts::Disk::Open),
    ]);
    assert_eq!(
        open(&users, &["guess", "right"]).layout,
        Layout::UnitedStates
    );
}

#[test]
fn a_disk_open_only_to_be_read_is_told_from_any_other() {
    let users = scripted([
        disk(accounts::Disk::Locked),
        answer(accounts::StartResponse::default().with_only_read(true)),
        disk(accounts::Disk::Open),
    ]);
    let person = open(&users, &["right"]);
    assert_eq!(person.seen, format!("{LOCKED}\n{OPEN_TO_READ}\n"));
}

#[test]
fn a_disk_whose_tpm_fails_says_what_still_opens_it() {
    let users = scripted([
        disk(accounts::Disk::Locked),
        failed(Failure::Unavailable),
        disk(accounts::Disk::Open),
    ]);
    let person = open(&users, &["right"]);
    assert_eq!(
        person.seen,
        format!("{LOCKED}\nerror: unavailable\n{TYPE_THE_CODE}\n")
    );
}

#[test]
fn a_disk_that_takes_no_writes_says_so_before_it_asks_for_the_code() {
    let users = scripted([
        disk(accounts::Disk::Locked),
        failed(Failure::OnlyRead),
        disk(accounts::Disk::OnlyRead),
        answer(accounts::StartResponse::default()),
        disk(accounts::Disk::Open),
    ]);
    let person = open(&users, &["pass", "forgot"]);
    let reason = accounts::reason(Failure::OnlyRead);
    assert!(reason.starts_with("the disk takes no writes"));
    assert_eq!(
        person.seen,
        format!("{LOCKED}\nerror: {reason}\n{ONLY_READ}\ndisk open\n")
    );
    let start = accounts::Request::Start(
        accounts::StartRequest::default()
            .with_secret(Text("forgot"))
            .with_keyboard(1),
    );
    assert_eq!(users.calls.borrow()[3], (None, format!("{start:?}")));
}

#[test]
fn only_a_reseal_may_have_changed_a_disk_only_read() {
    let fault = Fault::Failed(Failure::OnlyRead);
    assert!(!may_be_done(fault));
    let users = scripted([
        disk(accounts::Disk::Locked),
        failed(Failure::OnlyRead),
        disk(accounts::Disk::Open),
    ]);
    let person = open(&users, &["forgot", "yes", "code", "new", "new"]);
    let reason = accounts::reason(Failure::OnlyRead);
    let told = format!("error: {reason}\n{OLD_OR_NEW}\n");
    assert!(person.seen.ends_with(&told), "{}", person.seen);
}

#[test]
fn a_reseal_the_tpm_fails_says_what_still_opens_the_disk() {
    let users = scripted([
        disk(accounts::Disk::Locked),
        failed(Failure::Unavailable),
        disk(accounts::Disk::Open),
    ]);
    let person = open(&users, &["forgot", "yes", "code", "new", "new"]);
    let told = format!("error: unavailable\n{OLD_OR_NEW}\n{TYPE_THE_CODE}\n");
    assert!(person.seen.ends_with(&told), "{}", person.seen);
}

#[test]
fn a_disk_out_of_step_says_what_going_on_with_it_means() {
    let users = scripted([
        disk(accounts::Disk::Locked),
        failed(Failure::OutOfStep),
        disk(accounts::Disk::OutOfStep),
        failed(Failure::WrongPassword),
        disk(accounts::Disk::OutOfStep),
        answer(accounts::StartResponse::default()),
        disk(accounts::Disk::Open),
    ]);
    let person = open(&users, &["pass", "guess", "code"]);
    let locked =
        "disk locked: type its password or recovery code, or forgot to set a new password\n";
    assert_eq!(
        person.seen,
        format!(
            "{locked}error: the disk is not as this machine left it\n{OUT_OF_STEP}\nerror: wrong password\n{OUT_OF_STEP}\ndisk open\n"
        )
    );
    assert_eq!(person.shown, [false; 3]);
    let start = accounts::Request::Start(
        accounts::StartRequest::default()
            .with_secret(Text("code"))
            .with_keyboard(1),
    );
    assert_eq!(users.calls.borrow()[5], (None, format!("{start:?}")));
}

#[test]
fn a_disk_the_service_cannot_open_stays_closed() {
    let users = scripted([failed(Failure::Unavailable)]);
    assert_eq!(
        open(&users, &[]).seen,
        "error: unavailable\nthe disk stays closed\n"
    );
}

fn made() -> Answer {
    Box::new(|bytes, handles| {
        let made = accounts::SetupResponse::default().with_recovery(Text("co-de"));
        encoded(&made, bytes, handles)
    })
}

fn set_up(account: &'static str) -> Answer {
    Box::new(move |bytes, handles| {
        let set = accounts::ConfirmResponse::default().with_account(Text(account));
        encoded(&set, bytes, handles)
    })
}

#[test]
fn a_new_disk_is_set_up_with_its_first_user() {
    for (account, said) in [
        ("key", "created ana\nrecovery key key\n"),
        ("", "error: ana not created\n"),
    ] {
        let users = scripted([
            disk(accounts::Disk::New),
            disk(accounts::Disk::New),
            disk(accounts::Disk::New),
            made(),
            failed(Failure::WrongCode),
            set_up(account),
            disk(accounts::Disk::Open),
        ]);
        let person = open(
            &users,
            &["", "ana", "pass", "pess", "ana", "pass", "pass", "ed", "de"],
        );
        let shown = format!("disk recovery code: co-de\n{WRITE_IT_DOWN}\n");
        let name = "new disk: type the first user's name\n";
        let twice = "password for ana, which also opens the disk:\ntype it again:\n";
        assert_eq!(
            person.seen,
            format!(
                "{name}error: type a name\n{name}{twice}error: passwords differ\n{name}{twice}{shown}error: that is not the end of the code\n{shown}{said}"
            )
        );
        let shown = [true, true, false, false, true, false, false, true, true];
        assert_eq!(person.shown, shown);
        let setup = accounts::Request::Setup(
            accounts::SetupRequest::default()
                .with_name(Text("ana"))
                .with_password(Text("pass"))
                .with_keyboard(1),
        );
        assert_eq!(users.calls.borrow()[3], (None, format!("{setup:?}")));
        let confirm =
            accounts::Request::Confirm(accounts::ConfirmRequest::default().with_end(Text("de")));
        assert_eq!(users.calls.borrow()[5], (None, format!("{confirm:?}")));
    }
}

#[test]
fn a_changed_tpm_takes_the_recovery_code_and_a_new_password() {
    let locked = || disk(accounts::Disk::Locked);
    let reseal = || failed(Failure::Reseal);
    let resealed = answer_resealed();
    let users = scripted([
        locked(),
        reseal(),
        locked(),
        reseal(),
        locked(),
        reseal(),
        resealed,
        disk(accounts::Disk::Open),
    ]);
    let typed = [
        "pass", "code", "", "", "pass", "code", "new", "now", "pass", "code", "new", "new",
    ];
    let person = open(&users, &typed);
    let asked = "disk locked: type its password or recovery code, or forgot to set a new password\ntpm changed: type the disk recovery code; each user may then need their recovery key\nnew disk password:\ntype it again:\n";
    assert_eq!(
        person.seen,
        format!(
            "{asked}error: type a password\n{asked}error: passwords differ\n{asked}disk open and sealed again\n"
        )
    );
    assert_eq!(person.shown, [false; 12]);
    let seals = accounts::Request::Reseal(
        accounts::ResealRequest::default()
            .with_code(Text("code"))
            .with_password(Text("new"))
            .with_keyboard(1),
    );
    assert_eq!(users.calls.borrow()[6], (None, format!("{seals:?}")));
}

#[test]
fn the_disk_password_is_changed_with_the_old_one_or_the_code() {
    let asked = "to change the disk password, the one it has or the disk recovery code:\nnew disk password:\ntype it again:\n";
    let renewed = || answer(accounts::RenewDiskResponse::default());
    for (given, seen) in [
        (
            renewed(),
            "disk password changed: the old one no longer opens this disk; no user's password changed\n",
        ),
        (failed(Failure::WrongPassword), "error: wrong password\n"),
        (
            failed(Failure::WeakPassword),
            "error: weak password, use eight characters with letters and digits, or fourteen letters, not a common word\n",
        ),
        (
            failed(Failure::ShortWithoutTpm),
            "error: without a tpm the disk password needs fourteen characters: several words do\n",
        ),
        (
            failed(Failure::OpenedByCode),
            "error: the disk was opened with its recovery code, so the tpm keeps its secret: restart and type the disk password, or forgot if nobody knows it\n",
        ),
        (
            failed(Failure::StorageDevice),
            "error: storage device\nif the disk was already being changed, the next boot takes the old one or the new one\n",
        ),
    ] {
        let users = scripted([given]);
        let mut person = Person::typing(&["old", "fresh", "fresh"]);
        Unlocked::new(&users).disk_password(&mut person).unwrap();
        assert_eq!(person.seen, format!("{asked}{seen}"));
        assert_eq!(person.shown, [false; 3]);
        let change = accounts::Request::RenewDisk(
            accounts::RenewDiskRequest::default()
                .with_proof(Text("old"))
                .with_password(Text("fresh"))
                .with_keyboard(1),
        );
        assert_eq!(*users.calls.borrow(), [(None, format!("{change:?}"))]);
    }
    for (typed, seen) in [
        (["old", "fresh", "frseh"], "error: passwords differ\n"),
        (["old"; 3], "error: that is the password it has\n"),
    ] {
        let users = scripted([]);
        let mut person = Person::typing(&typed);
        Unlocked::new(&users).disk_password(&mut person).unwrap();
        assert_eq!(person.seen, format!("{asked}{seen}"));
        assert!(users.calls.borrow().is_empty());
    }
}

#[test]
fn the_time_is_set_with_the_disk_password_or_the_code() {
    let asked = "to set the time, the disk password or the disk recovery code:\n";
    let done = answer(accounts::SetTimeResponse::default());
    let told =
        "it was 1970-01-01T00:01 in UTC when you typed it; the machine forgets it when it stops\n";
    for (given, seen) in [
        (done, told),
        (failed(Failure::WrongPassword), "error: wrong password\n"),
        (
            failed(Failure::BadTime),
            "error: the time cannot be before 2026\n",
        ),
    ] {
        let users = scripted([given]);
        let mut person = Person::typing(&["old"]);
        let time = (60_000_000_000, 7);
        Unlocked::new(&users).set_time(time, &mut person).unwrap();
        assert_eq!(person.seen, format!("{asked}{seen}"));
        assert_eq!(person.shown, [false]);
        let set = accounts::Request::SetTime(
            accounts::SetTimeRequest::default()
                .with_proof(Text("old"))
                .with_nanoseconds(60_000_000_000)
                .with_at(7),
        );
        assert_eq!(*users.calls.borrow(), [(None, format!("{set:?}"))]);
    }
}

#[test]
fn a_new_disk_code_is_shown_until_its_end_is_typed_back() {
    const ASKED: &str = "to change the disk recovery code, the disk password or the code it has:\n";
    const SHOWN: &str = "new disk recovery code: 1111-2222\nwrite it down: it replaces the old one once you type its last nine characters; an empty line keeps the old one\n";
    let made = || answer_with_code("1111-2222");
    let users = scripted([
        made(),
        failed(Failure::WrongCode),
        answer(accounts::ConfirmDiskCodeResponse::default()),
    ]);
    let mut person = Person::typing(&["pass", "1111", "2222"]);
    Unlocked::new(&users).disk_recovery(&mut person).unwrap();
    assert_eq!(
        person.seen,
        format!(
            "{ASKED}{SHOWN}error: that is not the end of the code\n{SHOWN}disk recovery code changed: the old one no longer opens this disk, but it opens a copy made before; if someone else may have both, install again\n"
        )
    );
    assert_eq!(person.shown, [false, true, true]);
    let confirms = accounts::Request::ConfirmDiskCode(
        accounts::ConfirmDiskCodeRequest::default()
            .with_proof(Text("pass"))
            .with_end(Text("2222")),
    );
    assert_eq!(users.calls.borrow()[2], (None, format!("{confirms:?}")));

    let users = scripted([made(), answer(accounts::ConfirmDiskCodeResponse::default())]);
    let mut person = Person::typing(&["pass", ""]);
    Unlocked::new(&users).disk_recovery(&mut person).unwrap();
    assert_eq!(person.seen, format!("{ASKED}{SHOWN}nothing changed\n"));
    assert_eq!(users.calls.borrow().len(), 2);

    let users = scripted([failed(Failure::WrongPassword)]);
    let mut person = Person::typing(&["pass"]);
    Unlocked::new(&users).disk_recovery(&mut person).unwrap();
    assert_eq!(person.seen, format!("{ASKED}error: wrong password\n"));

    let users = scripted([made(), failed(Failure::StorageDevice)]);
    let mut person = Person::typing(&["pass", "2222"]);
    Unlocked::new(&users).disk_recovery(&mut person).unwrap();
    assert!(person.seen.ends_with(
        "error: storage device\nif the disk was already being changed, the next boot takes the old one or the new one\n"
    ));
}

fn answer_with_code(code: &'static str) -> Answer {
    Box::new(move |bytes, handles| {
        let made = accounts::NewDiskCodeResponse::default().with_recovery(Text(code));
        encoded(&made, bytes, handles)
    })
}

#[test]
fn a_forgotten_disk_password_is_replaced_with_the_recovery_code() {
    const ASKED: &str = "disk locked: type its password or recovery code, or forgot to set a new password\na new disk password takes the disk recovery code. Each user then needs their own recovery key: the files of one without it are lost\nset a new disk password? type yes\n";
    let users = scripted([
        disk(accounts::Disk::Locked),
        disk(accounts::Disk::Locked),
        answer_resealed(),
        disk(accounts::Disk::Open),
    ]);
    let person = open(
        &users,
        &["forgot", "no", "forgot", "yes", "code", "new", "new"],
    );
    assert_eq!(
        person.seen,
        format!(
            "{ASKED}nothing changed\n{ASKED}type the disk recovery code:\nnew disk password:\ntype it again:\ndisk open and sealed again\n"
        )
    );
    assert_eq!(
        person.shown,
        [false, true, false, true, false, false, false]
    );
    let seals = accounts::Request::Reseal(
        accounts::ResealRequest::default()
            .with_code(Text("code"))
            .with_password(Text("new"))
            .with_keyboard(1),
    );
    assert_eq!(users.calls.borrow()[2], (None, format!("{seals:?}")));
    let users = scripted([
        disk(accounts::Disk::OutOfStep),
        failed(Failure::WrongPassword),
        disk(accounts::Disk::Open),
    ]);
    let person = open(&users, &["forgot"]);
    assert!(person.seen.ends_with("error: wrong password\n"));
}

fn answer_resealed() -> Answer {
    Box::new(|bytes, handles| encoded(&accounts::ResealResponse::default(), bytes, handles))
}

#[test]
fn a_refusal_says_why() {
    for (fault, seen) in [
        (Fault::Failed(Failure::Tampered), "error: tampered\n"),
        (
            Fault::Status(0x12),
            "error: the users service answered status 0x12\n",
        ),
        (Fault::Channel(Error::BadCall), "error: too long\n"),
        (
            Fault::Channel(Error::NoMemory),
            "error: the users service could not be reached\n",
        ),
    ] {
        let mut person = Person::default();
        refused(fault, &mut person).unwrap();
        assert_eq!(person.seen, seen);
    }
}

#[test]
fn a_name_the_shell_takes_is_one_the_service_takes() {
    for name in [
        "ana",
        "a-b_C9",
        "notes.txt",
        "\u{f1}",
        "a b",
        "",
        "a/b",
        ".",
    ] {
        let named = adkos_shell::users::is_plain(name);
        assert_eq!(named, adkos_vault::account::valid(name), "{name}");
    }
}

/// A page of `list` with `count` accounts named after `first`.
fn page(first: usize, count: usize, more: bool) -> Answer {
    Box::new(move |bytes, handles| {
        let names: Vec<_> = (first..)
            .take(count)
            .map(|at| format!("u{at:03}"))
            .collect();
        let accounts: Vec<_> = names
            .iter()
            .map(|name| accounts::Account::default().with_name(Text(name)))
            .map(|account| account.with_state(accounts::State::Locked))
            .collect();
        let listed = adkos_wire::List::from_slice(&accounts).unwrap();
        let page = accounts::ListResponse::default().with_accounts(listed);
        encoded(&page.with_more(more), bytes, handles)
    })
}

fn list_after(after: &str) -> (Option<u64>, String) {
    let list = accounts::ListRequest::default().with_after(Text(after));
    (None, format!("{:?}", accounts::Request::List(list)))
}

#[test]
fn the_accounts_come_page_after_page_until_the_last() {
    let users = scripted([page(0, 2, true), page(2, 1, false)]);
    let unlocked = Unlocked::new(&users);
    let records = "name=u000 state=locked\nname=u001 state=locked\nname=u002 state=locked\n";
    assert_eq!(unlocked.accounts().as_deref(), Ok(records));
    assert_eq!(*users.calls.borrow(), [list_after(""), list_after("u001")]);
}

#[test]
fn a_service_that_always_lists_more_accounts_is_not_asked_for_ever() {
    let users = scripted([page(0, 0, true)]);
    let refused = Err(Fault::Channel(Error::Unknown));
    assert_eq!(Unlocked::new(&users).accounts(), refused, "an empty page");
    let users = scripted([page(1, 1, true), page(1, 1, true)]);
    assert_eq!(Unlocked::new(&users).accounts(), refused, "the same page");
    let most = accounts::MAX_LISTED;
    let users = scripted((0..9).map(|at| page(at * most, most, true)));
    let records = Unlocked::new(&users).accounts().unwrap();
    assert!(records.lines().count() > MAX_RECORDS);
    assert_eq!(users.calls.borrow().len(), MAX_RECORDS / most + 1);
    let users = scripted([failed(Failure::NoStorage)]);
    let refused = Unlocked::new(&users).accounts();
    assert_eq!(refused, Err(Fault::Failed(Failure::NoStorage)));
}

#[test]
fn each_state_has_a_word_of_its_own() {
    use accounts::State;
    for (state, word) in [
        (State::FirstUnlock, "first-unlock"),
        (State::Locked, "locked"),
        (State::Unlocked, "unlocked"),
        (State::Broken, "broken"),
        (State::Unread, "unread"),
    ] {
        assert_eq!(word_of(state), word);
    }
}
