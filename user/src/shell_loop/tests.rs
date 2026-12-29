use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec;
use core::cell::{Cell, RefCell};

use adkos_console::STOP;
use adkos_protocols::{account, install, socket};
use adkos_shell::help::Help;
use adkos_wire::{Handle, Header, Text, Wire};

use super::*;
use crate::client::Client;
use crate::lending::Lender;
use crate::run_steps::Next;
use crate::{Cause, Ended, Killed, Options, file};

const SESSION: u64 = 40;
const GONE: Error = Error::PeerClosed;

/// The services and the terminal's device: what they were asked, in order, and
/// the files. Every call but opening an account's session fails.
#[derive(Default, Clone)]
struct Services {
    asked: Rc<RefCell<Vec<String>>>,
    files: Rc<RefCell<BTreeMap<String, Vec<u8>>>>,
    keys: Rc<RefCell<VecDeque<u8>>>,
    /// The lines logged, of which `room` more fit if it is limited.
    lines: Rc<RefCell<Vec<String>>>,
    room: Rc<Cell<Option<usize>>>,
    screen: Rc<RefCell<Vec<u8>>>,
    /// The messages the next program sends; one with no bytes is not received.
    sends: Rc<RefCell<VecDeque<Vec<u8>>>>,
    /// Whether Ctrl+C is typed while the next program runs.
    stops: Rc<Cell<bool>>,
    /// Whether the kernel kills a program when asked to.
    kills: Rc<Cell<bool>>,
}

impl Services {
    fn note(&self, asked: String) {
        self.asked.borrow_mut().push(asked);
    }
}

impl Users for Services {
    fn call<'b, T: Wire<'b>>(
        &self,
        session: Option<u64>,
        request: &account::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, crate::account::Fault> {
        self.note(match session {
            Some(session) => format!("users on {session}"),
            None => String::from("users"),
        });
        if !matches!(request, account::Request::Unlock(_)) {
            return Err(crate::account::Fault::Channel(GONE));
        }
        let opened = account::UnlockResponse::default().with_session(Handle::new(SESSION));
        let mut handles = [0];
        let level = account::SINCE;
        let (len, _) = adkos_wire::encode(&opened, level, reply, &mut handles).unwrap();
        *slot = handles[0];
        Ok(adkos_wire::decode(&reply[..len], core::slice::from_ref(slot), level).unwrap())
    }

    fn end(&self, session: u64) {
        self.note(format!("end of {session}"));
    }
}

impl Installer for Services {
    fn machine<'r>(&self, _: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r str, Error> {
        self.note(String::from("machine"));
        Err(GONE)
    }

    fn call<'b, T: Wire<'b>>(
        &self,
        _: &install::Request<'_>,
        _: &'b mut [u8; MAX_MESSAGE],
        _: &'b mut u64,
    ) -> Result<T, crate::protocol::Fault<install::Failure>> {
        self.note(String::from("install"));
        Err(crate::protocol::Fault::Channel(GONE))
    }
}

impl Network for Services {
    fn call<'b, T: Wire<'b>>(
        &self,
        _: &socket::Request<'_>,
        _: &'b mut [u8; MAX_MESSAGE],
        _: &'b mut u64,
    ) -> Result<T, crate::socket::Fault> {
        self.note(String::from("net"));
        Err(crate::socket::Fault::Channel(GONE))
    }

    fn clock(&self) -> u64 {
        0
    }

    fn channel(&self) -> Option<(u64, u64)> {
        None
    }

    fn release(&self, _: u64) {}
}

const NOT_FOUND: files::Refusal = files::Refusal::Directory(Failure::NotFound);

impl Files for Services {
    type Fault = files::Fault;

    fn each(
        &self,
        _: u32,
        path: &str,
        each: &mut dyn FnMut(Entry<'_>),
    ) -> Result<(), files::Fault> {
        self.note(format!("files {path}"));
        each(Entry {
            name: "apps",
            kind: Kind::Directory,
            size: 0,
        });
        for (name, data) in &*self.files.borrow() {
            each(Entry {
                name: name.trim_start_matches('/'),
                kind: Kind::File,
                size: data.len() as u64,
            });
        }
        Ok(())
    }

    fn read(&self, path: &str) -> Result<Vec<u8>, files::Fault> {
        let files = self.files.borrow();
        let found = files.get(path).cloned();
        found.ok_or(files::Fault::Failed(NOT_FOUND))
    }

    fn create(&self, path: &str, data: &[u8]) -> Result<(), files::Fault> {
        let mut files = self.files.borrow_mut();
        files.insert(String::from(path), Vec::from(data));
        Ok(())
    }

    fn about(&self, path: &str) -> Result<Option<(Kind, u64)>, files::Fault> {
        if matches!(path, "/" | "/apps") {
            return Ok(Some((Kind::Directory, 0)));
        }
        let files = self.files.borrow();
        Ok(files.get(path).map(|data| (Kind::File, data.len() as u64)))
    }

    fn make(&self, _: &str) -> Result<(), files::Fault> {
        panic!("no line makes a directory")
    }

    fn append(&self, _: &str, _: &[u8]) -> Result<(), files::Fault> {
        panic!("no line adds to a file")
    }

    fn replace(&self, _: &str, _: &[u8]) -> Result<(), files::Fault> {
        panic!("no line replaces a file")
    }

    fn remove(&self, _: &str) -> Result<(), files::Fault> {
        panic!("no line removes a file")
    }

    fn rename(&self, _: &str, _: &str, _: bool) -> Result<(), files::Fault> {
        panic!("no line renames a file")
    }
}

impl Device for Services {
    fn key(&self) -> Result<u8, Error> {
        self.keys.borrow_mut().pop_front().ok_or(GONE)
    }

    fn drop_keys(&self) -> Result<(), Error> {
        Ok(())
    }

    fn log(&self, line: &[u8]) -> Result<(), Error> {
        if let Some(room) = self.room.get() {
            self.room.set(Some(room.checked_sub(1).ok_or(GONE)?));
        }
        let line = core::str::from_utf8(line).unwrap();
        self.lines.borrow_mut().push(String::from(line));
        Ok(())
    }

    fn show(&self, text: &[u8]) -> Result<(), Error> {
        self.screen.borrow_mut().extend_from_slice(text);
        Ok(())
    }
}

impl Programs for Services {
    fn output(&self) -> Option<u64> {
        Some(9)
    }

    fn release(&self, _: u64) {}

    fn read(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, files::Fault> {
        panic!("every program is in the boot archive")
    }

    fn spawn(&self, name: &str, _: &Options<'_>) -> Result<Child, Error> {
        let last = self.lines.borrow().last().cloned();
        self.note(format!("spawn {name} after {}", last.unwrap()));
        Ok(Child {
            process: 20,
            channel: 21,
        })
    }

    fn load(&self, _: &[u8], _: &Options<'_>) -> Result<Child, Error> {
        panic!("every program is in the boot archive")
    }
}

impl Client for Services {
    fn answer(&self, _: &[u8], _: Option<u64>) -> Result<(), Error> {
        self.note(String::from("answered"));
        Ok(())
    }

    fn release(&self, _: u64) {}
}

impl Lender for Services {
    fn account<'b, T: Wire<'b>>(
        &self,
        session: u64,
        request: &account::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, crate::account::Fault> {
        assert!(reply.iter().all(|byte| *byte == 0));
        Users::call(self, Some(session), request, reply, slot)
    }

    fn files<'b>(
        &self,
        _: &file::Request<'_>,
        _: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(Header, &'b [u8], Option<u64>), Error> {
        panic!("no program is lent a file")
    }

    fn network(&self) -> Option<u64> {
        None
    }
}

impl Program for Services {
    fn next(&self) -> Result<Next, Error> {
        if self.stops.take() {
            return Ok(Next::Key(Some(STOP)));
        }
        let ended = self.sends.borrow().is_empty();
        Ok(if ended { Next::End } else { Next::Request })
    }

    fn receive(&self, message: &mut [u8; MAX_MESSAGE]) -> Result<(usize, Option<u64>), Error> {
        let sent = self.sends.borrow_mut().pop_front().unwrap();
        if sent.is_empty() {
            return Err(GONE);
        }
        message[..sent.len()].copy_from_slice(&sent);
        Ok((sent.len(), None))
    }

    fn pause(&self) {
        self.note(String::from("pause"));
    }

    fn kill(&self) -> Result<u64, Error> {
        self.note(String::from("kill"));
        if self.kills.get() { Ok(0) } else { Err(GONE) }
    }

    fn ended<'r>(&self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<Ended<'r>, Error> {
        assert!(reply.iter().all(|byte| *byte == 0));
        reply.fill(7);
        let stopped = self
            .asked
            .borrow()
            .last()
            .is_some_and(|last| last == "kill");
        Ok(if stopped {
            Ended::Killed(
                Killed::default()
                    .with_cause(Cause::Stopped)
                    .with_name(Text("killed")),
            )
        } else {
            Ended::Exited(3)
        })
    }

    fn close(&self) {
        self.note(String::from("close"));
    }
}

impl Machine for Services {
    type Files = Self;
    type Installer = Self;
    type Network = Self;
    type Program = Self;

    fn files(&self) -> Self {
        self.clone()
    }

    fn installer(&self) -> Self {
        self.clone()
    }

    fn network(&self) -> Self {
        self.clone()
    }

    fn program(&self, child: Child) -> Self {
        assert_eq!((child.process, child.channel), (20, 21));
        self.clone()
    }

    fn wait_for_checks(&self) {
        self.note(String::from("checks"));
    }

    fn query<'r>(&self, path: &str, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r [u8], Error> {
        self.note(format!("kernel {path}"));
        let records = match path {
            "/sys/mem" => String::from("name=mem total=64 free=9\n"),
            "/sys/long" => "name=a\n".repeat(200),
            "/sys/slow" => return Err(GONE),
            _ => return Err(Error::NotFound),
        };
        let held = &mut reply[..records.len()];
        held.copy_from_slice(records.as_bytes());
        Ok(held)
    }
}

/// Services with a person who types `lines`.
fn desk(lines: &[&str]) -> Services {
    let services = Services::default();
    let keys = lines.iter().flat_map(|line| line.bytes().chain(*b"\r"));
    services.keys.borrow_mut().extend(keys);
    services
}

impl Services {
    fn serve(&self, mode: u64) -> Stopped {
        serve(mode, &mut Terminal::new(self.clone()), self.clone())
    }

    /// Runs the lines typed, with no disk to open, and gives what they
    /// printed.
    fn typed(&self) -> String {
        assert_eq!(self.serve(INSTALLING), Stopped::Keys);
        let lines = self.lines.borrow();
        let (ready, printed) = lines.split_first().unwrap();
        assert_eq!(ready, "shell ready, type help");
        let printed = printed.iter().filter(|line| !line.starts_with("> "));
        printed.flat_map(|line| [line, "\n"]).collect()
    }

    /// The lines typed, as the log has them.
    fn logged(&self) -> Vec<String> {
        let lines = self.lines.borrow();
        let typed = lines.iter().filter(|line| line.starts_with("> "));
        typed.cloned().collect()
    }

    fn asked(&self) -> Vec<String> {
        self.asked.borrow().clone()
    }
}

/// A mode in which the shell opens no disk and waits for no checks.
const INSTALLING: u64 = 2;

#[test]
fn each_line_goes_to_the_service_of_its_step() {
    for (line, service) in [
        ("unlock user ana\rword", "users"),
        ("set disk password\rold\rnew\rnew", "users"),
        ("new disk recovery\rold", "users"),
        ("ping 10.0.2.2:7", "net"),
        ("get net dns adkos.dev", "net"),
        ("check sys", "machine"),
        ("install disk sda --dry", "machine"),
        ("ls disk", "install"),
        ("run hello", "spawn hello after > run hello"),
        ("ls sys mem", "kernel /sys/mem"),
        ("ls", "files /"),
        ("ls /sys/mem", "files /sys/mem"),
    ] {
        let desk = desk(&[line]);
        desk.typed();
        let asked = desk.asked();
        assert_eq!(asked.first().map(String::as_str), Some(service), "{line}");
    }
}

#[test]
fn a_line_that_reaches_no_service_is_answered_by_the_shell() {
    let desk = desk(&["help", "install disk", "Fly away", "", "  "]);
    let seen = desk.typed();
    assert!(seen.starts_with(&Help::All.to_string()), "{seen}");
    assert!(
        seen.contains("\nerror: install disk takes the name"),
        "{seen}"
    );
    assert!(
        seen.contains("\nerror: Fly is not a command; type help"),
        "{seen}"
    );
    assert_eq!(desk.asked(), [""; 0]);
    assert_eq!(desk.logged(), ["> help", "> install disk", "> Fly away"]);
}

#[test]
fn the_mode_of_the_boot_says_what_comes_before_the_first_prompt() {
    let unreachable = "error: the users service could not be reached";
    let test = "test mode, not secure: for diagnosis only; disks and accounts stay closed";
    for (mode, asked, before) in [
        (
            0,
            &["users"][..],
            &[unreachable, "the disk stays closed"][..],
        ),
        (1, &["checks"], &[test, "running the checks"]),
        (2, &[], &[]),
        (u64::MAX, &[], &[]),
    ] {
        let desk = desk(&[]);
        let ended = desk.serve(mode);
        assert_eq!((ended, desk.asked()), (Stopped::Keys, owned(asked)));
        assert_eq!(
            *desk.lines.borrow(),
            [before, &["shell ready, type help"]].concat()
        );
    }
}

fn owned(asked: &[&str]) -> Vec<String> {
    asked.iter().map(ToString::to_string).collect()
}

#[test]
fn the_shell_ends_when_its_keys_or_its_log_do() {
    let ends = |mode, lines: &[&str], room| {
        let desk = desk(lines);
        desk.room.set(room);
        desk.serve(mode) as u64
    };
    for mode in 0..3 {
        assert_eq!(ends(mode, &[], Some(0)), 1, "{mode}");
        assert_eq!(ends(mode, &[], None), 2, "{mode}");
    }
    assert_eq!(ends(INSTALLING, &["", "cd /apps"], Some(1)), 3);
    for line in ["fly away", "ls sys mem", "ls disk", "run hello"] {
        assert_eq!(ends(INSTALLING, &[line], Some(1)), 3, "{line}");
        assert_eq!(ends(INSTALLING, &[line], Some(2)), 3, "{line}");
        assert_eq!(ends(INSTALLING, &[line], None), 2, "{line}");
    }
}

/// The request of a program for the start of the item it was lent.
fn get() -> Vec<u8> {
    let request = file::Request::Get(file::GetRequest::default());
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = request
        .encode(1, file::SINCE, &mut bytes, &mut [0])
        .unwrap();
    Vec::from(&bytes[..len])
}

#[test]
fn an_unlocked_account_lasts_until_it_is_locked_and_is_lent_only_with_a_file_of_theirs() {
    for (lines, reached) in [
        (&["run hello with ~/note"][..], true),
        (&["run hello"], false),
        (&["lock user ana", "run hello with ~/note"], false),
    ] {
        let lines = [&["unlock user ana", "word"], lines].concat();
        let desk = desk(&lines);
        desk.sends.borrow_mut().push_back(get());
        assert!(desk.typed().ends_with("exited code=3\n"));
        let lent = desk.asked().contains(&String::from("users on 40"));
        assert_eq!(lent, reached, "{lines:?}");
        assert!(desk.asked().contains(&String::from("answered")));
    }
}

#[test]
fn a_program_is_served_until_it_ends_and_then_closed() {
    let desk = desk(&["run hello", "run hello"]);
    desk.sends.borrow_mut().extend([get(), Vec::new(), get()]);
    assert_eq!(desk.typed(), "exited code=3\nexited code=3\n");
    let spawned = "spawn hello after > run hello";
    let served = ["answered", "pause", "answered", "close"];
    let expected = [&[spawned][..], &served, &[spawned, "close"]].concat();
    assert_eq!(desk.asked(), expected);
}

#[test]
fn a_program_is_said_to_be_stopped_only_when_the_shell_killed_it() {
    for (kills, said) in [(true, "stopped\n"), (false, "killed killed\n")] {
        let desk = desk(&["run hello"]);
        desk.stops.set(true);
        desk.kills.set(kills);
        assert_eq!(desk.typed(), said);
        assert_eq!(desk.asked()[1..], ["kill", "close"]);
    }
}

#[test]
fn a_secret_typed_on_a_line_reaches_neither_the_log_nor_the_history() {
    const UP: &str = "\x1b[A";
    let desk = desk(&["run hello", "unlock user ana hunter2", UP]);
    desk.typed();
    let logged = desk.logged();
    assert!(!logged.concat().contains("hunter2"), "{logged:?}");
    assert_eq!([&*logged[0], &*logged[2]], ["> run hello"; 2]);
    assert_eq!(logged.len(), 3);
}

#[test]
fn the_current_directory_lasts_from_one_line_to_the_next() {
    let desk = desk(&["cd /apps", "ls", "ls sys mem > mem"]);
    desk.typed();
    assert!(desk.asked().contains(&String::from("files /apps")));
    assert!(desk.files.borrow().contains_key("/apps/mem"));
}

#[test]
fn a_dry_line_changes_nothing() {
    let desk = desk(&["rm user ana --dry", "ls sys mem --dry > /mem"]);
    desk.files
        .borrow_mut()
        .insert(String::from("/mem"), Vec::new());
    let seen = desk.typed();
    assert_eq!(seen.matches("--dry: nothing changed").count(), 2, "{seen}");
    assert!(desk.files.borrow()["/mem"].is_empty());
    assert!(!desk.asked().concat().contains("users"));
}

#[test]
fn a_file_of_the_user_is_read_on_their_session_and_its_text_is_not_logged() {
    let desk = desk(&[
        "unlock user ana",
        "word",
        "set ~/note text=secret",
        "rm ~/note",
    ]);
    desk.typed();
    let asked = desk.asked();
    let on_session = asked.iter().filter(|asked| *asked == "users on 40").count();
    assert_eq!(on_session, 2, "{asked:?}");
    let lines = desk.lines.borrow().concat();
    assert!(lines.contains("> set ~/note"), "{lines}");
    assert!(!lines.contains("secret"), "{lines}");
}

#[test]
fn help_on_a_file_asks_for_no_file() {
    let desk = desk(&["help /a"]);
    desk.typed();
    assert!(!desk.asked().concat().contains("files"));
}

#[test]
fn records_of_the_kernel_are_shown_or_saved() {
    let desk = desk(&["ls sys mem", "ls sys mem > /mem", "get /mem"]);
    let seen = desk.typed();
    assert_eq!(seen.matches("64").count(), 2, "{seen}");
    let saved = desk.files.borrow().get("/mem").cloned();
    assert!(saved.is_some_and(|saved| !saved.is_empty()), "{seen}");
}

#[test]
fn a_question_the_kernel_does_not_answer_says_why() {
    for (line, why) in [
        ("ls sys none", "error: the kernel has no such record"),
        ("ls sys slow", "error: the kernel did not answer the query"),
    ] {
        let seen = desk(&[line]).typed();
        assert!(seen.contains(why), "{line}: {seen}");
    }
}

#[test]
fn a_file_is_shown_whole_and_records_only_up_to_the_most() {
    let desk = desk(&["get /long", "ls sys long"]);
    let long = "name=a\n".repeat(200);
    desk.files
        .borrow_mut()
        .insert(String::from("/long"), Vec::from(long.as_bytes()));
    let seen = desk.typed();
    assert_eq!(seen.matches("name=a\n").count(), 200, "{seen}");
    let many = format!("\nerror: {}\n", adkos_shell::Error::TooManyRecords);
    assert!(seen.ends_with(&many), "{seen}");
}

#[test]
fn a_file_or_a_disk_that_is_not_there_says_why() {
    let gone = "error: not found\n";
    let explained = files::explain(NOT_FOUND);
    let seen = desk(&["get /none"]).typed();
    assert!(
        seen.ends_with(&gone.replace("not found", explained)),
        "{seen}"
    );
    let seen = desk(&["ls disk"]).typed();
    assert_eq!(seen, format!("error: {}\n", install_steps::UNLISTED));
}

#[test]
fn an_entry_keeps_its_name_its_kind_and_its_size() {
    for (kind, taken) in [
        (files::Kind::File, Kind::File),
        (files::Kind::Directory, Kind::Directory),
    ] {
        let about = files::About::default().with_kind(kind).with_size(9);
        let expected = Entry {
            name: "notes",
            kind: taken,
            size: 9,
        };
        assert_eq!(entry("notes", &about), expected);
    }
}

/// Gives a file of `len` bytes, 1000 at a time.
fn holding(len: usize) -> impl Fn(u64, &mut Vec<u8>) -> Result<usize, files::Fault> {
    move |offset, into| {
        let left = len.saturating_sub(usize::try_from(offset).unwrap());
        let given = left.min(1000);
        into.extend(vec![7; given]);
        Ok(given)
    }
}

#[test]
fn a_file_is_read_whole_up_to_the_largest() {
    for len in [0, 1, 1000, 1001, LARGEST] {
        let whole = read(|| Ok(3), holding(len));
        assert_eq!(whole.map(|bytes| bytes.len()), Ok(len));
    }
    let large = Err(files::Fault::Channel(Error::NoMemory));
    for len in [LARGEST + 1, 10 * LARGEST, usize::MAX] {
        assert_eq!(read(|| Ok(3), holding(len)), large, "{len}");
    }
}

#[test]
fn a_file_that_fails_is_not_read() {
    let fault = files::Fault::Failed(NOT_FOUND);
    assert_eq!(read(|| Ok(3), |_, _| Err(fault)), Err(fault));
    assert_eq!(read(|| Err(fault), holding(1)), Err(fault));
}

#[test]
fn a_file_with_other_bytes_put_in_its_place_is_read_again() {
    let (versions, reads) = (Cell::new(0), Cell::new(0));
    let read_until = |last: u64| {
        versions.set(0);
        reads.set(0);
        let version = || {
            versions.set(versions.get() + 1);
            Ok(versions.get().min(last))
        };
        read(version, |offset, into| {
            reads.set(reads.get() + 1);
            holding(1)(offset, into)
        })
    };
    assert_eq!(read_until(4), Ok(vec![7]));
    assert_eq!(reads.get(), 3 * 2);
    let busy = files::Refusal::Directory(Failure::Busy);
    assert_eq!(read_until(u64::MAX), Err(files::Fault::Failed(busy)));
    assert_eq!(reads.get(), TRIES * 2);
}

#[test]
fn a_listing_is_in_order_and_what_was_found_is_told_when_it_fails() {
    let found = |names: &[&str]| {
        let entries = names
            .iter()
            .map(|name| (String::from(*name), files::About::default()));
        entries.collect::<Vec<_>>()
    };
    for result in [Ok(()), Err(files::Fault::Channel(Error::NoMemory))] {
        let mut names = Vec::new();
        let gather = |into: &mut Vec<_>| {
            into.extend(found(&["b", "a.b", "B", "a"]));
            result
        };
        let listed = sorted(gather, &mut |entry| names.push(String::from(entry.name)));
        assert_eq!(listed, result);
        assert_eq!(names, ["B", "a", "a.b", "b"]);
    }
}

#[test]
fn a_directory_is_removed_only_once_it_is_known_to_be_one() {
    let answer = |of_file, asked: &RefCell<Vec<files::Kind>>| {
        remove_either(|kind| {
            asked.borrow_mut().push(kind);
            if kind == files::Kind::File {
                of_file
            } else {
                Ok(())
            }
        })
    };
    let failed = |failure| Err(files::Fault::Failed(files::Refusal::Directory(failure)));
    let (file, both) = (
        files::Kind::File,
        [files::Kind::File, files::Kind::Directory],
    );
    for (of_file, result, kinds) in [
        (Ok(()), Ok(()), &[file][..]),
        (failed(Failure::IsDirectory), Ok(()), &both),
        (failed(Failure::Refused), failed(Failure::Refused), &[file]),
    ] {
        let asked = RefCell::default();
        assert_eq!(answer(of_file, &asked), result);
        assert_eq!(asked.into_inner(), kinds);
    }
}
