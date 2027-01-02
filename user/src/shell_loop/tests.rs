use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::string::ToString;
use core::cell::{Cell, RefCell};

use adkos_console::{MAX_LINE, STOP};
use adkos_hid::{Held, Press};
use adkos_protocols::directory::Failure;
use adkos_protocols::time::Reading;
use adkos_protocols::{account, install, program};
use adkos_shell::help::Help;
use adkos_wire::{Handle, Text, Wire};

use super::*;
use crate::client::Client;
use crate::keys::Typed;
use crate::lending::Lender;
use crate::run_steps::Next;
use crate::{Cause, Ended, Killed, Options};

const SESSION: u64 = 40;
const NO_NETWORK: net_steps::Fault =
    net_steps::Fault::Internet(crate::protocol::Fault::Channel(Error::PeerClosed));
const GONE: Error = Error::PeerClosed;
/// What a program sends when it closes its channel instead.
const CLOSED: &[u8] = b"closed";

/// The services and the terminal's device: what they were asked, in order, and
/// the files. Every call but opening an account's session fails.
#[derive(Default, Clone)]
struct Services {
    asked: Rc<RefCell<Vec<String>>>,
    files: Rc<RefCell<BTreeMap<String, Vec<u8>>>>,
    keys: Rc<RefCell<VecDeque<Typed>>>,
    /// The lines logged, of which `room` more fit if it is limited.
    lines: Rc<RefCell<Vec<String>>>,
    room: Rc<Cell<Option<usize>>>,
    screen: Rc<RefCell<Vec<u8>>>,
    /// The time of day, if there is a service.
    now: Rc<Cell<Option<u64>>>,
    /// Whether there is no screen.
    dark: Rc<Cell<bool>>,
    /// The messages the next program sends; one with no bytes is not received.
    sends: Rc<RefCell<VecDeque<Vec<u8>>>>,
    /// Whether the shell was told of a message that it did not receive yet.
    waits: Rc<Cell<bool>>,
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
        if let account::Request::SetTime(set) = request {
            self.note(format!("time {} at {}", set.nanoseconds, set.at));
        }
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
    fn resolve(&self, _: &str) -> Result<[u8; 4], net_steps::Fault> {
        self.note(String::from("net"));
        Err(NO_NETWORK)
    }

    fn reach(&self, _: [u8; 4], _: u16) -> Result<(), net_steps::Fault> {
        self.note(String::from("net"));
        Err(NO_NETWORK)
    }

    fn set_server(&self, _: [u8; 4], _: u16) -> Result<(), net_steps::Fault> {
        self.note(String::from("net"));
        Err(NO_NETWORK)
    }

    fn lend(&self, _: crate::internet::Share) -> Option<u64> {
        None
    }

    fn clock(&self) -> u64 {
        0
    }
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
            modified: 0,
        });
        for (name, data) in &*self.files.borrow() {
            each(Entry {
                name: name.trim_start_matches('/'),
                kind: Kind::File,
                size: data.len() as u64,
                modified: 0,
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
    fn key(&self) -> Result<Typed, Error> {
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
        if self.dark.get() {
            return Err(GONE);
        }
        self.screen.borrow_mut().extend_from_slice(text);
        Ok(())
    }
}

impl Programs for Services {
    fn output(&self) -> Option<u64> {
        Some(9)
    }

    fn release(&self, handle: u64) {
        self.note(format!("release {handle}"));
    }

    fn read(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, files::Fault> {
        panic!("every program is in the boot archive")
    }

    fn open(&self, path: &str) -> Result<u64, files::Fault> {
        self.note(format!("open {path}"));
        if path == "/none" {
            return Err(files::Fault::Failed(NOT_FOUND));
        }
        Ok(60)
    }

    fn spawn(&self, name: &str, _: &Options<'_>) -> Result<Child, Error> {
        let last = self.lines.borrow().last().cloned();
        self.note(format!("spawn {name} after {}", last.unwrap()));
        if name == "none" {
            return Err(Error::NotFound);
        }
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

    fn release(&self, handle: u64) {
        self.note(format!("release {handle}"));
    }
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

    fn own(&self) -> u64 {
        21
    }

    fn channel(&self) -> Option<(u64, u64)> {
        Some((50, 51))
    }

    fn answer_on(&self, _: u64, _: &[u8], _: Option<u64>) -> Result<(), Error> {
        panic!("no program asks about its item")
    }

    fn network(&self) -> Option<u64> {
        None
    }

    fn time(&self) -> Option<Reading> {
        None
    }
}

impl Program for Services {
    fn next(&self, channels: &[u64]) -> Result<Next, Error> {
        if channels.is_empty() {
            self.note(String::from("waits for its end"));
        }
        if self.stops.take() {
            return Ok(Next::Key(Some(Typed::Byte(STOP))));
        }
        let ended = self.sends.borrow().is_empty();
        assert!(!self.waits.replace(!ended), "a message is never received");
        Ok(if ended { Next::End } else { Next::Request(21) })
    }

    fn receive(
        &self,
        channel: u64,
        message: &mut [u8; MAX_MESSAGE],
    ) -> Result<(usize, Option<u64>), Error> {
        assert_eq!(channel, 21);
        self.waits.set(false);
        let sent = self.sends.borrow_mut().pop_front().unwrap();
        if sent.is_empty() {
            return Err(Error::WouldBlock);
        }
        if sent == CLOSED {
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

    fn now(&self) -> Option<u64> {
        self.now.get()
    }

    fn clock(&self) -> u64 {
        7
    }

    fn query<'r>(&self, path: &str, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r [u8], Error> {
        self.note(format!("kernel {path}"));
        let records = match path {
            "/sys/time" => String::from("name=time ticks=7\n"),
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
    services.keys.borrow_mut().extend(keys.map(Typed::Byte));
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

#[test]
#[cfg_attr(miri, ignore = "each word reads the whole list, which takes too long")]
fn the_words_of_a_key_typed_as_a_command_are_neither_run_nor_kept() {
    let words = |between: &str| ["abstract"; 24].join(between);
    for line in [
        words(" "),
        words("/"),
        words("."),
        format!("\"{}\"", words("|")),
        format!("set notes.txt text=\"{}\"", words(" ")),
        format!("run hello with ~/a text={}", words(".")),
        format!("unlock user ana recovery {}", words(" ")),
        ["abstract"; 6].join(" "),
        format!("set notes.txt text=\"{}\"", ["abstract"; 20].join(" ")),
        ["1. Abst 2. ZOO"; 3].join("\t").replace('\t', " "),
    ] {
        let desk = desk(&[&line, "\x1b[A"]);
        let printed = desk.typed();
        assert!(
            printed.starts_with("error: nothing was done: the line has words"),
            "{printed}"
        );
        let lines = desk.lines.borrow().concat().to_lowercase();
        assert!(!lines.contains("abst") && !lines.contains("zoo"), "{lines}");
        assert!(desk.logged().is_empty(), "{line}");
        assert!(desk.asked().is_empty(), "{line}");
    }
    for line in [
        "ls | where name like *.conf* | sort name | pick name",
        "ls | where name like *note* | where kind = file | where size > 3 | sort size desc | first 3",
    ] {
        let desk = desk(&[line]);
        desk.typed();
        assert_eq!(desk.logged(), [format!("> {line}")]);
    }
    let hidden = format!("set ~/paper text=\"{}\"", words(" "));
    let desk = desk(&[&hidden]);
    desk.typed();
    assert_eq!(desk.logged(), ["> set ~/paper"]);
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
        ("erase disk sda", "install"),
        ("ls user", "users"),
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
fn a_list_of_accounts_that_cannot_be_read_is_refused_not_empty() {
    let seen = desk(&["ls user"]).typed();
    let refused = "error: the users service could not be reached";
    assert!(seen.contains(refused), "{seen}");
}

#[test]
fn the_time_is_shown_and_only_users_sets_it() {
    let desk = desk(&[
        "set sys time now=2026-12-31T14:30",
        "abc",
        "get sys time now",
    ]);
    desk.now.set(Some(60_000_000_000));
    let seen = desk.typed();
    assert!(seen.starts_with("to set the time,"), "{seen}");
    assert!(seen.ends_with("error: the users service could not be reached\n1970-01-01T00:01\n"));
    let sent = String::from("time 1798727400000000000 at 7");
    assert!(desk.asked.borrow().contains(&sent));
}

#[test]
fn without_a_time_service_only_the_ticks_are_shown() {
    assert_eq!(desk(&["get sys time ticks"]).typed(), "7\n");
}

#[test]
fn a_layout_changes_what_the_keys_write() {
    let desk = desk(&["set dev input layout=es"]);
    let key = |usage| {
        Typed::Press(Press {
            usage,
            held: Held::default(),
        })
    };
    desk.keys
        .borrow_mut()
        .extend([0x33, 0x34, 0x08, 0x28].map(key));
    let seen = desk.typed();
    assert!(
        seen.starts_with("the keyboard layout is es until the machine stops\n"),
        "{seen}"
    );
    assert_eq!(
        desk.logged(),
        ["> set dev input layout=es", "> \\u{f1}\\u{e9}"]
    );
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

/// The request of a program for what it was lent.
fn asks() -> Vec<u8> {
    let lent = program::LentRequest::default().with_name(Text(crate::app::LENT));
    let request = program::Request::Lent(lent);
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = request
        .encode(1, program::SINCE, &mut bytes, &mut [0])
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
        desk.sends.borrow_mut().push_back(asks());
        assert!(desk.typed().ends_with("exited code=3\n"));
        let lent = desk.asked().contains(&String::from("users on 40"));
        assert_eq!(lent, reached, "{lines:?}");
        assert!(desk.asked().contains(&String::from("answered")));
    }
}

#[test]
fn a_program_is_served_until_it_ends_and_then_closed() {
    let desk = desk(&["run hello", "run hello"]);
    desk.sends.borrow_mut().extend([asks(), Vec::new(), asks()]);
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
fn a_line_that_lost_a_letter_or_its_end_does_nothing_and_is_not_recalled() {
    let long = format!("rm /caf{}", " ".repeat(MAX_LINE));
    for typed in ["rm /cafe\u{301}", "rm /caf\tx", &long] {
        let desk = desk(&[typed, "\x1b[A"]);
        desk.files
            .borrow_mut()
            .insert(String::from("/caf"), Vec::new());
        let seen = desk.typed();
        assert!(desk.files.borrow().contains_key("/caf"), "{seen}");
        assert!(!seen.contains("> rm"), "{seen}");
        assert_eq!(seen.matches("error: ").count(), 1, "{seen}");
    }
}

/// A line is not a secret when the machine has no screen to show it.
#[test]
fn letters_are_typed_with_no_screen_too() {
    let desk = desk(&["new /a\u{f1}o.txt text=\u{e9}"]);
    desk.dark.set(true);
    let seen = desk.typed();
    assert!(!seen.contains("error"), "{seen}");
    assert!(desk.files.borrow().contains_key("/a\u{f1}o.txt"));
    assert_eq!(desk.logged(), ["> new /a\\u{f1}o.txt text=\\u{e9}"]);
}

/// Nor does a tab in it change the layout and run what follows.
#[test]
fn a_tab_refuses_a_line_with_no_screen_too() {
    let desk = desk(&["rm /caf\tnew /x text=a"]);
    desk.dark.set(true);
    let seen = desk.typed();
    assert!(seen.contains("the line has a tab"), "{seen}");
    assert!(desk.logged().is_empty() && desk.files.borrow().is_empty());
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
fn an_entry_keeps_its_name_and_what_is_told_of_it() {
    for (kind, taken) in [
        (files::Kind::File, Kind::File),
        (files::Kind::Directory, Kind::Directory),
    ] {
        let about = files::About::default()
            .with_kind(kind)
            .with_size(9)
            .with_modified(7);
        let expected = Entry {
            name: "notes",
            kind: taken,
            size: 9,
            modified: 7,
        };
        assert_eq!(entry("notes", &about), expected);
    }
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
fn a_lent_file_is_open_before_its_program_starts_and_closed_unless_it_took_it() {
    for (sends, closed) in [(None, Some("release 60")), (Some(asks()), None)] {
        let desk = desk(&["run hello with /docs/a"]);
        let answered = sends.as_ref().map(|_| "answered");
        desk.sends.borrow_mut().extend(sends);
        assert_eq!(desk.typed(), "exited code=3\n");
        let started = ["open /docs/a", "spawn hello after > run hello with /docs/a"];
        let expected: Vec<&str> = started
            .into_iter()
            .chain(answered)
            .chain(closed)
            .chain(["close"])
            .collect();
        assert_eq!(desk.asked(), expected);
    }
}

#[test]
fn no_program_starts_without_the_file_that_its_line_lends() {
    let desk = desk(&["run hello with /none"]);
    let explained = files::explain(NOT_FOUND);
    assert_eq!(desk.typed(), format!("error: {explained}\n"));
    assert_eq!(desk.asked(), ["open /none"]);
}

#[test]
fn a_lent_file_is_closed_when_its_program_does_not_start() {
    let desk = desk(&["run none with /docs/a"]);
    let refused = crate::unstarted(Error::NotFound);
    assert_eq!(desk.typed(), format!("error: {refused}\n"));
    let asked = desk.asked();
    assert!(asked.contains(&String::from("release 60")), "{asked:?}");
}

#[test]
fn a_program_that_closed_its_channel_is_followed_to_its_end() {
    let desk = desk(&["run hello"]);
    desk.sends.borrow_mut().push_back(Vec::from(CLOSED));
    assert_eq!(desk.typed(), "exited code=3\n");
    let spawned = "spawn hello after > run hello";
    assert_eq!(desk.asked(), [spawned, "waits for its end", "close"]);
}
