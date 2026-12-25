use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::string::ToString;
use alloc::vec;
use core::cell::RefCell;

use adkos_console::MAX_LINE;
use adkos_protocols::{account, install, socket};
use adkos_shell::help::Help;
use adkos_wire::{Handle, Text, Wire};

use super::*;

const SESSION: u64 = 40;
const GONE: Error = Error::PeerClosed;

/// The services: what they were asked, in order, and the files. Every call
/// but opening an account's session fails.
#[derive(Default, Clone)]
struct Services {
    asked: Rc<RefCell<Vec<String>>>,
    files: Rc<RefCell<BTreeMap<String, Vec<u8>>>>,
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

impl Files for Services {
    type Fault = file::Fault;

    fn each(&self, _: u32, path: &str, each: &mut dyn FnMut(Entry<'_>)) -> Result<(), file::Fault> {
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

    fn read(&self, path: &str) -> Result<Vec<u8>, file::Fault> {
        let files = self.files.borrow();
        let found = files.get(path).cloned();
        found.ok_or(file::Fault::Failed(file::Failure::NotFound))
    }

    fn create(&self, path: &str, data: &[u8]) -> Result<(), file::Fault> {
        let mut files = self.files.borrow_mut();
        files.insert(String::from(path), Vec::from(data));
        Ok(())
    }

    fn make(&self, _: &str, _: bool) -> Result<(), file::Fault> {
        panic!("no line makes a file")
    }

    fn set(&self, _: &str, _: &[u8]) -> Result<(), file::Fault> {
        panic!("no line sets a file")
    }

    fn write(&self, _: &str, _: u64, _: &[u8]) -> Result<(), file::Fault> {
        panic!("no line writes to a file")
    }

    fn replace(&self, _: &str, _: &str, _: &[u8]) -> Result<(), file::Fault> {
        panic!("no line replaces a file")
    }

    fn remove(&self, _: &str) -> Result<(), file::Fault> {
        panic!("no line removes a file")
    }

    fn rename(&self, _: &str, _: &str) -> Result<(), file::Fault> {
        panic!("no line renames a file")
    }
}

/// A console at which `keys` are typed. It prints `room` pieces of text.
struct Desk {
    services: Services,
    keys: VecDeque<u8>,
    seen: String,
    logged: String,
    screen: Vec<u8>,
    shown: bool,
    room: usize,
    /// Whether what answered the last line was wiped before each prompt.
    wiped: bool,
}

fn desk(lines: &[&str]) -> Desk {
    Desk {
        services: Services::default(),
        keys: lines
            .iter()
            .flat_map(|line| line.bytes().chain(*b"\r"))
            .collect(),
        seen: String::new(),
        logged: String::new(),
        screen: Vec::new(),
        shown: true,
        room: usize::MAX,
        wiped: true,
    }
}

impl Desk {
    fn serve(&mut self, mode: u64) -> Stopped {
        let users = self.services.clone();
        serve(mode, self, users)
    }

    /// Runs the lines typed, with no disk to open, and gives what they
    /// printed.
    fn typed(&mut self) -> String {
        let ended = self.serve(INSTALLING);
        assert_eq!(ended, Stopped::Keys);
        let seen = self.seen.strip_prefix("shell ready, type help\n");
        String::from(seen.unwrap())
    }

    fn asked(&self) -> Vec<String> {
        self.services.asked.borrow().clone()
    }
}

/// A mode in which the shell opens no disk and waits for no checks.
const INSTALLING: u64 = 2;

impl Write for Desk {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.room = self.room.checked_sub(1).ok_or(fmt::Error)?;
        self.seen.push_str(text);
        Ok(())
    }
}

impl Keys for Desk {
    fn next(&mut self) -> Option<u8> {
        self.keys.pop_front()
    }

    fn echo(&mut self, bytes: &[u8]) {
        self.screen.extend_from_slice(bytes);
    }
}

impl Console for Desk {
    fn drop_pending(&mut self) -> Result<(), Error> {
        Ok(())
    }

    fn ask<'l>(
        &mut self,
        line: &'l mut [u8; MAX_LINE],
        shown: bool,
    ) -> Result<&'l str, fmt::Error> {
        let typed = prompt::read_line(self, line, shown).ok_or(fmt::Error)?;
        Ok(core::str::from_utf8(typed).unwrap())
    }
}

impl Person<file::Fault> for Desk {
    fn confirmed(&mut self, _: &str) -> Result<bool, fmt::Error> {
        panic!("no line asks to go on")
    }

    fn log(&mut self, line: fmt::Arguments<'_>) -> fmt::Result {
        writeln!(self.logged, "{line}")
    }

    fn fault(&mut self, fault: file::Fault) -> fmt::Result {
        say_fault(fault, self)
    }
}

impl Shell for Desk {
    type Files = Services;
    type Installer = Services;
    type Network = Services;

    fn files(&self) -> Services {
        self.services.clone()
    }

    fn installer(&self) -> Services {
        self.services.clone()
    }

    fn network(&self) -> Services {
        self.services.clone()
    }

    fn prompt(&mut self) -> bool {
        self.shown
    }

    fn wait_for_checks(&self) {
        self.services.note(String::from("checks"));
    }

    fn query<'r>(&self, path: &str, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r [u8], Error> {
        self.services.note(format!("kernel {path}"));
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

    fn run(
        &mut self,
        launch: &Launch<'_>,
        user: Option<u64>,
        reply: &mut [u8; MAX_MESSAGE],
    ) -> fmt::Result {
        self.wiped &= reply.iter().all(|byte| *byte == 0);
        reply.fill(7);
        self.services
            .note(format!("run {} for {user:?}", launch.name));
        Ok(())
    }
}

#[test]
fn each_line_goes_to_the_service_of_its_step() {
    for (line, service) in [
        ("unlock user ana\rword", "users"),
        ("do /user/ana unlock\rword", "users"),
        ("do /net/tcp/10.0.2.2:7 send hello", "net"),
        ("get /net/dns/adkos.dev", "net"),
        ("check sys", "machine"),
        ("install disk sda --dry", "machine"),
        ("ls disk", "install"),
        ("run hello", "run hello for None"),
        ("ls sys mem", "kernel /sys/mem"),
        ("ls /sys/mem", "kernel /sys/mem"),
        ("ls", "files /"),
        ("ls /file", "files /"),
    ] {
        let mut desk = desk(&[line]);
        desk.typed();
        let asked = desk.asked();
        assert_eq!(asked.first().map(String::as_str), Some(service), "{line}");
    }
}

#[test]
fn a_line_that_reaches_no_service_is_answered_by_the_shell() {
    let mut desk = desk(&["help", "install", "fly away", "", "  "]);
    let seen = desk.typed();
    assert!(seen.starts_with(&Help::All.to_string()), "{seen}");
    let install = "\nerror: the line does not follow its command's form; type install disk";
    assert!(seen.contains(install), "{seen}");
    assert!(seen.ends_with(&format!("\nerror: {}\n", adkos_shell::Error::UnknownVerb)));
    assert_eq!(desk.asked(), [""; 0]);
    assert_eq!(desk.logged, "> help\n> install\n> fly away\n");
}

#[test]
fn the_mode_of_the_boot_says_what_comes_before_the_first_prompt() {
    let ready = "shell ready, type help\n";
    for (mode, asked, before) in [
        (0, &["users"][..], "the disk stays closed\n"),
        (1, &["checks"], "running the checks\n"),
        (2, &[], ""),
        (u64::MAX, &[], ""),
    ] {
        let mut desk = desk(&[]);
        let ended = desk.serve(mode);
        assert_eq!((ended, desk.asked()), (Stopped::Keys, owned(asked)));
        assert!(desk.seen.ends_with(&format!("{before}{ready}")), "{mode}");
    }
}

fn owned(asked: &[&str]) -> Vec<String> {
    asked.iter().map(ToString::to_string).collect()
}

#[test]
fn the_shell_ends_when_its_keys_or_its_console_do() {
    let ends = |mode, lines: &[&str], room| {
        let mut desk = desk(lines);
        desk.room = room;
        desk.serve(mode) as u64
    };
    let forever = usize::MAX;
    for mode in 0..3 {
        assert_eq!(ends(mode, &[], 0), 1, "{mode}");
        assert_eq!(ends(mode, &[], forever), 2, "{mode}");
    }
    assert_eq!(ends(INSTALLING, &["fly away"], 1), 3);
    assert_eq!(ends(INSTALLING, &["ls sys mem"], 1), 3);
    assert_eq!(ends(INSTALLING, &["ls /sys/mem"], 1), 3);
    assert_eq!(ends(INSTALLING, &["run hello", ""], 1), 2);
}

#[test]
fn an_unlocked_account_and_the_directory_last_from_one_line_to_the_next() {
    let mut desk = desk(&[
        "unlock user ana",
        "word",
        "run hello with /user/ana/note",
        "run hello with /user/bob/note",
        "run hello",
        "lock user ana",
        "run hello with /user/ana/note",
        "cd /apps",
        "ls",
    ]);
    desk.typed();
    let runs = desk
        .asked()
        .into_iter()
        .filter(|asked| asked.contains("run"));
    assert_eq!(
        runs.collect::<Vec<_>>(),
        [
            "run hello for Some(40)",
            "run hello for None",
            "run hello for None",
            "run hello for None",
        ]
    );
    assert!(desk.asked().contains(&String::from("end of 40")));
    let last = desk.asked().pop();
    assert_eq!(last.as_deref(), Some("files /apps"));
    assert!(desk.wiped);
}

#[test]
fn a_secret_typed_on_a_line_reaches_neither_the_log_nor_the_history() {
    const UP: &str = "\x1b[A";
    let mut desk = desk(&["run hello", "unlock user ana hunter2", UP]);
    desk.typed();
    assert!(!desk.logged.contains("hunter2"), "{}", desk.logged);
    assert_eq!(desk.logged.matches("> run hello\n").count(), 2);
    assert_eq!(desk.logged.lines().count(), 3);
}

#[test]
fn a_line_is_echoed_only_while_the_screen_shows_it() {
    for shown in [true, false] {
        let mut desk = desk(&["run hello"]);
        desk.shown = shown;
        desk.typed();
        assert_eq!(desk.screen.starts_with(b"run hello"), shown);
    }
}

#[test]
fn records_of_the_kernel_are_shown_or_saved() {
    let mut desk = desk(&[
        "ls sys mem",
        "ls sys mem > /mem",
        "get /mem",
        "get /file/mem",
        "ls /sys/mem",
    ]);
    let seen = desk.typed();
    assert_eq!(seen.matches("64").count(), 4, "{seen}");
    let saved = desk.services.files.borrow().get("/mem").cloned();
    assert!(saved.is_some_and(|saved| !saved.is_empty()), "{seen}");
    let note = "note: type ls sys mem; the form with / goes away\n";
    assert_eq!(seen.matches(note).count(), 1, "{seen}");
}

#[test]
fn a_question_the_kernel_does_not_answer_says_why() {
    for (line, why) in [
        ("ls sys none", "error: the kernel has no such record"),
        ("ls /sys/none", "\nerror: the kernel has no such record"),
        ("ls sys slow", "error: the kernel did not answer the query"),
        (
            "ls /sys/slow",
            "\nerror: the kernel did not answer the query",
        ),
    ] {
        let seen = desk(&[line]).typed();
        assert!(seen.contains(why), "{line}: {seen}");
    }
    let seen = desk(&["ls /sys/long"]).typed();
    let many = format!("\nerror: {}\n", adkos_shell::Error::TooManyRecords);
    assert!(seen.ends_with(&many), "{seen}");
}

#[test]
fn a_file_or_a_disk_that_is_not_there_says_why() {
    let gone = "error: not found\n";
    let explained = file::explain(file::Failure::NotFound);
    let seen = desk(&["get /file/none"]).typed();
    assert!(
        seen.ends_with(&gone.replace("not found", explained)),
        "{seen}"
    );
    let seen = desk(&["ls disk"]).typed();
    assert_eq!(seen, format!("error: {}\n", install_steps::UNLISTED));
}

#[test]
fn a_fault_of_the_files_says_why() {
    let said = |fault| {
        let mut said = String::new();
        say_fault(fault, &mut said).unwrap();
        said
    };
    assert_eq!(
        said(file::Fault::Status(0x1f)),
        "error: the files service answered status 0x1f\n"
    );
    assert_eq!(
        said(file::Fault::Channel(GONE)),
        "error: no storage: the files service has ended; its last line says why\n"
    );
    assert_eq!(
        said(file::Fault::Channel(Error::NoMemory)),
        "error: the files service did not answer: NoMemory\n"
    );
}

#[test]
fn an_entry_keeps_its_name_its_kind_and_its_size() {
    for (kind, taken) in [
        (file::Kind::File, Kind::File),
        (file::Kind::Directory, Kind::Directory),
    ] {
        let found = file::Entry::default()
            .with_name(Text("notes"))
            .with_kind(kind)
            .with_size(9);
        let expected = Entry {
            name: "notes",
            kind: taken,
            size: 9,
        };
        assert_eq!(entry(&found), expected);
    }
}

/// Gives a file of `len` bytes, 1000 at a time.
fn holding(len: usize) -> impl FnMut(&str, u64, &mut Vec<u8>) -> Result<usize, file::Fault> {
    move |name, offset, into| {
        assert_eq!(name, "/hello.sig");
        let left = len.saturating_sub(usize::try_from(offset).unwrap());
        let given = left.min(1000);
        into.extend(vec![7; given]);
        Ok(given)
    }
}

#[test]
fn a_file_is_read_whole_up_to_the_largest() {
    for len in [0, 1, 1000, 1001, LARGEST] {
        let whole = read("/hello", b".sig", holding(len));
        assert_eq!(whole.map(|bytes| bytes.len()), Ok(len));
    }
    let large = Err(file::Fault::Channel(Error::NoMemory));
    for len in [LARGEST + 1, 10 * LARGEST, usize::MAX] {
        assert_eq!(read("/hello", b".sig", holding(len)), large, "{len}");
    }
}

#[test]
fn a_file_with_a_name_that_is_not_text_or_that_fails_is_not_read() {
    let never = |_: &str, _, _: &mut Vec<u8>| panic!("it has no name");
    let unnamed = Err(file::Fault::Channel(Error::BadAddress));
    assert_eq!(read("/hello", b"\xff", never), unnamed);
    let fault = file::Fault::Failed(file::Failure::NotFound);
    assert_eq!(read("/hello", b"", |_, _, _| Err(fault)), Err(fault));
}
