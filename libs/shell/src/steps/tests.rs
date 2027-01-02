extern crate std;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use core::fmt::{self, Write};

use super::{Asks, Entry, Failed, Files, Kind, LARGEST, Person, deliver, on_file};
use crate::files::{self, MAX_PATH, Place};
use crate::grammar::Line;

/// Why a call on [`Memory`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    NotFound,
    Exists,
    NotEmpty,
    IsDirectory,
    NotDirectory,
    /// A directory moved into itself.
    Inside,
    NoMemory,
    /// The device failed, as [`Memory::broken`] asked.
    Device,
}

/// Files in memory that answer as the files service does: a listing of a
/// file is the file itself, and a rename replaces a file, never a directory,
/// and moves none into itself.
#[derive(Default)]
struct Memory {
    /// Every path, with the bytes of a file or `None` for a directory.
    held: RefCell<BTreeMap<String, Option<Vec<u8>>>>,
    /// The call, by name, and the path that fail.
    broken: Cell<Option<(&'static str, &'static str)>>,
    /// When every file changed last.
    modified: Cell<u64>,
    /// The file that another program makes just before the next move.
    appears: Cell<Option<&'static str>>,
    /// Every call that changes something, in order.
    calls: RefCell<Vec<String>>,
}

impl Memory {
    fn with(held: &[(&str, Option<&str>)]) -> Self {
        let memory = Self::default();
        for (path, data) in held {
            let data = data.map(|text| text.as_bytes().to_vec());
            memory.held.borrow_mut().insert((*path).to_string(), data);
        }
        memory
    }

    fn text(&self, path: &str) -> Option<String> {
        let held = self.held.borrow();
        let bytes = held.get(path)?.as_ref()?;
        Some(String::from_utf8_lossy(bytes).into_owned())
    }

    fn paths(&self) -> Vec<String> {
        self.held.borrow().keys().cloned().collect()
    }

    fn called(&self, call: &'static str, path: &str) -> Result<(), Fault> {
        self.calls.borrow_mut().push(format!("{call} {path}"));
        self.works(call, path)
    }

    fn works(&self, call: &'static str, path: &str) -> Result<(), Fault> {
        if self.broken.get() == Some((call, path)) {
            return Err(Fault::Device);
        }
        Ok(())
    }

    fn has_directory_for(&self, path: &str) -> Result<(), Fault> {
        let within = parent(path);
        match self.held.borrow().get(within) {
            _ if within == "/" => Ok(()),
            Some(None) => Ok(()),
            Some(Some(_)) => Err(Fault::NotDirectory),
            None => Err(Fault::NotFound),
        }
    }

    fn has_room_for(&self, path: &str) -> Result<(), Fault> {
        self.has_directory_for(path)?;
        if self.held.borrow().contains_key(path) {
            return Err(Fault::Exists);
        }
        Ok(())
    }

    fn change(&self, path: &str, change: impl FnOnce(&mut Vec<u8>)) -> Result<(), Fault> {
        match self.held.borrow_mut().get_mut(path) {
            Some(Some(bytes)) => {
                change(bytes);
                Ok(())
            }
            Some(None) => Err(Fault::IsDirectory),
            None => Err(Fault::NotFound),
        }
    }

    fn has_children(&self, path: &str) -> bool {
        self.held.borrow().keys().any(|held| parent(held) == path)
    }
}

/// The directory of `path`, and `None`'s stand-in for the root itself.
fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("", "")) | None => "none",
        Some(("", _)) => "/",
        Some((parent, _)) => parent,
    }
}

impl Files for Memory {
    type Fault = Fault;

    fn each(&self, most: u32, path: &str, each: &mut dyn FnMut(Entry<'_>)) -> Result<(), Fault> {
        self.works("each", path)?;
        let held = self.held.borrow();
        let is_file = matches!(held.get(path), Some(Some(_)));
        if path != "/" && !held.contains_key(path) {
            return Err(Fault::NotFound);
        }
        let mut left = most;
        for (at, data) in held.iter() {
            let listed = if is_file {
                at == path
            } else {
                parent(at) == path
            };
            if !listed {
                continue;
            }
            left = left.checked_sub(1).ok_or(Fault::NoMemory)?;
            each(Entry {
                name: at.rsplit('/').next().unwrap(),
                kind: if data.is_some() {
                    Kind::File
                } else {
                    Kind::Directory
                },
                size: data.as_ref().map_or(0, |bytes| bytes.len() as u64),
                modified: self.modified.get(),
            });
        }
        Ok(())
    }

    fn read(&self, path: &str) -> Result<Vec<u8>, Fault> {
        self.works("read", path)?;
        match self.held.borrow().get(path) {
            Some(Some(bytes)) if bytes.len() > LARGEST => Err(Fault::NoMemory),
            Some(Some(bytes)) => Ok(bytes.clone()),
            Some(None) => Err(Fault::IsDirectory),
            None => Err(Fault::NotFound),
        }
    }

    fn about(&self, path: &str) -> Result<Option<(Kind, u64)>, Fault> {
        self.works("about", path)?;
        if path == "/" {
            return Ok(Some((Kind::Directory, 0)));
        }
        let held = self.held.borrow();
        Ok(held.get(path).map(|data| match data {
            Some(bytes) => (Kind::File, bytes.len() as u64),
            None => (Kind::Directory, 0),
        }))
    }

    fn make(&self, path: &str) -> Result<(), Fault> {
        self.called("make", path)?;
        self.has_room_for(path)?;
        self.held.borrow_mut().insert(path.to_string(), None);
        Ok(())
    }

    fn create(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        self.called("create", path)?;
        self.has_room_for(path)?;
        let data = Some(data.to_vec());
        self.held.borrow_mut().insert(path.to_string(), data);
        Ok(())
    }

    fn replace(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        self.called("replace", path)?;
        self.change(path, |bytes| *bytes = data.to_vec())
    }

    fn append(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        self.called("append", path)?;
        self.change(path, |bytes| bytes.extend_from_slice(data))
    }

    fn remove(&self, path: &str) -> Result<(), Fault> {
        self.called("remove", path)?;
        if self.has_children(path) {
            return Err(Fault::NotEmpty);
        }
        let gone = self.held.borrow_mut().remove(path);
        gone.map(drop).ok_or(Fault::NotFound)
    }

    fn rename(&self, path: &str, to: &str, replaces: bool) -> Result<(), Fault> {
        self.called("rename", path)?;
        self.has_directory_for(to)?;
        if to.starts_with(&format!("{path}/")) {
            return Err(Fault::Inside);
        }
        let theirs = self.appears.take().map(|path| (path, Vec::new()));
        let mut held = self.held.borrow_mut();
        held.extend(theirs.map(|(path, bytes)| (path.to_string(), Some(bytes))));
        if held.contains_key(to) && !replaces {
            return Err(Fault::Exists);
        }
        if matches!(held.get(to), Some(None)) {
            return Err(Fault::Exists);
        }
        let moved = held.remove(path).ok_or(Fault::NotFound)?;
        if moved.is_none() && held.contains_key(to) {
            held.insert(path.to_string(), moved);
            return Err(Fault::NotDirectory);
        }
        held.insert(to.to_string(), moved);
        Ok(())
    }
}

/// A person who answers every question the same, and what they saw.
#[derive(Default)]
struct Typist {
    seen: String,
    logged: String,
    asked: Vec<String>,
    says_yes: bool,
    log_is_full: bool,
}

impl Write for Typist {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.seen.push_str(text);
        Ok(())
    }
}

impl Asks for Typist {
    fn confirmed(&mut self, question: &str) -> Result<bool, fmt::Error> {
        self.asked.push(question.to_string());
        Ok(self.says_yes)
    }

    fn log(&mut self, line: fmt::Arguments<'_>) -> fmt::Result {
        if self.log_is_full {
            return Err(fmt::Error);
        }
        writeln!(self.logged, "{line}")
    }
}

impl Person<Fault> for Typist {
    fn fault(&mut self, fault: Fault) -> fmt::Result {
        writeln!(self.seen, "fault: {fault:?}")
    }
}

fn run_by(memory: &Memory, line: &str, here: &mut Place, person: &mut Typist) {
    let parsed = Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"));
    let asked = files::request(&parsed, here)
        .unwrap_or_else(|| panic!("{line}: not on files"))
        .unwrap_or_else(|error| panic!("{line}: {error}"));
    on_file(memory, &asked, here, person).unwrap();
}

/// What a person who answers `says_yes` sees and is asked when they type
/// `line` at the root.
fn run(memory: &Memory, line: &str, says_yes: bool) -> Typist {
    let mut person = Typist {
        says_yes,
        ..Typist::default()
    };
    run_by(memory, line, &mut Place::root(), &mut person);
    person
}

/// Two files and a directory with a file named as one of them.
fn some_files() -> Memory {
    Memory::with(&[
        ("/a", Some("one\n")),
        ("/b", Some("two\n")),
        ("/d", None),
        ("/d/a", Some("old\n")),
    ])
}

#[test]
fn a_step_over_a_file_asks_and_changes_nothing_without_a_yes() {
    for (line, question, touched) in [
        ("rm a", "remove it", "/a\n"),
        ("set a text=new", "replace it", "/a\n"),
        ("cp a b", "replace it", "/b\n"),
        ("mv a b", "replace it", "/b\n"),
        ("cp a d", "replace it", "/d/a\n"),
        ("mv a d", "replace it", "/d/a\n"),
        ("ls > a", "replace it", "/a\n"),
        ("get b > a", "replace it", "/a\n"),
    ] {
        let memory = some_files();
        let person = run(&memory, line, false);
        assert_eq!(person.asked, [question], "{line}");
        assert_eq!(person.seen, touched, "{line}");
        assert!(memory.calls.borrow().is_empty(), "{line}");

        let person = run(&memory, line, true);
        assert_eq!(person.seen, format!("{touched}ok\n"), "{line}");
        assert!(!memory.calls.borrow().is_empty(), "{line}");
    }
}

#[test]
fn a_dry_step_shows_what_it_touches_and_changes_nothing() {
    for (line, seen) in [
        ("rm a --dry", "/a\n--dry: nothing changed\n"),
        ("cp a b --dry --force", "/b\n--dry: nothing changed\n"),
        ("cp a new --dry", "/new\n--dry: nothing changed\n"),
        ("get a --dry > b", "/b\n--dry: nothing changed\n"),
    ] {
        let memory = some_files();
        let person = run(&memory, line, true);
        assert_eq!(person.seen, seen, "{line}");
        assert!(person.asked.is_empty(), "{line}");
        assert!(memory.calls.borrow().is_empty(), "{line}");
    }
}

#[test]
fn a_forced_step_is_recorded_and_stops_when_it_cannot_be() {
    let memory = some_files();
    let mut person = Typist {
        log_is_full: true,
        ..Typist::default()
    };
    run_by(&memory, "rm a --force", &mut Place::root(), &mut person);
    assert_eq!(person.seen, "error: --force could not be recorded\n");
    assert!(memory.calls.borrow().is_empty());

    let person = run(&memory, "rm a --force", false);
    assert_eq!(person.seen, "ok\n");
    assert!(person.asked.is_empty());
    assert_eq!(
        person.logged,
        "audit: --force: remove it without asking: /a\n"
    );
    assert_eq!(memory.text("/a"), None);
}

#[test]
fn a_step_that_replaces_nothing_does_not_ask() {
    let memory = some_files();
    for (line, path, text) in [
        ("new n", "/n", ""),
        ("new t text=words", "/t", "words"),
        ("set s text=hello", "/s", "hello"),
        ("cp b d", "/d/b", "two\n"),
        ("cp b c", "/c", "two\n"),
        ("mv c e", "/e", "two\n"),
        ("get a > f", "/f", "one\n"),
        ("get b --append > f", "/f", "one\ntwo\n"),
        ("get b --append > g", "/g", "two\n"),
    ] {
        let person = run(&memory, line, false);
        assert_eq!(person.seen, "ok\n", "{line}");
        assert!(person.asked.is_empty(), "{line}");
        assert_eq!(memory.text(path).as_deref(), Some(text), "{line}");
    }
    assert_eq!(memory.text("/c"), None);
    run(&memory, "new made kind=dir", false);
    assert_eq!(memory.held.borrow().get("/made"), Some(&None));
}

#[test]
fn a_target_that_is_the_file_itself_or_a_directory_is_refused_before_asking() {
    for (line, seen) in [
        ("cp a a", "error: the target is the file itself\n"),
        ("mv a ./d/../a", "error: the target is the file itself\n"),
        ("mv d/a d", "error: the target is the file itself\n"),
        ("mv d d/a", "error: the target exists\n"),
        ("mv d b", "error: the target exists\n"),
        ("set d text=new", "error: the target is a directory\n"),
        ("cp s d", "error: the target is a directory\n"),
        ("ls > d", "error: the target is a directory\n"),
        ("ls --append > d", "error: the target is a directory\n"),
    ] {
        let memory = some_files();
        memory
            .held
            .borrow_mut()
            .insert("/s".into(), Some(Vec::new()));
        memory.held.borrow_mut().insert("/d/s".into(), None);
        let person = run(&memory, line, true);
        assert_eq!(person.seen, seen, "{line}");
        assert!(person.asked.is_empty(), "{line}");
        assert!(memory.calls.borrow().is_empty(), "{line}");
    }
}

#[test]
fn a_file_that_is_missing_or_not_text_is_said() {
    let memory = some_files();
    memory
        .held
        .borrow_mut()
        .insert("/raw".into(), Some(Vec::from([0xff])));
    for (line, seen) in [
        (
            "mv none c",
            "error: no such file or directory; ls shows what is there\n",
        ),
        ("cp none c", "fault: NotFound\n"),
        ("get none", "fault: NotFound\n"),
        (
            "get raw",
            "error: the file is not text; cp copies it as it is\n",
        ),
        (
            "get raw > c",
            "error: the file is not text; cp copies it as it is\n",
        ),
        ("cd a", "error: /a is no directory\n"),
        ("cd none", "error: /none is no directory\n"),
    ] {
        assert_eq!(run(&memory, line, true).seen, seen, "{line}");
    }
    assert!(memory.calls.borrow().is_empty());
    run(&memory, "cp raw c", false);
    assert_eq!(memory.held.borrow()["/c"], Some(Vec::from([0xff])));
}

#[test]
fn cd_moves_only_into_a_directory() {
    let memory = some_files();
    let mut here = Place::root();
    let mut person = Typist::default();
    run_by(&memory, "cd d", &mut here, &mut person);
    assert_eq!(here.as_str(), "/d");
    run_by(&memory, "get a", &mut here, &mut person);
    assert_eq!(person.seen, "old\n");
    run_by(&memory, "cd a", &mut here, &mut person);
    assert_eq!(here.as_str(), "/d");
    run_by(&memory, "cd ..", &mut here, &mut person);
    assert_eq!(here.as_str(), "/");
    memory.broken.set(Some(("about", "/d")));
    run_by(&memory, "cd d", &mut here, &mut person);
    assert_eq!(here.as_str(), "/");
}

#[test]
fn ls_shows_when_each_file_changed_and_finds_by_it() {
    let memory = some_files();
    memory.modified.set(1_796_565_729_000_000_000);
    for (line, seen) in [
        (
            "ls a",
            "name  kind  size  modified\na     file  4     2026-12-06T14:02\n",
        ),
        ("ls | where modified > 2026-12-06 | count", "count=3\n"),
        ("ls | where modified > 2026-12-07 | count", "count=0\n"),
    ] {
        assert_eq!(run(&memory, line, false).seen, seen, "{line}");
    }
}

#[test]
fn ls_shows_a_directory_or_the_file_itself() {
    let memory = some_files();
    for (line, seen) in [
        (
            "ls",
            "name  kind  size\na     file  4\nb     file  4\nd     dir   0\n",
        ),
        ("ls a", "name  kind  size\na     file  4\n"),
        ("ls | where kind = dir | pick name", "name\nd\n"),
    ] {
        assert_eq!(run(&memory, line, false).seen, seen, "{line}");
    }
}

#[test]
fn a_replacement_that_fails_leaves_the_file_as_it_was() {
    for line in ["cp a b", "set b text=new", "get a > b"] {
        let memory = some_files();
        memory.broken.set(Some(("replace", "/b")));
        let person = run(&memory, line, true);
        assert_eq!(person.seen, "/b\nfault: Device\n", "{line}");
        assert_eq!(*memory.calls.borrow(), ["replace /b"], "{line}");
    }
}

#[test]
fn a_pattern_never_removes_a_file_to_move_a_directory_there() {
    let memory = some_files();
    memory
        .held
        .borrow_mut()
        .insert("/d/d".into(), Some(b"kept".to_vec()));
    let person = run(&memory, "mv * d", true);
    assert!(
        person.seen.ends_with("done for 2 of 3\n"),
        "{}",
        person.seen
    );
    assert_eq!(memory.text("/d/d").as_deref(), Some("kept"));
    assert_eq!(memory.held.borrow().get("/d"), Some(&None));
}

/// A person at whose question another program makes `/d/b`.
struct Raced<'a>(&'a Memory, Typist);

impl Write for Raced<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.1.write_str(text)
    }
}

impl Asks for Raced<'_> {
    fn confirmed(&mut self, _: &str) -> Result<bool, fmt::Error> {
        let theirs = Some(b"theirs".to_vec());
        self.0.held.borrow_mut().insert("/d/b".into(), theirs);
        Ok(true)
    }

    fn log(&mut self, line: fmt::Arguments<'_>) -> fmt::Result {
        self.1.log(line)
    }
}

impl Person<Fault> for Raced<'_> {
    fn fault(&mut self, fault: Fault) -> fmt::Result {
        self.1.fault(fault)
    }
}

#[test]
fn a_file_that_appears_after_the_question_is_not_replaced() {
    for verb in ["cp", "mv"] {
        let memory = some_files();
        let line = format!("{verb} * d");
        let mut here = Place::root();
        memory.held.borrow_mut().remove("/d/a");
        memory
            .held
            .borrow_mut()
            .insert("/d/d".into(), Some(Vec::new()));
        let asked = files::request(&Line::parse(&line).unwrap(), &here)
            .unwrap()
            .unwrap();
        let mut person = Raced(&memory, Typist::default());
        on_file(&memory, &asked, &mut here, &mut person).unwrap();
        assert!(
            person.1.seen.contains("/b: error: the target exists\n"),
            "{line}: {}",
            person.1.seen
        );
        assert_eq!(memory.text("/d/b").as_deref(), Some("theirs"), "{line}");
        assert_eq!(memory.text("/d/a").as_deref(), Some("one\n"), "{line}");
    }
}

#[test]
fn a_file_that_appears_as_another_is_moved_there_is_not_replaced() {
    let memory = some_files();
    memory.appears.set(Some("/c"));
    let person = run(&memory, "mv a c", true);
    assert_eq!(person.seen, "fault: Exists\n");
    assert_eq!(memory.text("/a").as_deref(), Some("one\n"));
    assert_eq!(memory.text("/c").as_deref(), Some(""));
}

#[test]
fn a_pattern_shows_what_it_matches_and_acts_on_all_of_it() {
    let memory = Memory::with(&[
        ("/a.log", Some("1")),
        ("/b.log", Some("2")),
        ("/keep", Some("3")),
    ]);
    let person = run(&memory, "rm *.log", false);
    assert_eq!(person.asked, ["remove them"]);
    assert_eq!(person.seen, "/a.log\n/b.log\n2 match\n");
    assert!(memory.calls.borrow().is_empty());

    let person = run(&memory, "rm *.log", true);
    assert_eq!(person.seen, "/a.log\n/b.log\n2 match\ndone for 2 of 2\n");
    assert_eq!(memory.paths(), ["/keep"]);

    let person = run(&memory, "rm *.log", true);
    assert_eq!(person.seen, "error: nothing in / matches\n");
    assert!(person.asked.is_empty());
}

#[test]
fn a_pattern_goes_on_past_an_entry_that_fails() {
    let memory = Memory::with(&[
        ("/a.log", Some("1")),
        ("/b.log", Some("2")),
        ("/c.log", Some("3")),
    ]);
    memory.broken.set(Some(("remove", "/b.log")));
    let person = run(&memory, "rm *.log --force", false);
    assert_eq!(
        person.seen,
        "/a.log\n/b.log\n/c.log\n3 match\n/b.log: fault: Device\ndone for 2 of 3\n"
    );
    assert_eq!(memory.paths(), ["/b.log"]);
}

#[test]
fn a_pattern_copies_and_moves_into_another_directory() {
    let memory = some_files();
    memory
        .held
        .borrow_mut()
        .insert("/d/other".into(), Some(Vec::new()));
    let person = run(&memory, "cp * d", false);
    assert_eq!(person.asked, ["replace them"]);
    assert_eq!(
        person.seen,
        "/a\n/b\n/d\n3 match\n1 of them replace a file in /d\n"
    );
    assert!(memory.calls.borrow().is_empty());

    memory.held.borrow_mut().remove("/d/a");
    let person = run(&memory, "mv * d", false);
    assert!(person.asked.is_empty());
    assert!(
        person
            .seen
            .ends_with("/d: fault: Inside\ndone for 2 of 3\n"),
        "{}",
        person.seen
    );
    assert_eq!(memory.text("/d/a").as_deref(), Some("one\n"));
    assert_eq!(memory.text("/d/b").as_deref(), Some("two\n"));
    assert_eq!(memory.text("/a"), None);

    for (line, seen) in [
        ("cp d/* d", "error: /d is where they are\n"),
        ("cp d/* none", "error: /none is no directory\n"),
        ("cp d/* d/a", "error: /d/a is no directory\n"),
    ] {
        memory.calls.borrow_mut().clear();
        let person = run(&memory, line, true);
        assert!(person.seen.ends_with(seen), "{line}: {}", person.seen);
        assert!(memory.calls.borrow().is_empty(), "{line}");
    }
}

#[test]
fn a_pattern_skips_names_it_cannot_act_on() {
    let long = "n".repeat(MAX_PATH);
    let memory = Memory::with(&[("/ok", Some("1"))]);
    memory
        .held
        .borrow_mut()
        .insert(format!("/{long}"), Some(Vec::new()));
    let person = run(&memory, "rm *", true);
    assert_eq!(
        person.seen,
        "1 skipped: not one name, or a path too long\n/ok\n1 match\ndone for 1 of 1\n"
    );
    let person = run(&memory, "rm *", true);
    assert_eq!(
        person.seen,
        "error: in / only names that cannot be acted on match\n"
    );
    assert_eq!(memory.paths().len(), 1);
}

#[test]
fn a_name_cannot_break_its_line() {
    let memory = Memory::with(&[("/a\nok", Some("1"))]);
    let person = run(&memory, "rm *", false);
    assert_eq!(person.seen.lines().count(), 2, "{}", person.seen);
}

#[test]
fn an_answer_too_large_to_save_writes_nothing() {
    let saved = |text: &str| {
        let memory = Memory::with(&[("/a", Some("old"))]);
        let mut person = Typist {
            says_yes: true,
            ..Typist::default()
        };
        let here = Place::root();
        let asked = files::request(&Line::parse("ls > a").unwrap(), &here)
            .unwrap()
            .unwrap();
        deliver(&memory, asked.save, asked.care, &here, &mut person, |out| {
            out.write_str(text)
                .map_err(|_| Failed::Shown(crate::Error::Output))
        })
        .unwrap();
        (memory, person.seen)
    };
    let fits = "a".repeat(LARGEST);
    let (memory, seen) = saved(&fits);
    assert_eq!(seen, "/a\nok\n");
    assert_eq!(memory.held.borrow()["/a"].as_deref(), Some(fits.as_bytes()));

    let (memory, seen) = saved(&"a".repeat(LARGEST + 1));
    assert_eq!(
        seen,
        format!("error: the answer is larger than {LARGEST} bytes\n")
    );
    assert!(memory.calls.borrow().is_empty());
}

#[test]
#[cfg_attr(miri, ignore = "makes thousands of files, minutes under Miri")]
fn a_directory_with_too_many_entries_is_refused_whole() {
    for count in [
        super::MAX_LISTED,
        super::MAX_LISTED + 1,
        10 * super::MAX_LISTED,
    ] {
        let memory = Memory::default();
        for number in 0..count {
            let path = format!("/{number}");
            memory.held.borrow_mut().insert(path, Some(Vec::new()));
        }
        let person = run(&memory, "rm 1* --dry", false);
        let whole = count == super::MAX_LISTED;
        assert_eq!(person.seen == "fault: NoMemory\n", !whole, "{count}");
        assert_eq!(person.seen.contains(" match\n"), whole, "{count}");
    }
}

#[test]
fn a_directory_is_listed_whole_with_the_names_as_they_are() {
    let names: Vec<String> = (0..200).map(|index| format!("/file {index}")).collect();
    let mut entries: Vec<(&str, Option<&str>)> =
        names.iter().map(|name| (name.as_str(), Some(""))).collect();
    entries.push(("/x size=9", Some("four")));
    let memory = Memory::with(&entries);
    assert_eq!(run(&memory, "ls | count", false).seen, "count=201\n");
    let found = run(&memory, "ls x* --json", false).seen;
    assert_eq!(
        found,
        "[\n{\"name\":\"x size=9\",\"kind\":\"file\",\"size\":\"4\"}\n]\n"
    );
}

/// A server's folder, with directories below and a file that is not text.
fn a_server() -> Memory {
    Memory::with(&[
        ("/srv", None),
        ("/srv/web.conf", Some("port 80\ntimeout 30\n")),
        ("/srv/conf", None),
        (
            "/srv/conf/db.conf",
            Some("# timeout of a query\r\nTIMEOUT 5"),
        ),
        ("/srv/conf/old", None),
        ("/srv/conf/old/a b.conf", Some("timeout=1")),
        ("/srv/logs", None),
        ("/srv/logs/web.log", Some("no match")),
    ])
}

#[test]
fn deep_lists_every_level_below_with_the_path_of_each() {
    let memory = a_server();
    let shown = |line| run(&memory, line, false).seen;
    assert_eq!(
        shown("ls /srv --deep | where name like *.conf | pick path"),
        "path\n/srv/web.conf\n/srv/conf/db.conf\n/srv/conf/old/a b.conf\n"
    );
    assert_eq!(shown("ls /srv/*.conf --deep | count"), "count=3\n");
    assert_eq!(shown("ls /srv | count"), "count=3\n");
    assert_eq!(
        shown("ls /srv --deep | sort size desc | first 1 | pick name size"),
        "name     size\ndb.conf  31\n"
    );
    assert_eq!(
        shown("ls /srv/web.conf --deep"),
        "name      kind  size  path\nweb.conf  file  19    /srv/web.conf\n"
    );
    assert_eq!(shown("ls /none --deep"), "fault: NotFound\n");
}

#[test]
#[cfg_attr(miri, ignore = "makes thousands of files, minutes under Miri")]
fn a_walk_ends_at_the_most_entries_whatever_their_depth() {
    let most = usize::try_from(super::MAX_LISTED).unwrap();
    for (files, whole) in [(most - 2, true), (most - 1, false), (10 * most, false)] {
        let names: Vec<String> = (0..files).map(|index| format!("/a/b/{index}")).collect();
        let mut entries: Vec<(&str, Option<&str>)> = vec![("/a", None), ("/a/b", None)];
        entries.extend(names.iter().map(|name| (name.as_str(), Some("x"))));
        let memory = Memory::with(&entries);
        for line in ["ls --deep | count", "grep x --deep | count"] {
            let seen = run(&memory, line, false).seen;
            assert_eq!(seen.starts_with("count="), whole, "{files} {line}: {seen}");
            assert_eq!(seen.starts_with("error: more than 4096 entries"), !whole);
        }
    }
}

#[test]
fn grep_finds_the_lines_that_hold_a_text() {
    let memory = a_server();
    let shown = |line| run(&memory, line, false).seen;
    assert_eq!(
        shown("grep timeout /srv --deep"),
        "path                    line  text\n\
         /srv/web.conf           2     timeout 30\n\
         /srv/conf/db.conf       1     # timeout of a query\n\
         /srv/conf/old/a b.conf  1     timeout=1\n"
    );
    assert_eq!(shown("grep timeout /srv | count"), "count=1\n");
    assert_eq!(
        shown("grep \"of a\" /srv/conf/db.conf --json | pick line text"),
        "[\n{\"line\":\"1\",\"text\":\"# timeout of a query\"}\n]\n"
    );
    assert_eq!(shown("grep timeout /srv/d* --deep | count"), "count=1\n");
    assert_eq!(shown("grep nothing /srv --deep"), "");
    assert_eq!(shown("grep x /none"), "fault: NotFound\n");
    assert_eq!(shown("grep port /srv > /found"), "ok\n");
    assert!(memory.text("/found").unwrap().contains("port 80"));
}

#[test]
fn grep_says_what_it_did_not_read_and_passes_over_what_is_not_text() {
    let large = "a".repeat(LARGEST + 1);
    let memory = Memory::with(&[("/large", Some(&large)), ("/small", Some("one\ntwo a"))]);
    memory
        .held
        .borrow_mut()
        .insert("/bytes".into(), Some(b"\xffa\nplain a\n\x00\xfe".to_vec()));
    let seen = run(&memory, "grep a | pick path line", false).seen;
    assert_eq!(
        seen,
        "path    line\n/bytes  2\n/small  2\n\
         note: 1 not read: closed to the shell, damaged, over 1048576 bytes or too deep\n"
    );
}

#[test]
#[cfg_attr(miri, ignore = "finds thousands of lines, minutes under Miri")]
fn grep_finds_at_most_max_found_lines() {
    for (lines, whole) in [
        (super::MAX_FOUND, true),
        (super::MAX_FOUND + 1, false),
        (10 * super::MAX_FOUND, false),
    ] {
        let memory = Memory::with(&[("/a", Some(&"x\n".repeat(lines)))]);
        let seen = run(&memory, "grep x | count", false).seen;
        if whole {
            assert_eq!(seen, format!("count={lines}\n"));
        } else {
            assert!(seen.starts_with("error: more than 4096 lines"), "{seen}");
        }
    }
    let half = "x".repeat(LARGEST / 2 - "/a".len());
    for (more, whole) in [("", true), ("x", false)] {
        let long = format!("{half}{more}");
        let memory = Memory::with(&[("/a", Some(&half)), ("/b", Some(&long))]);
        let seen = run(&memory, "grep x | count", false).seen;
        if whole {
            assert_eq!(seen, "count=2\n");
        } else {
            assert!(seen.starts_with("error: the answer is larger"), "{seen}");
        }
    }
}

#[test]
fn grep_of_one_file_it_cannot_read_fails_and_saves_nothing() {
    let memory = Memory::with(&[("/big", Some("a")), ("/out", Some("precious"))]);
    memory.broken.set(Some(("read", "/big")));
    let seen = run(&memory, "grep a /big --force > /out", false).seen;
    assert_eq!(seen, "fault: Device\n");
    memory.broken.set(None);
    let large = "a".repeat(LARGEST + 1);
    let memory = Memory::with(&[("/big", Some(&large)), ("/out", Some("precious"))]);
    let seen = run(&memory, "grep a /big --force > /out", false).seen;
    assert!(seen.starts_with("fault: "), "{seen}");
    assert_eq!(memory.text("/out").unwrap(), "precious");
}

#[test]
#[cfg_attr(miri, ignore = "makes thousands of files, minutes under Miri")]
fn a_closed_directory_read_last_at_the_limit_is_only_counted() {
    let most = usize::try_from(super::MAX_LISTED).unwrap();
    let names: Vec<String> = (0..most - 1).map(|index| format!("/{index}")).collect();
    let mut entries: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), Some("x")))
        .collect();
    entries.push(("/users", None));
    let memory = Memory::with(&entries);
    memory.broken.set(Some(("each", "/users")));
    let seen = run(&memory, "ls --deep | count", false).seen;
    assert_eq!(seen, format!("count={most}\nnote: 1 {NOTE}"));
}

const NOTE: &str = "not read: closed to the shell, damaged, over 1048576 bytes or too deep\n";

#[test]
fn what_cannot_be_read_below_the_start_is_left_out_and_counted() {
    let memory = Memory::with(&[
        ("/a", Some("port 80")),
        ("/srv", None),
        ("/srv/b", Some("port 81")),
        ("/users", None),
    ]);
    let shown = |line| run(&memory, line, false).seen;
    memory.broken.set(Some(("each", "/users")));
    assert_eq!(
        shown("grep port --deep | count"),
        format!("count=2\nnote: 1 {NOTE}")
    );
    assert_eq!(
        shown("ls --deep | count"),
        format!("count=4\nnote: 1 {NOTE}")
    );
    assert_eq!(shown("ls /users --deep"), "fault: Device\n");
    assert_eq!(shown("ls | count"), "count=3\n");
    memory.broken.set(Some(("read", "/a")));
    assert_eq!(
        shown("grep port --deep | pick path"),
        format!("path\n/srv/b\nnote: 1 {NOTE}")
    );
}

#[test]
fn what_no_path_reaches_is_counted() {
    let long = "d".repeat(250);
    let below = format!("/{long}/{long}");
    let file = format!("{below}/web.conf.of.the.server");
    let memory = Memory::with(&[
        (&format!("/{long}"), None),
        (&below, None),
        (&file, Some("port 80")),
    ]);
    let seen = run(&memory, "grep port --deep", false).seen;
    assert_eq!(seen, format!("note: 1 {NOTE}"));
    let seen = run(&memory, "ls --deep | count", false).seen;
    assert_eq!(seen, "count=3\n");
}

#[test]
#[cfg_attr(miri, ignore = "searches 64 MiB, minutes under Miri")]
fn grep_reads_at_most_max_searched_bytes() {
    let file = "x\n".repeat(LARGEST / 2);
    let most = usize::try_from(super::MAX_SEARCHED).unwrap() / LARGEST;
    for (files, whole) in [(most, true), (most + 1, false)] {
        let names: Vec<String> = (0..files).map(|index| format!("/{index}")).collect();
        let entries: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), Some(file.as_str())))
            .collect();
        let memory = Memory::with(&entries);
        let seen = run(&memory, "grep port | count", false).seen;
        if whole {
            assert_eq!(seen, "count=0\n");
        } else {
            assert!(
                seen.starts_with("error: the files to search hold over"),
                "{seen}"
            );
        }
    }
}

#[test]
fn a_long_path_is_shown_to_its_end() {
    let memory = Memory::with(&[
        ("/configuration-of-the-web-server", None),
        ("/configuration-of-the-web-server/a.conf", Some("port 80")),
        ("/configuration-of-the-web-server/b.conf", Some("port 80")),
    ]);
    let seen = run(&memory, "grep port --deep", false).seen;
    for name in ["server/a.conf", "server/b.conf"] {
        assert!(seen.contains(name), "{seen}");
    }
}
