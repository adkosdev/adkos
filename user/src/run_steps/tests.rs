use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use core::cell::RefCell;

use adkos_console::STOP;
use adkos_protocols::directory::Failure;
use adkos_shell::files::Place;

use super::*;
use crate::Killed;

const OUTPUT: u64 = 30;
const FILE: u64 = 31;
const CHILD: Child = Child {
    process: 20,
    channel: 21,
};

/// Programs and files that are there or not, and what was asked for.
#[derive(Default)]
struct Shelf {
    full: bool,
    /// Why no program starts.
    refuses: Option<Error>,
    /// The program and the signature, each with why it cannot be read.
    files: [Option<files::Fault>; 2],
    asked: RefCell<Vec<String>>,
    released: RefCell<Vec<u64>>,
}

impl Shelf {
    fn started(&self, what: &str, options: &Options<'_>) -> Result<Child, Error> {
        self.asked.borrow_mut().push(format!(
            "{what} {} {:?} {}",
            options.arguments, options.handles, options.quota.memory
        ));
        self.refuses.map_or(Ok(CHILD), Err)
    }
}

fn killed(cause: Cause) -> Ended<'static> {
    let fault = Killed::default().with_cause(cause);
    Ended::Killed(fault.with_name(adkos_wire::Text("by a test")))
}

impl Programs for Shelf {
    fn output(&self) -> Option<u64> {
        (!self.full).then_some(OUTPUT)
    }

    fn release(&self, handle: u64) {
        self.released.borrow_mut().push(handle);
    }

    fn read(&self, path: &str, suffix: &[u8]) -> Result<Vec<u8>, files::Fault> {
        assert_eq!(path, "/apps/tool");
        let (fault, bytes) = if suffix == b".sig" {
            (self.files[1], "+signature")
        } else {
            assert!(suffix.is_empty());
            (self.files[0], "image")
        };
        fault.map_or_else(|| Ok(Vec::from(bytes)), Err)
    }

    fn open(&self, path: &str) -> Result<u64, files::Fault> {
        self.asked.borrow_mut().push(format!("open {path}"));
        self.files[0].map_or(Ok(FILE), Err)
    }

    fn spawn(&self, name: &str, options: &Options<'_>) -> Result<Child, Error> {
        self.started(name, options)
    }

    fn load(&self, image: &[u8], options: &Options<'_>) -> Result<Child, Error> {
        self.started(core::str::from_utf8(image).unwrap(), options)
    }
}

fn launch(name: &str) -> Launch<'_> {
    let program = if name.starts_with('/') {
        run::Program::File(Place::root().join(name).unwrap())
    } else {
        run::Program::Named(name)
    };
    Launch {
        program,
        argument: u64::MAX,
        grant: None,
        memory: (4 << 20) - 1,
    }
}

#[test]
fn a_program_starts_with_its_argument_output_and_memory() {
    for (name, image) in [("hello", "hello"), ("/apps/tool", "image+signature")] {
        let shelf = Shelf::default();
        assert_eq!(start(&shelf, &launch(name)), Ok(CHILD));
        let expected = format!("{image} {} [30] 4194304", u64::MAX);
        assert_eq!(*shelf.asked.borrow(), [expected]);
        assert!(shelf.released.borrow().is_empty());
    }
}

#[test]
fn a_program_that_does_not_start_leaves_no_handle_behind() {
    let refused = Shelf {
        refuses: Some(Error::NotFound),
        ..Shelf::default()
    };
    let missing = files::Fault::Failed(files::Refusal::Directory(Failure::NotFound));
    let lost = files::Fault::Channel(Error::PeerClosed);
    let unread = |files| Shelf {
        files,
        ..Shelf::default()
    };
    let not_found = files::explain(files::Refusal::Directory(Failure::NotFound));
    let not_handed = "the files service did not hand over the program";
    for (shelf, name, why, asked) in [
        (&refused, "hello", unstarted(Error::NotFound), 1),
        (&refused, "/apps/tool", unstarted(Error::NotFound), 2),
        (&unread([Some(missing), None]), "/apps/tool", not_found, 0),
        (&unread([None, Some(missing)]), "/apps/tool", not_found, 0),
        (&unread([None, Some(lost)]), "/apps/tool", not_handed, 0),
    ] {
        shelf.released.borrow_mut().clear();
        assert_eq!(start(shelf, &launch(name)), Err(why));
        assert_eq!(shelf.asked.borrow().len(), asked);
        assert_eq!(*shelf.released.borrow(), [OUTPUT]);
    }
}

#[test]
fn a_program_needs_a_handle_for_its_output() {
    let shelf = Shelf {
        full: true,
        ..Shelf::default()
    };
    let why = "no handle is left to lend the program its output";
    assert_eq!(start(&shelf, &launch("hello")), Err(why));
    assert!(shelf.asked.borrow().is_empty());
}

/// A program to which this happens, one after the other.
struct Played {
    events: VecDeque<Result<Next, Error>>,
    end: Ended<'static>,
    /// Whether it still runs when it is killed.
    runs: bool,
    kills: usize,
    served: usize,
}

impl Running for Played {
    fn next(&mut self) -> Result<Next, Error> {
        self.events.pop_front().expect("followed past its end")
    }

    fn serve(&mut self, channel: u64, _reply: &mut [u8; MAX_MESSAGE]) {
        assert_eq!(channel, CHILD.channel);
        self.served = self.served.checked_add(1).unwrap();
    }

    fn kill(&mut self) -> bool {
        self.kills = self.kills.checked_add(1).unwrap();
        self.runs
    }

    fn ended<'r>(&mut self, _reply: &'r mut [u8; MAX_MESSAGE]) -> Result<Ended<'r>, Error> {
        Ok(self.end)
    }
}

/// What the shell says of a program with these events, and how often it was
/// killed and served.
fn followed(
    events: Vec<Result<Next, Error>>,
    end: Ended<'static>,
    runs: bool,
    ahead: &mut Typing,
) -> (String, usize, usize) {
    let mut program = Played {
        events: events.into(),
        end,
        runs,
        kills: 0,
        served: 0,
    };
    let mut said = String::new();
    follow(&mut program, ahead, &mut [0; MAX_MESSAGE])
        .say(&mut said)
        .unwrap();
    assert!(program.events.is_empty());
    (said, program.kills, program.served)
}

#[test]
fn a_program_is_served_until_it_ends_and_keeps_the_keys_for_the_next_line() {
    let events = vec![
        Ok(Next::Request(CHILD.channel)),
        Ok(Next::Key(Some(Typed::Byte(b'l')))),
        Ok(Next::Request(CHILD.channel)),
        Ok(Next::Key(Some(Typed::Byte(b's')))),
        Ok(Next::End),
    ];
    let ahead = &mut Typing::default();
    let said = followed(events, Ended::Exited(3), true, ahead);
    assert_eq!(said, (String::from("exited code=3\n"), 0, 2));
    let mut key = || ahead.next_byte(|| Err(())).ok();
    assert_eq!([key(), key(), key()], [Some(b'l'), Some(b's'), None]);
}

#[test]
fn ctrl_c_stops_the_program_and_forgets_the_keys_before_it() {
    let events = vec![
        Ok(Next::Key(Some(Typed::Byte(b'l')))),
        Ok(Next::Key(Some(Typed::Byte(STOP)))),
        Ok(Next::Key(Some(Typed::Byte(b's')))),
        Ok(Next::End),
    ];
    let ahead = &mut Typing::default();
    let said = followed(events, killed(Cause::Stopped), true, ahead);
    assert_eq!(said, (String::from("stopped\n"), 1, 0));
    assert_eq!(ahead.next_byte(|| Err(())), Ok(b's'));
}

#[test]
fn only_a_program_ctrl_c_killed_counts_as_stopped() {
    let stop = || vec![Ok(Next::Key(Some(Typed::Byte(STOP)))), Ok(Next::End)];
    let end = || vec![Ok(Next::End)];
    for (events, end, runs, expected) in [
        (end(), killed(Cause::Stopped), true, "killed by a test\n"),
        (stop(), killed(Cause::Stopped), false, "killed by a test\n"),
        (stop(), killed(Cause::Memory), true, "killed by a test\n"),
        (stop(), Ended::Exited(0), true, "exited code=0\n"),
    ] {
        let (said, ..) = followed(events, end, runs, &mut Typing::default());
        assert_eq!(said, expected);
    }
}

#[test]
fn a_program_that_cannot_be_followed_says_why() {
    let events = vec![Ok(Next::Request(CHILD.channel)), Err(Error::NoMemory)];
    let said = followed(events, Ended::Exited(0), true, &mut Typing::default());
    let expected = "error: the program could not be followed: NoMemory\n";
    assert_eq!(said, (String::from(expected), 0, 1));
}

#[test]
fn a_program_is_killed_when_the_keys_are_lost() {
    let events = vec![Ok(Next::Key(None)), Ok(Next::End)];
    let said = followed(events, killed(Cause::Stopped), true, &mut Typing::default());
    assert_eq!(said, (String::from("stopped\n"), 1, 0));
}

#[test]
fn a_program_that_never_stops_asking_leaves_its_end_and_the_keys_first() {
    const INPUT: u64 = 5;
    const OTHER: u64 = 6;
    let awaited = Next::awaited(CHILD.process, INPUT, &[CHILD.channel, OTHER]);
    let first = |ready: &[u64]| {
        let at = awaited.iter().position(|handle| ready.contains(handle));
        Next::of(at.unwrap(), &awaited, || Some(Typed::Byte(STOP))).unwrap()
    };
    let (process, channel) = (CHILD.process, CHILD.channel);
    assert_eq!(first(&[OTHER, channel, INPUT, process]), Next::End);
    assert_eq!(
        first(&[OTHER, channel, INPUT]),
        Next::Key(Some(Typed::Byte(STOP)))
    );
    assert_eq!(first(&[OTHER, channel]), Next::Request(channel));
    assert_eq!(first(&[OTHER]), Next::Request(OTHER));
    assert_eq!(Next::of(awaited.len(), &awaited, || None), None);
}

#[test]
fn only_a_file_is_opened_to_be_lent_and_a_refusal_is_explained() {
    let file = Grant::File(Place::root().join("/docs/a").unwrap());
    let shelf = Shelf::default();
    for grant in [None, Some(&Grant::Network), Some(&Grant::Item("a"))] {
        assert_eq!(open_lent(&shelf, grant), Ok(None));
    }
    assert!(shelf.asked.borrow().is_empty());
    assert_eq!(open_lent(&shelf, Some(&file)), Ok(Some(FILE)));
    assert_eq!(*shelf.asked.borrow(), ["open /docs/a"]);

    let missing = files::Refusal::Directory(Failure::NotFound);
    let lost = files::Fault::Channel(Error::PeerClosed);
    for (fault, why) in [
        (files::Fault::Failed(missing), files::explain(missing)),
        (lost, "the files service did not open the file to lend"),
    ] {
        let shelf = Shelf {
            files: [Some(fault), None],
            ..Shelf::default()
        };
        assert_eq!(open_lent(&shelf, Some(&file)), Err(why));
    }
}
