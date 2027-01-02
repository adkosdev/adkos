//! The loop that answers the shell and the sessions, on a machine in memory.

use alloc::collections::VecDeque;
use alloc::vec;
use core::cell::{Cell, RefCell};

use adkos_wire::control::{HELLO, Hello};
use adkos_wire::{self as wire, Header, Kind};

use super::*;
use crate::account::{
    ClaimRequest, ConfirmRequest, CreateRequest, DiskRequest, GetRequest, PasswordRequest,
    SetRequest,
};
use crate::volume_desk::Channels;
use crate::{Error, account};

const SHELL: u64 = 1;
const FILES: u64 = 2;
const STRAY: u64 = 77;

/// Who speaks next: the files service, the shell, or the open session at a place.
#[derive(Clone, Copy)]
enum From {
    Files,
    Shell,
    Session(usize),
    /// No one, until the time it was told to wait to.
    Nobody,
}

/// What reaches the service: a message and the handle in it, or none when
/// the channel failed.
type Said = Option<(Vec<u8>, Option<u64>)>;

/// The shell and the holders of the sessions, who say what a test wrote.
#[derive(Default)]
struct Talk {
    script: RefCell<VecDeque<(From, Said)>>,
    /// The answers that reach no one, by their place among all.
    lost: Cell<Option<usize>>,
    /// The channel of each answer, and its kind.
    answers: RefCell<Vec<(u64, Kind)>>,
    /// The channels it waited on last.
    waited: RefCell<Vec<u64>>,
    /// How long it waited to last.
    until: Cell<u64>,
    /// The handles closed, each with how many answers came before.
    released: RefCell<Vec<(u64, usize)>>,
    limits: RefCell<Vec<(u64, usize)>>,
    /// The channel it said was ready, until its message is taken.
    speaking: Cell<Option<u64>>,
}

struct Channel<'t>(&'t Talk, u64);

impl Client for Channel<'_> {
    fn answer(&self, message: &[u8], _: Option<u64>) -> Result<(), Error> {
        let (header, _) = Header::decode(message).unwrap();
        let mut answers = self.0.answers.borrow_mut();
        if self.0.lost.get() == Some(answers.len()) {
            self.0.lost.set(None);
            return Err(Error::PeerClosed);
        }
        answers.push((self.1, header.kind));
        Ok(())
    }

    fn release(&self, handle: u64) {
        let answered = self.0.answers.borrow().len();
        self.0.released.borrow_mut().push((handle, answered));
    }
}

impl<'t> Channels for &'t Talk {
    type Channel = Channel<'t>;

    fn channel(&self, handle: u64) -> Channel<'t> {
        Channel(self, handle)
    }

    fn limit(&self, channel: u64, most: usize) {
        self.limits.borrow_mut().push((channel, most));
    }

    fn ready(&self, channels: &[u64], until: u64) -> Result<Option<usize>, Error> {
        assert_eq!(self.speaking.get(), None, "a message was not taken");
        self.until.set(until);
        self.waited.replace(channels.to_vec());
        let heard = usize::from(channels.first() == Some(&FILES));
        let mut script = self.script.borrow_mut();
        let ready = match script.front().ok_or(Error::PeerClosed)?.0 {
            From::Files => 0,
            From::Shell => heard,
            From::Session(at) => at.checked_add(heard).unwrap().checked_add(1).unwrap(),
            From::Nobody => {
                script.pop_front();
                return Ok(None);
            }
        };
        match channels.get(ready) {
            Some(channel) => self.speaking.set(Some(*channel)),
            None => drop(script.pop_front()),
        }
        Ok(Some(ready))
    }

    fn receive<'b>(
        &self,
        channel: u64,
        buffer: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(Header, &'b [u8], Option<u64>), Error> {
        assert!(buffer.iter().all(|&byte| byte == 0), "the message before");
        assert_eq!(Some(channel), self.speaking.take());
        let (_, said) = self.script.borrow_mut().pop_front().unwrap();
        let (message, handle) = said.ok_or(Error::PeerClosed)?;
        buffer[..message.len()].copy_from_slice(&message);
        let (header, body) = Header::decode(&buffer[..message.len()]).unwrap();
        Ok((header, body, handle))
    }
}

impl Talk {
    fn says(&self, from: From, request: &Request<'_>, handle: Option<u64>) {
        let mut bytes = vec![0; MAX_MESSAGE];
        let encoded = request.encode(1, account::SINCE, &mut bytes, &mut [0; 1]);
        bytes.truncate(encoded.unwrap().0);
        self.script
            .borrow_mut()
            .push_back((from, Some((bytes, handle))));
    }

    /// Says `hello`.
    fn greets(&self, from: From) {
        let header = Header {
            kind: Kind::Request,
            protocol: account::PROTOCOL,
            method: HELLO,
            transaction: 1,
        };
        let mut bytes = vec![0; MAX_MESSAGE];
        let len = wire::message(header, &Hello::default(), 0, &mut bytes, &mut [0; 1]);
        bytes.truncate(len.unwrap().0);
        self.script
            .borrow_mut()
            .push_back((from, Some((bytes, None))));
    }

    fn closes(&self, from: From) {
        self.script.borrow_mut().push_back((from, None));
    }
}

/// Opens the disk, and a session of Ana's and then one of Eva's, whom Ana
/// adds.
fn two_sessions(desk: &mut Service<'_>) {
    start(desk, PASSWORD).unwrap();
    unlock(desk).unwrap();
    let create = CreateRequest::default()
        .with_name(Text("eva"))
        .with_proof(Text(PASSWORD));
    let Ok(Answer::Pending(code)) = desk.handle(&Request::Create(create)) else {
        panic!("no code");
    };
    let claim = ClaimRequest::default()
        .with_name(Text("eva"))
        .with_code(Text(code.expose()))
        .with_password(Text(OTHER_PASSWORD));
    desk.handle(&Request::Claim(claim)).unwrap();
}

fn unlocks(talk: &Talk) {
    let request = UnlockRequest::default()
        .with_name(Text("ana"))
        .with_password(Text(PASSWORD));
    talk.says(From::Shell, &Request::Unlock(request), None);
}

fn gets(talk: &Talk, session: usize) {
    let get = GetRequest::default().with_item(Text("note"));
    talk.says(From::Session(session), &Request::Get(get), None);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn the_shell_and_each_session_get_their_own_answers() {
    let (world, _) = ready();
    let mut desk = world.boot();
    two_sessions(&mut desk);
    let talk = Talk::default();
    unlocks(&talk);
    let set = SetRequest::default()
        .with_item(Text("note"))
        .with_text(Text("text"));
    talk.says(From::Session(1), &Request::Set(set), Some(STRAY));
    gets(&talk, 1);
    gets(&talk, 0);
    let state = Request::Disk(DiskRequest::default());
    talk.says(From::Session(0), &state, None);

    desk.serve(&&talk, SHELL, FILES);
    let waited = talk.waited.borrow();
    assert_eq!(waited[..2], [FILES, SHELL]);
    assert_eq!(waited.len(), 4, "and two sessions");
    assert_eq!(*talk.limits.borrow(), [(SHELL, 1)]);
    let answers = talk.answers.borrow();
    let to: Vec<_> = answers.iter().map(|(channel, _)| *channel).collect();
    let (eva, ana) = (waited[2], waited[3]);
    assert_eq!(to, [SHELL, ana, ana, eva, eva]);
    let kinds: Vec<_> = answers.iter().map(|(_, kind)| *kind).collect();
    assert_eq!(kinds[..3], [Kind::Response; 3]);
    assert_eq!(kinds[3], Kind::Error, "the item of another account");
    assert_eq!(kinds[4], Kind::Error, "a session is not the shell");
    assert_eq!(*talk.released.borrow(), [(STRAY, 1)]);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_session_that_closes_ends_and_locks_its_account_alone() {
    let (world, _) = ready();
    let mut desk = world.boot();
    two_sessions(&mut desk);
    let talk = Talk::default();
    talk.closes(From::Session(0));
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(talk.waited.borrow().len(), 3, "files, the shell, a session");
    assert_eq!(unlocked(&mut desk), ["eva"]);

    let talk = Talk::default();
    unlocks(&talk);
    gets(&talk, 0);
    talk.lost.set(Some(1));
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(unlocked(&mut desk), ["ana"], "eva got no answer");
}

/// The accounts with a session, which can keep an item.
fn unlocked(desk: &mut Service<'_>) -> Vec<&'static str> {
    let set = SetRequest::default()
        .with_item(Text("note"))
        .with_text(Text("text"));
    let set = Request::Set(set);
    let mut names = vec!["ana", "eva"];
    names.retain(|name| desk.handle_session(name, &set).is_ok());
    names
}

#[test]
fn it_serves_until_the_channel_of_the_shell_fails() {
    let world = World::default();
    let mut desk = world.boot();
    let talk = Talk::default();
    let state = Request::Disk(DiskRequest::default());
    talk.says(From::Shell, &state, None);
    talk.says(From::Session(5), &state, None);
    talk.says(From::Shell, &state, None);
    talk.closes(From::Shell);
    talk.says(From::Shell, &state, None);
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(talk.script.borrow().len(), 1, "what came after");
    assert_eq!(*talk.answers.borrow(), [(SHELL, Kind::Response); 2]);
}

#[test]
fn it_ends_when_the_shell_gets_no_answer() {
    let world = World::default();
    let mut desk = world.boot();
    let talk = Talk::default();
    let state = Request::Disk(DiskRequest::default());
    for _ in 0..3 {
        talk.says(From::Shell, &state, None);
    }
    talk.lost.set(Some(1));
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(talk.answers.borrow().len(), 1);
    assert_eq!(talk.script.borrow().len(), 1, "what came after");
}

/// Has the files service of `world` start again and say what it asks for.
fn files_starts_again(world: &World, talk: &Talk) {
    world.disk.boot();
    let asked = world.disk.sent.borrow_mut().pop_front();
    talk.script.borrow_mut().push_back((From::Files, asked));
}

/// The typing back of `code`.
fn types_back(talk: &Talk, code: &str) {
    let confirm = ConfirmRequest::default().with_end(Text(end_of(code)));
    talk.says(From::Shell, &Request::Confirm(confirm), None);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_files_service_that_starts_again_before_the_secret_gets_it_all_the_same() {
    let (world, _) = ready();
    let mut desk = world.boot();
    let talk = Talk::default();
    files_starts_again(&world, &talk);
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(state(&mut desk), State::Locked);
    assert_eq!(start(&mut desk, PASSWORD), Ok(()));
    assert!(world.disk.holds_no_memory());

    let world = World::default();
    let mut desk = world.boot();
    let [code, _] = make(&mut desk, "ana", PASSWORD).unwrap();
    let talk = Talk::default();
    files_starts_again(&world, &talk);
    types_back(&talk, &code);
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(state(&mut desk), State::Open, "the code shown still counts");
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

/// A volume out of step waits for the code while `files` waits for it, and a
/// setup whose disk became another one begins anew.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_files_service_that_starts_again_has_what_it_waited_for_asked_anew() {
    let (world, _) = ready();
    world.disk.epoch.set(0);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
    let talk = Talk::default();
    files_starts_again(&world, &talk);
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(state(&mut desk), State::Locked);
    assert_eq!(world.disk.refused.get(), 0);

    let world = World::default();
    let mut desk = world.boot();
    let [code, _] = make(&mut desk, "ana", PASSWORD).unwrap();
    let other = volume::NewRequest::default().with_partition(PARTITION / 2);
    world.disk.ask(&volume::Request::New(other));
    let talk = Talk::default();
    let asked = world.disk.sent.borrow_mut().pop_back();
    talk.script.borrow_mut().push_back((From::Files, asked));
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(confirm(&mut desk, end_of(&code)), Err("bad request"));
}

/// It is refused, which ends it, and `users` stops hearing it once it closed
/// its channel.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_files_service_that_starts_again_with_the_disk_open_ends() {
    let (world, _) = ready();
    let mut desk = world.boot();
    start(&mut desk, PASSWORD).unwrap();
    let talk = Talk::default();
    files_starts_again(&world, &talk);
    talk.closes(From::Files);
    talk.says(From::Shell, &Request::Disk(DiskRequest::default()), None);
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(world.disk.refused.get(), 1);
    assert_eq!(state(&mut desk), State::Open);
    assert!(world.disk.holds_no_memory());
    assert_eq!(*talk.waited.borrow(), [SHELL]);
    assert_eq!(*talk.answers.borrow(), [(SHELL, Kind::Response)]);
}

/// Only a request is refused: a late answer to a call that was given up is not.
#[test]
fn a_late_answer_of_the_files_service_is_passed_over() {
    let world = World::default();
    let mut desk = world.boot();
    for (kind, refused) in [(Kind::Response, 0), (Kind::Error, 0), (Kind::Request, 1)] {
        let header = Header {
            kind,
            protocol: volume::PROTOCOL,
            method: volume::NEW,
            transaction: 9,
        };
        let talk = Talk::default();
        let said = (header.encode().to_vec(), None);
        talk.script
            .borrow_mut()
            .push_back((From::Files, Some(said)));
        desk.serve(&&talk, SHELL, FILES);
        assert_eq!(world.disk.refused.get(), refused);
        assert_eq!(state(&mut desk), State::New);
    }
}

/// A second `hello` on a channel is refused, so the first was kept.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn each_channel_agrees_on_its_level_once() {
    let (world, _) = ready();
    let mut desk = world.boot();
    two_sessions(&mut desk);
    let talk = Talk::default();
    for from in [From::Shell, From::Session(0), From::Session(1)] {
        talk.greets(from);
        talk.greets(from);
    }
    desk.serve(&&talk, SHELL, FILES);
    let kinds: Vec<_> = talk
        .answers
        .borrow()
        .iter()
        .map(|(_, kind)| *kind)
        .collect();
    let once = [Kind::Response, Kind::Error];
    assert_eq!(kinds, [once; 3].concat());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn it_anchors_the_disk_between_requests_and_when_no_one_asks() {
    let (world, _) = ready();
    let mut desk = world.boot();
    start(&mut desk, PASSWORD).unwrap();
    let opened = world.disk.epoch.get();
    let talk = Talk::default();
    let change = PasswordRequest::default()
        .with_name(Text("ana"))
        .with_old(Text(PASSWORD))
        .with_new(Text(OTHER_PASSWORD));
    talk.says(From::Shell, &Request::Password(change), None);
    let state = Request::Disk(DiskRequest::default());
    talk.says(From::Shell, &state, None);
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(world.disk.epoch.get(), opened.checked_add(1).unwrap());

    let talk = Talk::default();
    talk.says(From::Nobody, &state, None);
    let now = world.kernel.now.get();
    world.disk.written.set(true);
    desk.serve(&&talk, SHELL, FILES);
    assert!(
        talk.until.get() > now,
        "it waits no longer than to the check"
    );
    world.kernel.now.set(talk.until.get());
    desk.serve(&&talk, SHELL, FILES);
    assert_eq!(world.disk.epoch.get(), opened.checked_add(2).unwrap());
}
