//! Messages in the IDL wire format (`docs/wire.md`), whose types `adkos_protocols`
//! generates. What receives here takes one handle from each message.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

use adkos_protocols::time;
pub use adkos_wire::control::Session;
pub use adkos_wire::control::Speaks;
use adkos_wire::control::{Accepted, Welcome};
use adkos_wire::{Header, Kind, MAX_MESSAGE, Wire};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use zeroize::Zeroize;

use super::lane::{self, Lane};
use super::waiting::{self, Line};
use super::{Error, FOREVER, MAX_MESSAGE_HANDLES, Patience, is_arguments, release, send_handles};

/// How long a caller waits for an answer, in milliseconds. Each limit is
/// longer than what its service may itself wait for on hardware that works,
/// where a flush may take the minute its driver allows, so what reaches it
/// is a service that stopped answering: the caller then gets
/// [`Error::TimedOut`] and goes on without it.
pub mod patience {
    const MINUTE: u64 = 60_000;
    /// A disk driver, whose device may take more than 4 minutes to start and
    /// one to flush.
    pub const DISK: u64 = 6 * MINUTE;
    /// All that `files` or `install` waits for one disk before it uses it: its
    /// driver's start, its tables and a confirmed boot slot, a few flushes.
    pub const LOOK: u64 = 2 * DISK;
    /// The files service, which may flush the disk more than ten times for
    /// one call. A program's call that the shell passes on to `users` may
    /// take longer, and is then done though the program was told it was not.
    pub const FILES: u64 = 4 * DISK;
    /// All that `users` waits for files to start, which looks at up to 4
    /// disks and may format one, or while it answers one request.
    pub const VOLUME: u64 = 60 * MINUTE;
    /// The users service, which waits for files.
    pub const USERS: u64 = 75 * MINUTE;
    /// All that `install` waits for the disks while it copies an image.
    pub const COPY: u64 = 60 * MINUTE;
    /// The install service, which looks at up to 4 disks and copies.
    pub const INSTALL: u64 = 2 * COPY;
    /// All the calls one line typed at the shell makes.
    pub const LINE: u64 = 2 * INSTALL;
    /// The network service, which waits up to 30 seconds for a peer.
    pub const NET: u64 = MINUTE;
    /// The time service, which answers at once.
    pub const TIME: u64 = 10_000;
    /// The display, for room for one more text.
    pub const SCREEN: u64 = 10_000;
    /// The reader of the keys, for room for one more key, from a driver
    /// that also serves a disk.
    pub const KEYS: u64 = 2000;

    const _: () = assert!(4 * LOOK + 10 * MINUTE < VOLUME && 4 * LOOK + COPY < INSTALL);
    const _: () = assert!(LOOK < FILES && FILES < VOLUME && VOLUME < USERS && INSTALL < LINE);
}

/// What is left of the operation the calls are part of ([`within`]), and
/// when that was last counted. A process has one thread.
static OPERATION: [AtomicU64; 2] = [AtomicU64::new(FOREVER), AtomicU64::new(0)];

fn operation() -> Patience {
    let [left, last] = &OPERATION;
    Patience::starting(left.load(Ordering::Relaxed), last.load(Ordering::Relaxed))
}

fn count(operation: &Patience) {
    let [left, last] = &OPERATION;
    left.store(operation.left, Ordering::Relaxed);
    last.store(operation.last, Ordering::Relaxed);
}

/// Runs `operation`, whose calls together wait at most `limit` milliseconds
/// for services, however many they are: a service that answers each just in
/// time holds its caller no longer, as calls past the limit are not made and
/// end with [`Error::TimedOut`]. With [`FOREVER`] only the limit of each
/// call counts.
pub fn within<T>(limit: u64, operation: impl FnOnce() -> T) -> T {
    let [left, _] = &OPERATION;
    let outer = left.swap(limit, Ordering::Relaxed);
    let result = operation();
    left.store(outer, Ordering::Relaxed);
    result
}

/// The next message on `line` as [`waiting::next`] returns it, counted
/// against the operation it is part of.
pub(super) fn next_within(
    line: &mut impl Line,
    limit: u64,
    buffer: &mut [u8],
    skips: impl Fn(&[u8]) -> bool,
) -> Result<(usize, Option<u64>), Error> {
    let mut operation = operation();
    let received = waiting::next(line, limit, &mut operation, buffer, skips);
    count(&operation);
    received
}

static CALLS: AtomicU32 = AtomicU32::new(0);

/// The transaction of the next call, never 0, unless the operation it is
/// part of has run out of time by the `clock`. Each call takes its own, so an
/// answer that comes after its caller stopped waiting is not taken for the
/// answer to a later call.
fn next_transaction(clock: impl Fn() -> u64) -> Result<u32, Error> {
    let mut operation = operation();
    if operation.left != FOREVER {
        let ran_out = operation.ran_out_at(clock());
        count(&operation);
        if ran_out {
            return Err(Error::TimedOut);
        }
    }
    let last = CALLS.load(Ordering::Relaxed);
    let next = last.checked_add(1).unwrap_or(1);
    CALLS.store(next, Ordering::Relaxed);
    Ok(next)
}

/// Sends what `encode` writes into a message buffer and a handle list. What
/// was written is wiped once sent, as a message may carry a secret: the
/// message, or the whole buffer when encoding failed.
pub fn send_with(
    channel: u64,
    encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
) -> Result<u64, Error> {
    let mut bytes = [0; MAX_MESSAGE];
    let mut handles = [0; MAX_MESSAGE_HANDLES];
    let encoded = encode(&mut bytes, &mut handles).map_err(|_| Error::BadCall);
    let written = encoded.map_or(MAX_MESSAGE, |(len, _)| len.min(MAX_MESSAGE));
    let sent = encoded.and_then(|(len, count)| {
        let message = bytes.get(..len).ok_or(Error::BadCall)?;
        let handles = handles.get(..count).ok_or(Error::BadCall)?;
        send_handles(channel, message, handles)
    });
    if let Some(used) = bytes.get_mut(..written) {
        used.zeroize();
    }
    sent
}

/// Sends like [`send_with`] on a one-way channel, waiting up to `limit`
/// milliseconds while it is full.
pub fn send_waiting(
    channel: u64,
    limit: u64,
    encode: impl Fn(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
) -> Result<(), Error> {
    let mut patience = None;
    loop {
        match send_with(channel, &encode) {
            Err(Error::WouldBlock) => {}
            result => return result.map(|_| ()),
        }
        if patience
            .get_or_insert_with(|| Patience::new(limit))
            .ran_out()
        {
            return Err(Error::TimedOut);
        }
        super::sleep(1);
    }
}

/// A channel of this process. A message the process has no room for is
/// dropped, so that it does not hold back the next ones.
pub(crate) struct Channel(pub u64);

impl Line for Channel {
    fn wait(&mut self, until: u64) -> Result<(), Error> {
        super::wait_any(&[self.0], until).map(drop)
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
        super::receive(self.0, buffer).or_else(|error| {
            if error == Error::NoMemory {
                super::discard(self.0)?;
            }
            Err(error)
        })
    }

    fn release(&mut self, handle: u64) {
        release(handle);
    }

    fn clock(&self) -> u64 {
        super::clock()
    }
}

/// Has the kernel refuse, when it is sent, a message to this end of `channel`
/// with more than `most` handles: the `MESSAGE_HANDLES` of the protocol a
/// server answers on it. A server calls it before it serves, so no client
/// can go on filling the handles it needs for the others; the few messages
/// already queued keep theirs. It fails only for an end this program does
/// not hold or may not read, which serves nothing.
pub fn limit(channel: u64, most: usize) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "it fails only for an end that cannot be served, whose first message says so"
    )]
    let _ = super::limit_handles(channel, most);
}

/// Waits for the next message, skipping the arguments a parent sends,
/// and returns its header, its body and the handle it carried. It is how a
/// service with one client waits for it, for as long as it takes; one with
/// several uses [`receive_message`], and to wait for a service, use
/// [`wait_message_within`].
pub fn wait_message(
    channel: u64,
    buffer: &mut [u8; MAX_MESSAGE],
) -> Result<(Header, &[u8], Option<u64>), Error> {
    wait_message_within(channel, FOREVER, buffer)
}

/// Like [`wait_message`], for up to `limit` milliseconds.
pub fn wait_message_within(
    channel: u64,
    limit: u64,
    buffer: &mut [u8; MAX_MESSAGE],
) -> Result<(Header, &[u8], Option<u64>), Error> {
    let received = next_within(&mut Channel(channel), limit, buffer, is_arguments)?;
    decoded(buffer, received)
}

/// The message already on `channel`, which `wait_any` said is ready:
/// [`Error::WouldBlock`] when there is none. A service with several clients
/// takes their messages with it, as [`wait_message`] waits again after one it
/// skips, and a client that sends nothing more would hold all the others.
/// Arguments a client sends come out as the events they are.
pub fn receive_message(
    channel: u64,
    buffer: &mut [u8; MAX_MESSAGE],
) -> Result<(Header, &[u8], Option<u64>), Error> {
    taken(&mut Channel(channel), buffer)
}

fn taken<'b>(
    line: &mut impl Line,
    buffer: &'b mut [u8; MAX_MESSAGE],
) -> Result<(Header, &'b [u8], Option<u64>), Error> {
    let received = line.receive(buffer)?;
    decoded(buffer, received)
}

/// The message `received` in `buffer`: its length there and its handle,
/// which is closed when the message has no header.
fn decoded(
    buffer: &[u8; MAX_MESSAGE],
    (len, handle): (usize, Option<u64>),
) -> Result<(Header, &[u8], Option<u64>), Error> {
    let decoded = buffer
        .get(..len)
        .and_then(|message| Header::decode(message).ok());
    let Some((header, body)) = decoded else {
        if let Some(handle) = handle {
            release(handle);
        }
        return Err(Error::BadAddress);
    };
    Ok((header, body, handle))
}

/// A channel a caller keeps answering while it waits for a reply, as
/// `files` serves `users` the staging partition while `users` decides on
/// the volume.
pub trait Beside {
    fn channel(&self) -> u64;
    /// Answers the message waiting on [`Beside::channel`]; false once the
    /// channel failed, which ends the serving.
    fn serve(&mut self) -> bool;
}

/// A channel, serving another while it waits.
struct Serving<'a> {
    channel: Channel,
    beside: Option<&'a mut dyn Beside>,
}

impl Line for Serving<'_> {
    fn wait(&mut self, until: u64) -> Result<(), Error> {
        while let Some(beside) = &mut self.beside {
            if super::wait_any(&[self.channel.0, beside.channel()], until)? == 0 {
                return Ok(());
            }
            if !beside.serve() {
                self.beside = None;
            }
        }
        self.channel.wait(until)
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
        self.channel.receive(buffer)
    }

    fn release(&mut self, handle: u64) {
        self.channel.release(handle);
    }

    fn clock(&self) -> u64 {
        self.channel.clock()
    }
}

/// Sends the request that `encode` writes with the transaction it is given
/// and waits up to `limit` milliseconds for its reply ([`patience`]).
pub fn call(
    channel: u64,
    limit: u64,
    encode: impl FnOnce(u32, &mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    buffer: &mut [u8; MAX_MESSAGE],
) -> Result<(Header, &[u8], Option<u64>), Error> {
    let line = &mut Channel(channel);
    call_on(line, (channel, limit), encode, buffer, |_| false)
}

/// Like [`call`], waiting on `line`, that of `channel`.
fn call_on<'b>(
    line: &mut impl Line,
    (channel, limit): (u64, u64),
    encode: impl FnOnce(u32, &mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    buffer: &'b mut [u8; MAX_MESSAGE],
    hears: impl Fn(&Header) -> bool,
) -> Result<(Header, &'b [u8], Option<u64>), Error> {
    let transaction = next_transaction(super::clock)?;
    send_with(channel, |bytes, handles| {
        encode(transaction, bytes, handles)
    })?;
    answer_to(transaction, line, limit, buffer, hears, |request| {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a peer whose channel is full or closed only loses a refusal"
        )]
        let _ = answer::<u32>(channel, request, Err(adkos_wire::status::UNKNOWN_METHOD), 0);
    })
}

/// Waits up to `limit` milliseconds on `line` for the answer to
/// `transaction`, passing over late answers to other calls, and that the time
/// changed: `now` tells the new one. Any other event that `hears` does not take
/// ends the wait, as its caller would lose it, and so does a request, as of a
/// peer that crashed and started again: it `refuses` that, so that the peer does
/// not wait for it.
fn answer_to<'b>(
    transaction: u32,
    line: &mut impl Line,
    limit: u64,
    buffer: &'b mut [u8; MAX_MESSAGE],
    hears: impl Fn(&Header) -> bool,
    refuses: impl FnOnce(&Header),
) -> Result<(Header, &'b [u8], Option<u64>), Error> {
    let received = next_within(line, limit, buffer, |message| {
        is_arguments(message)
            || is_time_change(message)
            || is_late(message, transaction)
            || Header::decode(message)
                .is_ok_and(|(header, _)| header.kind == Kind::Event && hears(&header))
    })?;
    let (header, body, handle) = decoded(buffer, received)?;
    if !is_answer(&header) {
        if let Some(handle) = handle {
            line.release(handle);
        }
        if header.kind == Kind::Request && header.transaction != 0 {
            refuses(&header);
        }
        return Err(Error::WrongObject);
    }
    Ok((header, body, handle))
}

const fn is_answer(header: &Header) -> bool {
    matches!(header.kind, Kind::Response | Kind::Error)
}

fn is_time_change(message: &[u8]) -> bool {
    Header::decode(message).is_ok_and(|(header, _)| {
        (header.kind, header.protocol, header.method)
            == (Kind::Event, time::PROTOCOL, time::CHANGED)
    })
}

/// Whether `message` answers another call than `transaction`: one whose
/// caller stopped waiting.
fn is_late(message: &[u8], transaction: u32) -> bool {
    Header::decode(message)
        .is_ok_and(|(header, _)| is_answer(&header) && header.transaction != transaction)
}

/// Answers `request` with `value` at `level`, or with an error code.
pub fn answer<'a, T: Wire<'a>>(
    channel: u64,
    request: &Header,
    result: Result<&T, u32>,
    level: u32,
) -> Result<u64, Error> {
    send_with(channel, |bytes, handles| {
        adkos_wire::answer(request, result, level, bytes, handles)
    })
}

/// Why a call did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault<F> {
    /// The service answered with this failure of the method.
    Failed(F),
    /// The service answered with a common status code.
    Status(u32),
    /// The call did not reach the service or its answer did not decode.
    Channel(Error),
}

/// Calls like [`call`] and decodes the answer as `T` at `level`, or its
/// error code with `failure`. A handle that came with the answer is kept
/// in the slot that `buffer` brings, so `T` can borrow it.
pub fn ask<'b, T: Wire<'b>, F>(
    channel: u64,
    limit: u64,
    encode: impl FnOnce(u32, &mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    (buffer, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    level: u32,
    failure: fn(u32) -> Option<F>,
) -> Result<T, Fault<F>> {
    let answer = call(channel, limit, encode, buffer);
    read_answer(answer, slot, level, failure)
}

/// Like [`ask`], of a service that also sends events: each that comes before
/// the answer goes to `hears`, which is false for one it does not know.
pub fn ask_hearing<'b, T: Wire<'b>, F>(
    channel: u64,
    limit: u64,
    encode: impl FnOnce(u32, &mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    (buffer, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    level: u32,
    failure: fn(u32) -> Option<F>,
    hears: impl Fn(&Header) -> bool,
) -> Result<T, Fault<F>> {
    let line = &mut Channel(channel);
    let answer = call_on(line, (channel, limit), encode, buffer, hears);
    read_answer(answer, slot, level, failure)
}

/// The next message on `channel` as the answer to a call sent with
/// [`send_with`]: a fault with [`Error::WouldBlock`] when there is none. It
/// does not look at which call it answers, so `channel` must have only one
/// waiting for its answer; [`ask`] tells them apart.
pub fn take_answer<'b, T: Wire<'b>, F>(
    channel: u64,
    (buffer, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    level: u32,
    failure: fn(u32) -> Option<F>,
) -> Result<T, Fault<F>> {
    read_answer(receive_message(channel, buffer), slot, level, failure)
}

/// Like [`ask`], serving `beside` until the answer comes, however long it
/// takes: the peer may be waiting for a person to type.
pub fn ask_beside<'b, T: Wire<'b>, F>(
    channel: u64,
    encode: impl FnOnce(u32, &mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    (buffer, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    level: u32,
    failure: fn(u32) -> Option<F>,
    beside: Option<&mut dyn Beside>,
) -> Result<T, Fault<F>> {
    let mut line = Serving {
        channel: Channel(channel),
        beside,
    };
    let answer = call_on(&mut line, (channel, FOREVER), encode, buffer, |_| false);
    read_answer(answer, slot, level, failure)
}

fn read_answer<'b, T: Wire<'b>, F>(
    answer: Result<(Header, &'b [u8], Option<u64>), Error>,
    slot: &'b mut u64,
    level: u32,
    failure: fn(u32) -> Option<F>,
) -> Result<T, Fault<F>> {
    let (header, body, handle) = answer.map_err(Fault::Channel)?;
    *slot = handle.unwrap_or_default();
    let slot: &'b u64 = slot;
    let handles = if handle.is_some() {
        core::slice::from_ref(slot)
    } else {
        &[]
    };
    let answer = adkos_wire::reply::<T>(&header, body, handles, level);
    if !matches!(answer, Ok(Ok(_)))
        && let Some(handle) = handle
    {
        release(handle);
    }
    outcome(answer, failure)
}

/// Like [`ask`], on `lane` instead of the channel; the answer comes in
/// `reply` and carries no handle.
pub fn ask_lane<'b, T: Wire<'b>, F>(
    (lane, channel): (&Lane, u64),
    limit: u64,
    encode: impl FnOnce(u32, &mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    reply: &'b mut [u8; lane::MESSAGE],
    level: u32,
    failure: fn(u32) -> Option<F>,
) -> Result<T, Fault<F>> {
    let transaction = next_transaction(super::clock).map_err(Fault::Channel)?;
    let mut bytes = [0; MAX_MESSAGE];
    let message = encode(transaction, &mut bytes, &mut [])
        .ok()
        .and_then(|(len, _)| bytes.get(..len))
        .ok_or(Fault::Channel(Error::BadCall))?;
    let answer = lane
        .call(channel, limit, message, reply)
        .map_err(Fault::Channel)?;
    let (header, body) = lane.answered(transaction, answer).map_err(Fault::Channel)?;
    outcome(adkos_wire::reply::<T>(&header, body, &[], level), failure)
}

fn outcome<T, F>(
    answer: Result<Result<T, u32>, adkos_wire::Error>,
    failure: fn(u32) -> Option<F>,
) -> Result<T, Fault<F>> {
    match answer {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(code)) => Err(failure(code).map_or(Fault::Status(code), Fault::Failed)),
        Err(_) => Err(Fault::Channel(Error::BadAddress)),
    }
}

/// Answers a `hello` through `session`, the level of `channel`, or
/// returns the level to serve `request` at. A request that wants no answer
/// gets none, not even when it is refused.
pub fn accept(
    channel: u64,
    session: &mut Session,
    request: &Header,
    body: &[u8],
    speaks: Speaks<'_>,
) -> Result<Option<u32>, Error> {
    match session.accept(request.method, body, speaks) {
        Accepted::Serve(level) => Ok(Some(level)),
        Accepted::Hello(_) if request.transaction == 0 => Ok(None),
        Accepted::Hello(agreed) => {
            answer::<Welcome>(channel, request, agreed.as_ref().map_err(|code| *code), 0)
                .map(|_| None)
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::collections::VecDeque;
    use std::sync::{Mutex, PoisonError};

    use super::*;
    use crate::LONGEST_STEP;

    /// Held by the tests that count against the one [`OPERATION`].
    static ALONE: Mutex<()> = Mutex::new(());

    /// A channel with these messages in it, whose clock moves with each look.
    struct Queued(VecDeque<[u8; adkos_wire::HEADER_SIZE]>, u64);

    impl Line for Queued {
        fn wait(&mut self, until: u64) -> Result<(), Error> {
            self.1 = until;
            Ok(())
        }

        fn receive(&mut self, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
            let message = self.0.pop_front().ok_or(Error::WouldBlock)?;
            buffer[..message.len()].copy_from_slice(&message);
            Ok((message.len(), None))
        }

        fn release(&mut self, _handle: u64) {}

        fn clock(&self) -> u64 {
            self.1
        }
    }

    fn no_request(request: &Header) {
        panic!("{request:?} is no request");
    }

    #[test]
    fn a_late_answer_is_not_taken_for_the_answer_to_the_next_call() {
        let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
        let late = [
            message(Kind::Error, 6),
            message(Kind::Response, 7),
            message(Kind::Response, 8),
        ];
        let mut buffer = [0; MAX_MESSAGE];
        let mut line = Queued(late.into(), 0);
        let (header, ..) =
            answer_to(8, &mut line, 1000, &mut buffer, |_| false, no_request).unwrap();
        assert_eq!((header.kind, header.transaction), (Kind::Response, 8));
        let mut line = Queued(late[..2].iter().copied().collect(), 0);
        let none = answer_to(8, &mut line, 1000, &mut buffer, |_| false, no_request).map(|_| ());
        assert_eq!(none, Err(Error::TimedOut));
        let mut line = Queued([message(Kind::Request, 8)].into(), 0);
        let mut refused = None;
        let notes = |request: &Header| refused = Some(*request);
        let asked = answer_to(8, &mut line, 1000, &mut buffer, |_| false, notes).map(|_| ());
        assert_eq!(asked, Err(Error::WrongObject));
        assert_eq!(refused.unwrap().encode(), message(Kind::Request, 8));
        let mut line = Queued([message(Kind::Request, 0)].into(), 0);
        let told = answer_to(8, &mut line, 1000, &mut buffer, |_| false, no_request).map(|_| ());
        assert_eq!(told, Err(Error::WrongObject));
    }

    #[test]
    fn an_event_that_its_caller_hears_does_not_end_the_wait() {
        let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
        let wait = |kind, hears: fn(&Header) -> bool| {
            let mut buffer = [0; MAX_MESSAGE];
            let mut line = Queued([message(kind, 0), message(Kind::Response, 8)].into(), 0);
            answer_to(8, &mut line, 1000, &mut buffer, hears, |_| {})
                .map(|(header, ..)| header.kind)
        };
        assert_eq!(wait(Kind::Event, |_| true), Ok(Kind::Response));
        let lost = Err(Error::WrongObject);
        assert_eq!(wait(Kind::Event, |_| false), lost);
        assert_eq!(wait(Kind::Request, |_| true), lost);
    }

    #[test]
    fn only_a_change_of_the_time_is_passed_over_among_events() {
        let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
        let mut buffer = [0; MAX_MESSAGE];
        let mut heard = |protocol, method| {
            let event = Header {
                kind: Kind::Event,
                protocol,
                method,
                transaction: 0,
            };
            let mut line = Queued([event.encode(), message(Kind::Response, 8)].into(), 0);
            answer_to(8, &mut line, 1000, &mut buffer, |_| false, no_request)
                .map(|(header, ..)| header.kind)
        };
        assert_eq!(heard(time::PROTOCOL, time::CHANGED), Ok(Kind::Response));
        let lost = Err(Error::WrongObject);
        assert_eq!(heard(time::PROTOCOL, time::NEW_ZONES), lost);
        assert_eq!(heard(time::PROTOCOL + 1, time::CHANGED), lost);
    }

    #[test]
    fn the_calls_of_an_operation_share_its_limit_and_later_ones_do_not() {
        let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
        let mut buffer = [0; MAX_MESSAGE];
        let mut silent = Queued(VecDeque::new(), 0);
        let mut waited = |limit| {
            let before = silent.1;
            let none = next_within(&mut silent, limit, &mut buffer, |_| false);
            assert_eq!(none, Err(Error::TimedOut));
            silent.1 - before
        };
        within(1500, || {
            assert_eq!(waited(1000), 1000);
            within(FOREVER, || assert_eq!(waited(1000), 1000));
            assert_ne!(next_transaction(|| 0), Err(Error::TimedOut));
            assert!((400..=600).contains(&waited(1000)));
            assert_eq!(waited(1000), 0);
            assert_eq!(next_transaction(|| 0), Err(Error::TimedOut));
        });
        assert_eq!(waited(1000), 1000);
    }

    #[test]
    fn no_call_is_sent_once_the_time_since_the_last_answer_spent_the_operation() {
        let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
        let mut answers = Queued([message(Kind::Response, 1)].into(), 0);
        within(2 * LONGEST_STEP + 1, || {
            next_within(&mut answers, 1000, &mut [0; MAX_MESSAGE], |_| false).unwrap();
            let at = answers.1;
            assert_ne!(next_transaction(|| at), Err(Error::TimedOut));
            let later = at + LONGEST_STEP;
            assert_ne!(next_transaction(|| later), Err(Error::TimedOut));
            assert_eq!(next_transaction(|| later + 1), Err(Error::TimedOut));
        });
        assert_ne!(next_transaction(|| u64::MAX), Err(Error::TimedOut));
    }

    fn message(kind: Kind, transaction: u32) -> [u8; adkos_wire::HEADER_SIZE] {
        Header {
            kind,
            protocol: 1,
            method: 2,
            transaction,
        }
        .encode()
    }

    #[test]
    fn arguments_from_a_client_do_not_make_a_service_wait_for_it() {
        let arguments = Header {
            kind: Kind::Event,
            protocol: adkos_protocols::process::PROTOCOL,
            method: adkos_protocols::process::ARGUMENTS,
            transaction: 0,
        };
        assert!(is_arguments(&arguments.encode()));
        let mut buffer = [0; MAX_MESSAGE];
        let mut line = Queued([arguments.encode()].into(), 0);
        let (header, ..) = taken(&mut line, &mut buffer).unwrap();
        assert_eq!((header, line.1), (arguments, 0));
        let none = taken(&mut line, &mut buffer).map(|_| ());
        assert_eq!((none, line.1), (Err(Error::WouldBlock), 0));
    }

    #[test]
    fn only_the_answer_to_another_call_is_late() {
        for kind in [Kind::Response, Kind::Error] {
            assert!(is_late(&message(kind, 7), 8));
            assert!(is_late(&message(kind, 0), 8));
            assert!(!is_late(&message(kind, 8), 8));
        }
        for kind in [Kind::Request, Kind::Event] {
            assert!(!is_late(&message(kind, 7), 8));
        }
        assert!(!is_late(&[], 8));
        assert!(!is_late(&message(Kind::Response, 7)[..15], 8));
    }

    #[test]
    fn each_call_takes_its_own_transaction_and_none_is_zero() {
        let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
        let first = next_transaction(|| 0).unwrap();
        assert_ne!(first, 0);
        assert_eq!(next_transaction(|| 0), Ok(first + 1));
        CALLS.store(u32::MAX - 1, Ordering::Relaxed);
        assert_eq!(next_transaction(|| 0), Ok(u32::MAX));
        assert_eq!(next_transaction(|| 0), Ok(1));
    }
}
