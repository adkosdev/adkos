//! Checks a channel with `pong`: agrees on a level, lends handles, sends
//! three pings, then shares a ring. Its argument is how many more round
//! trips it times after the three, which a `selftest` boot sets and every
//! other boot leaves at zero.
//!
//! Attack: pending LF-9, test programs leave the release image
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;

use adkos_protocols::echo::{self, LendRequest, PingRequest, PingResponse, Request};
use adkos_user::{
    Error, Ring, Shared, call_by_interrupt, duplicate, kernel_entries, measure, protocol, receive,
    rights, write,
};
use adkos_wire::control::{HELLO, Hello, Welcome};
use adkos_wire::{Handle, Header, Kind, MAX_MESSAGE, Text, message, reply};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const CHANNEL: u64 = 1;
const ROUNDS: u64 = 3;
const RING_MESSAGES: u8 = 10;
/// How many round trips `ping` times while it polls for the answer.
const BUSY_ROUND_TRIPS: usize = 100;

fn send(request: &Request, transaction: u32, level: u32) -> Result<u64, Error> {
    protocol::send_with(CHANNEL, |bytes, handles| {
        request.encode(transaction, level, bytes, handles)
    })
}

fn lend(label: &str, handle: u64, level: u32) -> Result<u64, Error> {
    let request = Request::Lend(
        LendRequest::default()
            .with_label(Text(label))
            .with_handle(Handle::new(handle)),
    );
    send(&request, 0, level)
}

/// Agrees on a level with `pong`.
fn hello(buffer: &mut [u8; MAX_MESSAGE]) -> Option<u32> {
    let header = Header {
        kind: Kind::Request,
        protocol: echo::PROTOCOL,
        method: HELLO,
        transaction: 1,
    };
    let range = Hello {
        min: echo::SINCE,
        max: echo::SINCE,
        name: None,
    };
    protocol::send_with(CHANNEL, |bytes, handles| {
        message(header, &range, 0, bytes, handles)
    })
    .ok()?;
    match protocol::wait_message(CHANNEL, buffer).ok()? {
        (answer, body, None) if answer.transaction == 1 && answer.method == HELLO => {
            match reply::<Welcome>(&answer, body, &[], 0) {
                Ok(Ok(Welcome { level })) => Some(level),
                _ => None,
            }
        }
        _ => None,
    }
}

fn main(timed: u64) -> u64 {
    let mut buffer = [0; MAX_MESSAGE];
    let Some(level) = hello(&mut buffer) else {
        return 13;
    };
    let Ok(lent) = duplicate(CONSOLE, rights::WRITE | rights::TRANSFER) else {
        return 1;
    };
    if lend("console", lent, level).is_err() {
        return 2;
    }
    if lend("again", lent, level) != Err(Error::BadHandle) {
        return 3;
    }
    let Ok(kept) = duplicate(CONSOLE, rights::WRITE) else {
        return 4;
    };
    if lend("kept", kept, level) != Err(Error::AccessDenied) {
        return 5;
    }
    for round in 0..ROUNDS {
        if !round_trip(round, level, &mut buffer) {
            return 7;
        }
    }
    if write(CONSOLE, b"ping got 3 pongs").is_err() {
        return 8;
    }
    if timed > 0 && !time_round_trips(timed, level, &mut buffer) {
        return 14;
    }
    share(level)
}

/// Sends `pong` the ping of `round` and checks its answer.
fn round_trip(round: u64, level: u32, buffer: &mut [u8; MAX_MESSAGE]) -> bool {
    let transaction = u32::try_from(round.saturating_add(2)).unwrap_or(0);
    if send_ping(round, transaction, level).is_err() {
        return false;
    }
    match protocol::wait_message(CHANNEL, buffer) {
        Ok((answer, body, None)) => is_answer(round, transaction, answer, body, level),
        _ => false,
    }
}

/// Like [`round_trip`], but polls for the answer with `receive` instead of
/// waiting, as a program that goes on working after it wakes another does.
fn busy_round_trip(round: u64, level: u32, buffer: &mut [u8; MAX_MESSAGE]) -> bool {
    let transaction = u32::try_from(round.saturating_add(2)).unwrap_or(0);
    if send_ping(round, transaction, level).is_err() {
        return false;
    }
    let len = loop {
        match receive(CHANNEL, buffer) {
            Err(Error::WouldBlock) => {}
            Ok((len, None)) => break len,
            _ => return false,
        }
    };
    match buffer.get(..len).map(Header::decode) {
        Some(Ok((answer, body))) => is_answer(round, transaction, answer, body, level),
        _ => false,
    }
}

fn send_ping(round: u64, transaction: u32, level: u32) -> Result<u64, Error> {
    send(
        &Request::Ping(PingRequest::default().with_round(round)),
        transaction,
        level,
    )
}

fn is_answer(round: u64, transaction: u32, answer: Header, body: &[u8], level: u32) -> bool {
    answer.transaction == transaction
        && answer.method == echo::PING
        && reply(&answer, body, &[], level) == Ok(Ok(PingResponse::default().with_round(round)))
}

/// Times `tries` more round trips, then [`BUSY_ROUND_TRIPS`] that poll for
/// the answer, then `tries` with both programs calling by interrupt in turns
/// with `tries` by `syscall`, and says their spreads in nanoseconds and how
/// many times `ping` entered the kernel for each of the first ones, on
/// average, as
/// `ping rtt-ns=min:..,avg:..,p90:..,max:..,near:k/n,p99:..,slow:x.y% entries=x.yy busy-rtt-ns=... old-rtt-ns=... new-rtt-ns=...`;
/// false if one failed.
/// Without a cycle counter it says nothing.
fn time_round_trips(tries: u64, level: u32, buffer: &mut [u8; MAX_MESSAGE]) -> bool {
    let Some(rate) = measure::cycles_per_microsecond() else {
        return true;
    };
    let tries_each = usize::try_from(tries).unwrap_or(usize::MAX);
    let mut answered = true;
    let mut round = ROUNDS;
    let mut entries = 0_u64;
    let timed = measure::cycles_of(tries_each, || {
        let before = kernel_entries();
        answered &= round_trip(round, level, buffer);
        entries = entries.saturating_add(kernel_entries().saturating_sub(before));
        round = round.saturating_add(1);
    });
    let busy = measure::cycles_of(BUSY_ROUND_TRIPS, || {
        answered &= busy_round_trip(round, level, buffer);
        round = round.saturating_add(1);
    });
    round = measure::IN_TURNS;
    answered &= round_trip(round, level, buffer);
    let turns = measure::cycles_in_turns(tries_each, || {
        round = round.saturating_add(1);
        call_by_interrupt(measure::by_interrupt(round));
        answered &= round_trip(round, level, buffer);
    });
    let (Some(timed), Some(busy), Some([old, new]), true) = (timed, busy, turns, answered) else {
        return false;
    };
    let line = format!(
        "ping rtt-ns={} entries={} busy-rtt-ns={} old-rtt-ns={} new-rtt-ns={}",
        timed.nanoseconds(rate),
        measure::average(entries, tries),
        busy.nanoseconds(rate),
        old.nanoseconds(rate),
        new.nanoseconds(rate)
    );
    write(CONSOLE, line.as_bytes()).is_ok()
}

fn share(level: u32) -> u64 {
    let Ok((memory, shared)) = Shared::create(1) else {
        return 9;
    };
    let Some(ring) = Ring::new(shared.words()) else {
        return 10;
    };
    for index in 0..RING_MESSAGES {
        if !ring.push(&[b'r', b'i', b'n', b'g', b'0'.saturating_add(index)]) {
            return 11;
        }
    }
    if lend("ring", memory, level).is_err() {
        return 12;
    }
    0
}
