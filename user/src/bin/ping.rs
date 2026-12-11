//! Checks a channel with `pong`: agrees on a level, lends handles, sends
//! three pings, then shares a ring. Its argument is how many more round
//! trips it times after the three, which a `selftest` boot sets and every
//! other boot leaves at zero.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;

use adkos_proto::echo::{self, LendRequest, PingRequest, PingResponse, Request};
use adkos_user::{
    Error, Ring, Shared, channel, close, duplicate, greeter, measure, protocol, rights, write,
};
use adkos_wire::control::{HELLO, Hello, Welcome};
use adkos_wire::{Handle, Header, Kind, MAX_MESSAGE, Text, message, reply};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const CHANNEL: u64 = 1;
const ROUNDS: u64 = 3;
const RING_MESSAGES: u8 = 10;

fn send(request: &Request, transaction: u32, level: u32) -> Result<u64, Error> {
    protocol::send_with(CHANNEL, |bytes, handles| {
        request.encode(transaction, level, bytes, handles)
    })
}

fn lend(label: &str, handle: u64, level: u32) -> Result<u64, Error> {
    let request = Request::Lend(
        LendRequest::default()
            .with_label(Text(label))
            .with_handle(Handle(handle)),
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
    if timed > 0 && !time_handles(level) {
        return 15;
    }
    share(level)
}

/// Sends `pong` the ping of `round` and checks its answer.
fn round_trip(round: u64, level: u32, buffer: &mut [u8; MAX_MESSAGE]) -> bool {
    let transaction = u32::try_from(round.saturating_add(2)).unwrap_or(0);
    let ping = Request::Ping(PingRequest::default().with_round(round));
    if send(&ping, transaction, level).is_err() {
        return false;
    }
    match protocol::wait_message(CHANNEL, buffer) {
        Ok((answer, body, None)) => {
            answer.transaction == transaction
                && answer.method == echo::PING
                && reply(&answer, body, &[], level)
                    == Ok(Ok(PingResponse::default().with_round(round)))
        }
        _ => false,
    }
}

/// Times `tries` more round trips and says their spread in
/// nanoseconds as `ping rtt-ns=min:..,avg:..,p99:..,max:..,slow:x.y%`;
/// false if one failed.
/// Without a cycle counter it says nothing.
fn time_round_trips(tries: u64, level: u32, buffer: &mut [u8; MAX_MESSAGE]) -> bool {
    let Some(rate) = measure::cycles_per_microsecond() else {
        return true;
    };
    let mut round = ROUNDS;
    let mut answered = true;
    let timed = measure::cycles_of(usize::try_from(tries).unwrap_or(usize::MAX), || {
        answered &= round_trip(round, level, buffer);
        round = round.saturating_add(1);
    });
    if !answered {
        return false;
    }
    let Some(timed) = timed else {
        return true;
    };
    let line = format!("ping rtt-ns={}", timed.nanoseconds(rate));
    write(CONSOLE, line.as_bytes()).is_ok()
}

/// How many handles each timed `pass` moves each way.
const HANDLE_COUNTS: [usize; 4] = [0, 1, 4, 16];
/// How many times each count is timed, each run giving its mean.
const RUNS: usize = 10;
/// How many round trips each run times.
const TRIES: usize = 200;

/// Hands `pong` a channel of the third-party `greeter` protocol and times
/// round trips that move [`HANDLE_COUNTS`] handles each way, saying for
/// each count the fastest, mean and slowest of [`RUNS`] run means and the
/// slowest single try, in nanoseconds.
fn time_handles(level: u32) -> bool {
    let Some(rate) = measure::cycles_per_microsecond() else {
        return true;
    };
    let Ok((mine, theirs)) = channel() else {
        return false;
    };
    let timed = lend("greeter", theirs, level).is_ok()
        && greeter::hello(mine) == Ok(greeter::LEVEL)
        && time_counts(mine, rate);
    let _ = close(mine);
    timed
}

fn time_counts(channel: u64, rate: u64) -> bool {
    let mut handles = [0; 16];
    for handle in &mut handles {
        let Ok(copy) = duplicate(CONSOLE, rights::WRITE | rights::TRANSFER) else {
            return false;
        };
        *handle = copy;
    }
    HANDLE_COUNTS.iter().all(|&count| {
        let Some(moved) = handles.get_mut(..count) else {
            return false;
        };
        let mut means = [0; RUNS];
        let mut slowest = 0;
        for mean in &mut means {
            let mut passed = true;
            let Some(spread) = measure::cycles_of(TRIES, || {
                passed &= greeter::pass(channel, moved, greeter::LEVEL).is_ok();
            }) else {
                return false;
            };
            let spread = spread.nanoseconds(rate);
            *mean = spread.mean;
            slowest = slowest.max(spread.max);
            if !passed {
                return false;
            }
        }
        let (min, max) = (means.iter().min(), means.iter().max());
        let avg = means.iter().sum::<u64>() / RUNS as u64;
        let line = format!(
            "ping pass handles={count} runs={RUNS} tries={TRIES} run-mean-ns=min:{},avg:{avg},max:{} slowest-try-ns={slowest}",
            min.unwrap_or(&0),
            max.unwrap_or(&0),
        );
        write(CONSOLE, line.as_bytes()).is_ok()
    })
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
