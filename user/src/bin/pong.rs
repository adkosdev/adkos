//! Attack: pending LF-9, test programs leave the release image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;

use adkos_protocols::echo::{self, LendRequest, PingResponse, Request};
use adkos_user::{Ring, Shared, call_by_interrupt, kernel_entries, measure, protocol, write};
use adkos_wire::control::{Accepted, HELLO, Session};
use adkos_wire::{Header, Kind, MAX_MESSAGE, Text, message};

adkos_user::entry!(main);

const CHANNEL: u64 = 0;
const ROUNDS: u64 = 3;

fn drain(memory: u64, console: u64) -> u64 {
    let Ok(shared) = Shared::map(memory) else {
        return 5;
    };
    let Some(ring) = Ring::new(shared.words()) else {
        return 6;
    };
    let mut message = [0; 8];
    for index in 0..10 {
        if ring.pop(&mut message) != Some(5)
            || message[..5] != [b'r', b'i', b'n', b'g', b'0'.saturating_add(index)]
        {
            return 7;
        }
    }
    if ring.pop(&mut message).is_some() || write(console, b"pong read 10 ring messages").is_err() {
        return 8;
    }
    0
}

/// Says how many times `pong` entered the kernel, on average, for each of
/// the `answers` timed pings it answered; true if it said nothing.
fn say_entries(console: u64, entries: u64, answers: u64) -> bool {
    if answers == 0 {
        return true;
    }
    let line = format!("pong entries={}", measure::average(entries, answers));
    write(console, line.as_bytes()).is_ok()
}

/// Answers the first message, which must be `hello`, with the level to use.
fn hello(buffer: &mut [u8; MAX_MESSAGE]) -> Option<u32> {
    let (header, body, None) = protocol::wait_message(CHANNEL, buffer).ok()? else {
        return None;
    };
    let asked = (header.kind, header.protocol, header.method);
    if asked != (Kind::Request, echo::PROTOCOL, HELLO) || header.transaction == 0 {
        return None;
    }
    let levels = echo::speaks::<{ echo::SINCE }>();
    let Accepted::Hello(agreed) = Session::default().accept(HELLO, body, levels) else {
        return None;
    };
    let kind = if agreed.is_ok() {
        Kind::Response
    } else {
        Kind::Error
    };
    let answer = Header { kind, ..header };
    protocol::send_with(CHANNEL, |bytes, handles| match agreed {
        Ok(welcome) => message(answer, &welcome, 0, bytes, handles),
        Err(code) => message(answer, &code, 0, bytes, handles),
    })
    .ok()?;
    agreed.ok().map(|welcome| welcome.level)
}

/// The next request, with the handle it carried kept in `handles`.
fn next<'a>(
    buffer: &'a mut [u8; MAX_MESSAGE],
    handles: &'a mut [u64; 1],
    level: u32,
) -> Option<(Header, Request<'a>)> {
    let (header, body, handle) = protocol::wait_message(CHANNEL, buffer).ok()?;
    let received = match handle {
        Some(handle) => {
            handles[0] = handle;
            &handles[..]
        }
        None => &[],
    };
    let request = Request::decode(&header, body, received, level).ok()?;
    Some((header, request))
}

fn main(timed: u64) -> u64 {
    let mut buffer = [0; MAX_MESSAGE];
    let Some(level) = hello(&mut buffer) else {
        return 9;
    };
    let Some((
        _,
        Request::Lend(LendRequest {
            label: Text("console"),
            handle: console,
            ..
        }),
    )) = next(&mut buffer, &mut [0], level)
    else {
        return 1;
    };
    let console = console.raw();
    if write(console, b"pong got a console handle").is_err() {
        return 2;
    }
    let mut rounds = 0;
    let mut timed_from = 0_u64;
    let mut answered_at = 0_u64;
    loop {
        let (header, round) = match next(&mut buffer, &mut [0], level) {
            Some((header, Request::Ping(ping))) => (header, ping.round),
            Some((
                _,
                Request::Lend(LendRequest {
                    label: Text("ring"),
                    handle: memory,
                    ..
                }),
            )) if rounds >= ROUNDS => {
                let entries = answered_at.saturating_sub(timed_from);
                if timed > 0 && !say_entries(console, entries, rounds.saturating_sub(ROUNDS)) {
                    return 10;
                }
                return drain(memory.raw(), console);
            }
            _ => return 3,
        };
        rounds = rounds.saturating_add(1);
        call_by_interrupt(measure::by_interrupt(round));
        let answer = Header {
            kind: Kind::Response,
            ..header
        };
        let sent = protocol::send_with(CHANNEL, |bytes, handles| {
            message(
                answer,
                &PingResponse::default().with_round(round),
                level,
                bytes,
                handles,
            )
        });
        if sent.is_err() {
            return 4;
        }
        answered_at = kernel_entries();
        if rounds == ROUNDS {
            timed_from = answered_at;
        }
    }
}
