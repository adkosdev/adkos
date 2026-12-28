//! Attack: none, a scenario-only test program that hears only from the shell
//! and `net`, the services it tests
//!
//! Crowds the network service, for the boot scenarios. First it opens a lane
//! on memory too small for one, read-only or lent for a time, and checks that
//! `net` ends each channel instead of leaving it unanswered, and that it may
//! not lend channels itself. Next it asks questions on every channel it can
//! get and reads no answer, and checks that `net` still answers its parent.
//! Then it asks its parent for as many channels to `net` as its argument
//! says, each with its lane, holds them all, checks that each one it got
//! answers, and says how many it got and how many were refused. Last, it lets
//! go of them and checks that it can get one again. The scenario sets `net`'s
//! resolver first, so that `adkos.test` has an answer.
//!
//! Exits with 0; 1 if it was given no network; 2 if a bad lane was not
//! ended; 3 if an ask failed other than by a refusal; 4 if a channel it got
//! does not answer; 5 if no channel was given after letting go; 6 if a
//! refusal took longer than [`PROMPT_MS`]; 7 if a question it leaves the
//! answer of could not be asked; 8 if it could lend a channel.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use adkos_user::app::{Network, PARENT};
use adkos_user::lane::Lane;
use adkos_user::{
    CHANNEL_DEPTH, Error, FOREVER, MAX_MESSAGE, clock, close, duplicate_until, protocol, release,
    rights, say, share, sleep, socket, wait,
};

adkos_user::entry!(main);

const NAME: &str = "adkos.test";
/// The longest a refused ask may take: a refusal must not wait for anything.
const PROMPT_MS: u64 = 1000;
/// Time for `net` to take the questions still queued on closed channels, so
/// that it lets go of them before the next asks are counted.
const SETTLE_MS: u64 = 2000;
/// Pages enough for a lane.
const LANE_PAGES: u64 = 5;
/// How long memory lent for a time lasts: longer than `net` takes to map it.
const LENT_MS: u64 = 60_000;
/// How long `net` may take over a question whose answer is never read.
const PATIENCE_MS: u32 = 1000;

fn main(start: u64) -> u64 {
    let asks = adkos_user::number(start).unwrap_or(0);
    if !bad_lanes().into_iter().all(lane_is_ended) {
        return 2;
    }
    if !open_is_refused() {
        return 8;
    }
    if !asks_and_never_reads() {
        return 7;
    }
    let mut held = Vec::new();
    let mut refused = 0_u64;
    for _ in 0..asks {
        let asked = clock();
        match Network::ask() {
            Ok(network) => held.push(network),
            Err(Error::AccessDenied) if clock().saturating_sub(asked) > PROMPT_MS => return 6,
            Err(Error::AccessDenied) if !held.is_empty() => refused = refused.saturating_add(1),
            Err(Error::AccessDenied) => return 1,
            Err(error) => {
                say!("crowd failed: {error:?}");
                return 3;
            }
        }
    }
    if held.iter().any(|network| network.resolve(NAME).is_err()) {
        return 4;
    }
    say!("crowd held {} networks, {refused} refused", held.len());
    drop(held);
    if Network::ask()
        .and_then(|network| network.resolve(NAME))
        .is_err()
    {
        return 5;
    }
    say!("crowd got a network again");
    0
}

/// Memory `net` must not serve a lane on: too small for the two rings, which
/// it cannot write to, and which would go away while `net` uses it.
fn bad_lanes() -> [Result<u64, Error>; 3] {
    let lend = |rights, until| {
        let memory = share(LANE_PAGES)?;
        let lent = duplicate_until(memory, rights, until);
        release(memory);
        lent
    };
    let read_only = rights::MAP | rights::READ | rights::TRANSFER;
    [
        share(1),
        lend(read_only, FOREVER),
        lend(rights::ALL, clock().saturating_add(LENT_MS)),
    ]
}

/// Opens a lane on `memory`.
fn offers_lane(channel: u64, memory: Result<u64, Error>) -> bool {
    let Ok(memory) = memory else {
        return false;
    };
    loop {
        match Lane::offer(channel, memory) {
            Err(Error::WouldBlock) => sleep(1),
            offered => return offered.is_ok(),
        }
    }
}

/// Asks `net` to serve a channel it answers on already: it would then hold
/// both ends, which would never close, and lose a place for good. Checks that
/// it is refused.
fn open_is_refused() -> bool {
    let (Ok(net), Ok(network)) = (network_channel(), ask_network()) else {
        return false;
    };
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let open = socket::OpenRequest::default().with_channel(network.channel);
    let answer: Result<socket::OpenResponse, _> =
        socket::call(net, &socket::Request::Open(open), &mut buffer, &mut slot);
    release(net);
    answer.map_err(socket::error) == Err(Error::AccessDenied)
}

/// Whether `net` ends the channel of a program that opens, first thing, a
/// lane on `memory`.
fn lane_is_ended(memory: Result<u64, Error>) -> bool {
    let Ok(channel) = network_channel() else {
        return false;
    };
    let ended = offers_lane(channel, memory)
        && wait(channel, &mut [0; MAX_MESSAGE]) == Err(Error::PeerClosed);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the result is whether the peer closed first; closing our end after it cannot change that"
    )]
    let _ = close(channel);
    ended
}

/// Gets channels until one is refused, each left with as many unread answers
/// as it can hold: each reads the answer to its first question, so `net`
/// remembers it and answers the next ones at once. `net` has read half of the questions once the last is
/// sent, and answers each before it reads the next. A bad lane then must not
/// make `net` let go of a channel whose answers still count against it. The
/// refusal is itself an answer `net` owes the parent, so this never ends when
/// the unread ones take all the messages `net` has.
fn asks_and_never_reads() -> bool {
    let mut question = socket::ResolveRequest::default().with_patience(PATIENCE_MS);
    question.name.0 = NAME;
    let request = socket::Request::Resolve(question);
    let mut deaf = Vec::new();
    loop {
        let channel = match network_channel() {
            Ok(channel) => channel,
            Err(Error::AccessDenied) => break,
            Err(Error::WouldBlock) => {
                sleep(1);
                continue;
            }
            Err(_) => return false,
        };
        deaf.push(channel);
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let first: Result<socket::ResolveResponse, _> =
            socket::call(channel, &request, &mut buffer, &mut slot);
        if first.is_err() {
            return false;
        }
        for _ in 0..=2 * CHANNEL_DEPTH {
            let asked =
                protocol::send_waiting(channel, protocol::patience::NET, |bytes, handles| {
                    request.encode(1, socket::SINCE, bytes, handles)
                });
            if asked.is_err() {
                return false;
            }
        }
        if !offers_lane(channel, share(1)) {
            return false;
        }
    }
    let held = !deaf.is_empty();
    deaf.into_iter().for_each(release);
    sleep(SETTLE_MS);
    held
}

fn network_channel() -> Result<u64, Error> {
    ask_network().map(|answer| answer.channel.raw())
}

fn ask_network() -> Result<socket::NetworkResponse, Error> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = socket::Request::Network(socket::NetworkRequest::default());
    socket::call(PARENT, &request, &mut buffer, &mut slot).map_err(socket::error)
}
