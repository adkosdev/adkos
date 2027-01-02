//! Attack: none, a scenario-only test program that hears only from the shell
//! and `net`, the services it tests
//!
//! Crowds the network service, for the boot scenarios. First it checks that it
//! may not lend channels itself. Next it asks questions on every channel it can
//! get and reads no answer, and checks that `net` still answers its parent.
//! Then it resolves names on one channel while all the others flood `net`
//! with questions, and checks that none waits long. After that it asks its
//! parent for as many channels to `net` as its argument says, holds them all,
//! checks that each one it got answers, and says how many it got and how many
//! were refused. Last, it lets go of them and checks that it can get one again.
//! The scenario sets `net`'s resolver first, so that `adkos.test` has an
//! answer.
//!
//! Exits with 0; 1 if it was given no network; 3 if an ask failed other than
//! by a refusal; 4 if a channel it got does not answer; 5 if no channel was
//! given after letting go; 6 if a refusal took longer than [`PROMPT_MS`]; 7 if
//! a question it leaves the answer of could not be asked; 8 if it could lend a
//! channel; 9 if a name got no address within [`FLOODED_MS`] while the other
//! channels asked for others.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use adkos_user::app::{Network, PARENT};
use adkos_user::internet::{self, Request, ResolveRequest, ResolveResponse};
use adkos_user::{
    CHANNEL_DEPTH, Error, MAX_MESSAGE, clock, protocol, receive, release, say, sleep, socket,
};
use adkos_wire::Text;

adkos_user::entry!(main);

const NAME: &str = "adkos.test";
/// The longest a refused ask may take: a refusal must not wait for anything.
const PROMPT_MS: u64 = 1000;
/// Time for `net` to take the questions still queued on closed channels, so
/// that it lets go of them before the next asks are counted.
const SETTLE_MS: u64 = 2000;
/// How many names are resolved during the flood.
const FLOODED_LOOKUPS: u32 = 8;
/// The longest each may take: `net` sends a lost query again after one second,
/// twice, and gives up after three.
const FLOODED_MS: u64 = 3000;

fn main(start: u64) -> u64 {
    let asks = adkos_user::number(start).unwrap_or(0);
    if !open_is_refused() {
        return 8;
    }
    if !asks_and_never_reads() {
        return 7;
    }
    if !resolves_through_a_flood() {
        return 9;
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

/// Asks `net` for another channel: one program could take the places of all.
/// Checks that it is refused.
fn open_is_refused() -> bool {
    let Ok(net) = network_channel() else {
        return false;
    };
    let lent = internet::lend(net, internet::Share::default());
    release(net);
    let refused = internet::Fault::Failed(internet::Failure::Refused);
    lent == Err(refused)
}

/// Gets channels until one is refused, each left with as many unread answers
/// as it can hold. Each reads the answer to its first question, so `net`
/// remembers it and answers the next ones at once: it has read half of them
/// once the last is sent. The refusal is itself an
/// answer `net` owes the parent, so this never ends when the unread ones take
/// all the messages `net` has.
fn asks_and_never_reads() -> bool {
    let question = ResolveRequest::default().with_name(Text(NAME));
    let request = Request::Resolve(question);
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
        if internet::resolve(channel, NAME).is_err() {
            return false;
        }
        for _ in 0..=2 * CHANNEL_DEPTH {
            let asked =
                protocol::send_waiting(channel, protocol::patience::NET, |bytes, handles| {
                    request.encode(1, internet::SINCE, bytes, handles)
                });
            if asked.is_err() {
                return false;
            }
        }
    }
    let held = !deaf.is_empty();
    deaf.into_iter().for_each(release);
    sleep(SETTLE_MS);
    held
}

/// Resolves names on one channel while every other channel `net` serves asks
/// for new names without waiting, and checks that every lookup finds its
/// address in time.
fn resolves_through_a_flood() -> bool {
    let mut flood = Vec::new();
    loop {
        match network_channel() {
            Ok(channel) => flood.push(channel),
            Err(Error::WouldBlock) => sleep(1),
            Err(Error::AccessDenied) => break,
            Err(_) => return false,
        }
    }
    let Some(asker) = flood.pop().filter(|_| !flood.is_empty()) else {
        return false;
    };
    let answered = (0..FLOODED_LOOKUPS).all(|_| resolves_while(asker, &flood));
    flood.into_iter().chain([asker]).for_each(release);
    sleep(SETTLE_MS);
    answered
}

/// Asks for a new name on `asker` and floods `net` until the answer comes,
/// which must be an address. A flooding channel may be full, but not ended.
fn resolves_while(asker: u64, flood: &[u64]) -> bool {
    let start = clock();
    if asks_for_new_name(asker, protocol::patience::NET).is_err() {
        return false;
    }
    loop {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let answer: Result<ResolveResponse<'_>, internet::Fault> = protocol::take_answer(
            asker,
            (&mut buffer, &mut slot),
            internet::SINCE,
            internet::Failure::from_value,
        );
        match answer {
            Ok(_) => return true,
            Err(internet::Fault::Channel(Error::WouldBlock))
                if clock().saturating_sub(start) < FLOODED_MS => {}
            Err(_) => return false,
        }
        for &channel in flood {
            let sent = asks_for_new_name(channel, 0);
            if !matches!(sent, Ok(()) | Err(Error::TimedOut)) {
                return false;
            }
            while receive(channel, &mut buffer).is_ok() {}
        }
    }
}

/// Asks on `channel`, waiting up to `limit` milliseconds for room, for a name
/// nobody asked for before.
fn asks_for_new_name(channel: u64, limit: u64) -> Result<(), Error> {
    static ASKED: AtomicU32 = AtomicU32::new(0);
    let asked = ASKED.fetch_add(1, Ordering::Relaxed);
    let name = format!("flood{}-{asked}.test", clock());
    let request = Request::Resolve(ResolveRequest::default().with_name(Text(&name)));
    protocol::send_waiting(channel, limit, |bytes, handles| {
        request.encode(1, internet::SINCE, bytes, handles)
    })
}

fn network_channel() -> Result<u64, Error> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = socket::Request::Network(socket::NetworkRequest::default());
    let answer: Result<socket::NetworkResponse, _> =
        socket::call(PARENT, &request, &mut buffer, &mut slot);
    answer
        .map(|answer| answer.channel.raw())
        .map_err(socket::error)
}
