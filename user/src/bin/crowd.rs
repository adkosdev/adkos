//! Attack: none, a scenario-only test program that hears only from the shell
//! and `net`, the services it tests
//!
//! Crowds the network service, for the boot scenarios. First it opens a lane
//! on memory too small for one and checks that `net` ends that channel
//! instead of leaving it unanswered. Then it asks its parent for as many
//! channels to `net` as its argument says, each with its lane, holds them
//! all, checks that each one it got answers, and says how many it got and how
//! many were refused. Last, it lets go of them and checks that it can get one
//! again. The scenario sets `net`'s resolver first, so that `adkos.test` is
//! answered from its cache.
//!
//! Exits with 0; 1 if it was given no network; 2 if the bad lane was not
//! ended; 3 if an ask failed other than by a refusal; 4 if a channel it got
//! does not answer; 5 if no channel was given after letting go; 6 if a
//! refusal took longer than [`PROMPT_MS`].

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use adkos_user::app::{Network, PARENT};
use adkos_user::lane::Lane;
use adkos_user::{Error, MAX_MESSAGE, call, checked, clock, close, say, socket, wait};

adkos_user::entry!(main);

const NAME: &str = "adkos.test";
/// The longest a refused ask may take: a refusal must not wait for anything.
const PROMPT_MS: u64 = 1000;

fn main(start: u64) -> u64 {
    let asks = adkos_user::number(start).unwrap_or(0);
    if !bad_lane_is_ended() {
        return 2;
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

/// Opens a lane on one page, too small for its two rings, and waits for the
/// channel to close.
fn bad_lane_is_ended() -> bool {
    let Ok(channel) = network_channel() else {
        return false;
    };
    let Ok(memory) = checked(call::SHARE, [1, 0, 0, 0]) else {
        return false;
    };
    let ended = Lane::offer(channel, memory).is_ok()
        && wait(channel, &mut [0; MAX_MESSAGE]) == Err(Error::PeerClosed);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the result is whether the peer closed first; closing our end after it cannot change that"
    )]
    let _ = close(channel);
    ended
}

fn network_channel() -> Result<u64, Error> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = socket::Request::Network(socket::NetworkRequest::default());
    let answer: socket::NetworkResponse =
        socket::call(PARENT, &request, &mut buffer, &mut slot).map_err(socket::error)?;
    Ok(answer.channel.raw())
}
