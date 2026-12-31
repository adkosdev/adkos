//! Attack: `fuzz serve_time`

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use adkos_bootinfo::Clock;
use adkos_protocols::time::Reading;
use adkos_serve::time::{self, LEVELS};
use adkos_user::protocol::{self, Session};
use adkos_user::{Error, FOREVER, MAX_MESSAGE, release, wait_any};
use adkos_wire::Kind;

adkos_user::entry!(main);

/// The channels to its clients: the shell, which asks for the programs it runs,
/// and `files`.
const CLIENTS: [u64; 2] = [0, 1];

/// Answers the message on `client`; one that cannot be read, or an answer it
/// has no room for, is dropped.
fn serve(reading: Reading, client: u64, session: &mut Session) -> Result<(), Error> {
    let mut buffer = [0; MAX_MESSAGE];
    let (header, body, moved) = protocol::receive_message(client, &mut buffer)?;
    moved.into_iter().for_each(release);
    if header.kind != Kind::Request {
        return Ok(());
    }
    let accepted = protocol::accept(client, session, &header, body, LEVELS)?;
    let Some(level) = accepted.filter(|_| header.transaction != 0) else {
        return Ok(());
    };
    let sent = protocol::send_with(client, |bytes, _| {
        time::answer(reading, (&header, body), (level, bytes)).map(|len| (len, 0))
    });
    sent.map(drop)
}

/// `argument` is the firmware clock at the start as [`Clock::digits`], or 0. It
/// ends when no client is left.
fn main(argument: u64) -> u64 {
    let started = Clock::from_digits(argument).and_then(Clock::nanoseconds);
    let reading = time::kept(started);
    let mut clients = CLIENTS.map(|client| (client, Session::default())).to_vec();
    while !clients.is_empty() {
        let channels: Vec<u64> = clients.iter().map(|&(client, _)| client).collect();
        let Ok(ready) = wait_any(&channels, FOREVER) else {
            return 1;
        };
        let Some((client, session)) = clients.get_mut(ready) else {
            return 1;
        };
        if let Err(Error::PeerClosed | Error::BadHandle) = serve(reading, *client, session) {
            clients.remove(ready);
        }
    }
    0
}
