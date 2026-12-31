//! Attack: `fuzz serve_time`

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_bootinfo::Clock;
use adkos_protocols::time::Reading;
use adkos_serve::time::{self, LEVELS};
use adkos_user::protocol::{self, Session};
use adkos_user::{Error, MAX_MESSAGE, release};
use adkos_wire::Kind;

adkos_user::entry!(main);

const FILES: u64 = 0;

/// Answers one message of `files`; one that cannot be read, or an answer it has
/// no room for, is dropped.
fn serve(reading: Reading, session: &mut Session) -> Result<(), Error> {
    let mut buffer = [0; MAX_MESSAGE];
    let (header, body, moved) = protocol::wait_message(FILES, &mut buffer)?;
    moved.into_iter().for_each(release);
    if header.kind != Kind::Request {
        return Ok(());
    }
    let accepted = protocol::accept(FILES, session, &header, body, LEVELS)?;
    let Some(level) = accepted.filter(|_| header.transaction != 0) else {
        return Ok(());
    };
    let sent = protocol::send_with(FILES, |bytes, _| {
        time::answer(reading, (&header, body), (level, bytes)).map(|len| (len, 0))
    });
    sent.map(drop)
}

/// `argument` is the firmware clock at the start as [`Clock::digits`], or 0.
fn main(argument: u64) -> u64 {
    let started = Clock::from_digits(argument).and_then(Clock::nanoseconds);
    let reading = time::kept(started);
    let mut session = Session::default();
    loop {
        if let Err(Error::PeerClosed | Error::BadHandle) = serve(reading, &mut session) {
            return 0;
        }
    }
}
