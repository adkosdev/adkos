//! Attack: `fuzz serve_time`

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use adkos_bootinfo::Clock;
use adkos_protocols::time::MESSAGE_HANDLES;
use adkos_serve::time::{Service, kept};
use adkos_user::{Error, FOREVER, MAX_MESSAGE, protocol, receive, release, send, wait_any};

adkos_user::entry!(main);

/// The channel to the shell, which asks for the programs it runs.
const SHELL: u64 = 0;
/// The channel to `users`, which sets the time for the owner of the machine.
const USERS: u64 = 1;
/// The channel to `files`.
const FILES: u64 = 2;

/// `argument` is the firmware clock at the start as [`Clock::digits`], or 0. It
/// ends when no client is left.
fn main(argument: u64) -> u64 {
    let started = Clock::from_digits(argument).and_then(Clock::nanoseconds);
    for client in [SHELL, USERS, FILES] {
        protocol::limit(client, MESSAGE_HANDLES);
    }
    let mut service = Service::new(kept(started), USERS, [SHELL, FILES]);
    let mut buffer = [0; MAX_MESSAGE];
    loop {
        let channels = service.channels();
        if channels.is_empty() {
            return 0;
        }
        let ready = wait_any(&channels, FOREVER);
        let Some(&channel) = ready.ok().and_then(|ready| channels.get(ready)) else {
            return 1;
        };
        match receive(channel, &mut buffer) {
            Ok((len, moved)) => {
                moved.into_iter().for_each(release);
                let message = buffer.get(..len).unwrap_or_default();
                service.answer(channel, message, |to, answer| {
                    send(to, answer, None).is_ok()
                });
            }
            Err(Error::PeerClosed | Error::BadHandle) => service.close(channel),
            Err(_) => {}
        }
    }
}
