//! The programs the shell runs in the foreground, and the services it lends
//! them.
//!
//! Attack: `fuzz protocol_bytes`

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_protocols::file::Request as FileRequest;
use adkos_wire as wire;

use adkos_user::client::Client;
use adkos_user::lending::{Lender, Lent};
use adkos_user::net_steps;
use adkos_user::run_steps::{Next, Programs, Running};
use adkos_user::{
    Ended, Error, FOREVER, MAX_MESSAGE, Options, account, duplicate, file, input, load, protocol,
    receive, release, rights, send, sleep, spawn, wait_any,
};
use zeroize::Zeroize;

use super::services::{Net, read};
use super::{CONSOLE, FILES, INPUT, LAUNCHER};

/// The boot archive and the files service, where programs come from.
pub struct Archive;

impl Programs for Archive {
    fn output(&self) -> Option<u64> {
        duplicate(CONSOLE, rights::ALL).ok()
    }

    fn release(&self, handle: u64) {
        release(handle);
    }

    fn read(&self, path: &str, suffix: &[u8]) -> Result<Vec<u8>, file::Fault> {
        read(path, suffix)
    }

    fn spawn(&self, name: &str, options: &Options<'_>) -> Result<adkos_user::Child, Error> {
        spawn(LAUNCHER, name, options)
    }

    fn load(&self, image: &[u8], options: &Options<'_>) -> Result<adkos_user::Child, Error> {
        load(LAUNCHER, image, options)
    }
}

/// The program that holds the console, and what it was lent.
pub struct Foreground<'g> {
    pub child: adkos_user::Child,
    pub lent: Lent<'g, Child>,
}

impl Running for Foreground<'_> {
    fn next(&mut self) -> Result<Next, Error> {
        let ready = wait_any(&Next::awaited(&self.child, INPUT), FOREVER)?;
        Ok(Next::of(ready, || input::receive(INPUT).ok()))
    }

    fn serve(&mut self, reply: &mut [u8; MAX_MESSAGE]) {
        let Ok((len, moved)) = receive(self.child.channel, reply) else {
            sleep(1);
            return;
        };
        let message = Secret::new(Vec::from(reply.get(..len).unwrap_or_default()));
        reply.zeroize();
        self.lent.serve(message.expose(), moved);
    }

    fn kill(&mut self) -> bool {
        self.child.kill().is_ok()
    }

    fn ended<'r>(&mut self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<Ended<'r>, Error> {
        self.child.ended(reply)
    }
}

/// The channel of a program the shell runs, and the services it lends it.
pub struct Child(pub u64);

impl Client for Child {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        send(self.0, message, handle).map(drop)
    }

    fn release(&self, handle: u64) {
        release(handle);
    }
}

impl Lender for Child {
    fn account<'b, T: wire::Wire<'b>>(
        &self,
        session: u64,
        request: &account::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, account::Fault> {
        account::call(session, request, reply, slot)
    }

    fn files<'b>(
        &self,
        request: &FileRequest<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(wire::Header, &'b [u8], Option<u64>), Error> {
        protocol::call(
            FILES,
            |bytes, handles| request.encode(protocol::CALL, file::SINCE, bytes, handles),
            reply,
        )
    }

    fn network(&self) -> Option<u64> {
        net_steps::share(&Net)
    }
}
