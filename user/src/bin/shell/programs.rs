//! A program the shell runs, and the services it lends it.
//!
//! Attack: `fuzz protocol_bytes`

#![forbid(unsafe_code)]

use adkos_protocols::time::Reading;
use adkos_wire as wire;

use adkos_user::client::Client;
use adkos_user::lending::Lender;
use adkos_user::run_steps::{Next, Program};
use adkos_user::{
    Child, Ended, Error, FOREVER, MAX_MESSAGE, account, channel, input, keys, lent_files,
    net_steps, protocol, receive, release, send, sleep, socket, time, wait_any,
};

use adkos_protocols::program;

use super::services::Net;
use super::{INPUT, TIME};

/// A program that was started, on its channel.
pub struct Started(Child);

/// The most handles a message brings of the protocols the shell answers a
/// program on.
const MESSAGE_HANDLES: usize = if program::MESSAGE_HANDLES > socket::MESSAGE_HANDLES {
    program::MESSAGE_HANDLES
} else {
    socket::MESSAGE_HANDLES
};

impl Started {
    pub fn new(child: Child) -> Self {
        protocol::limit(child.channel, MESSAGE_HANDLES);
        Self(child)
    }
}

impl Program for Started {
    fn next(&self, channels: &[u64]) -> Result<Next, Error> {
        let awaited = Next::awaited(self.0.process, INPUT, channels);
        let ready = wait_any(&awaited, FOREVER)?;
        Next::of(ready, &awaited, || {
            input::take(INPUT).ok().and_then(keys::typed)
        })
        .ok_or(Error::BadCall)
    }

    fn receive(
        &self,
        channel: u64,
        message: &mut [u8; MAX_MESSAGE],
    ) -> Result<(usize, Option<u64>), Error> {
        receive(channel, message)
    }

    fn pause(&self) {
        sleep(1);
    }

    fn kill(&self) -> Result<u64, Error> {
        self.0.kill()
    }

    fn ended<'r>(&self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<Ended<'r>, Error> {
        self.0.ended(reply)
    }

    fn close(&self) {
        self.0.close();
    }
}

impl Client for Started {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        send(self.0.channel, message, handle).map(drop)
    }

    fn release(&self, handle: u64) {
        release(handle);
    }
}

impl Lender for Started {
    fn account<'b, T: wire::Wire<'b>>(
        &self,
        session: u64,
        request: &account::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, account::Fault> {
        account::call(session, request, reply, slot)
    }

    fn own(&self) -> u64 {
        self.0.channel
    }

    fn channel(&self) -> Option<(u64, u64)> {
        let (end, given) = channel().ok()?;
        protocol::limit(end, lent_files::MESSAGE_HANDLES);
        Some((end, given))
    }

    fn answer_on(&self, channel: u64, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        send(channel, message, handle).map(drop)
    }

    fn network(&self) -> Option<u64> {
        net_steps::share(&Net)
    }

    fn time(&self) -> Option<Reading> {
        time::read(TIME).ok()
    }
}
