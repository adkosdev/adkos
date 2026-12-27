//! A program the shell runs, and the services it lends it.
//!
//! Attack: `fuzz protocol_bytes`

#![forbid(unsafe_code)]

use adkos_wire as wire;

use adkos_user::client::Client;
use adkos_user::lending::Lender;
use adkos_user::run_steps::{Next, Program};
use adkos_user::{
    Child, Ended, Error, FOREVER, MAX_MESSAGE, account, file, input, net_steps, protocol, receive,
    release, send, sleep, socket, wait_any,
};

use super::services::Net;
use super::{FILES, INPUT};

/// A program that was started, on its channel.
pub struct Started(Child);

/// The most handles a message brings of the protocols the shell answers a
/// program on.
const MESSAGE_HANDLES: usize = if file::MESSAGE_HANDLES > socket::MESSAGE_HANDLES {
    file::MESSAGE_HANDLES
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
    fn next(&self) -> Result<Next, Error> {
        let ready = wait_any(&Next::awaited(&self.0, INPUT), FOREVER)?;
        Ok(Next::of(ready, || input::take(INPUT).ok()))
    }

    fn receive(&self, message: &mut [u8; MAX_MESSAGE]) -> Result<(usize, Option<u64>), Error> {
        receive(self.0.channel, message)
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

    fn files<'b>(
        &self,
        request: &file::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(wire::Header, &'b [u8], Option<u64>), Error> {
        protocol::call(
            FILES,
            protocol::patience::FILES,
            |call, bytes, handles| request.encode(call, file::SINCE, bytes, handles),
            reply,
        )
    }

    fn network(&self) -> Option<u64> {
        net_steps::share(&Net)
    }
}
