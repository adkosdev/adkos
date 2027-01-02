//! A socket for UDP of this program, over the `internet` and `udp` protocols.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

use core::cell::Cell;

use adkos_protocols::internet::{self, BindRequest, BindResponse};
pub use adkos_protocols::udp::{Address, Burst, Failure, MAX_DATA, Place, ReceiveResponse};
use adkos_protocols::udp::{
    PROTOCOL, READY, ReceiveRequest, Request, SINCE, SendRequest, SendResponse,
};
use adkos_wire::{Bytes, Header, Kind, Wire};

use super::protocol::{self, patience};
use super::{Error, MAX_MESSAGE, release, wait_any};

/// Why a call did not succeed.
pub type Fault = protocol::Fault<Failure>;

/// Why no socket was opened.
pub type NotBound = protocol::Fault<internet::Failure>;

/// A socket, which closes when dropped.
#[derive(Debug)]
pub struct Socket {
    channel: u64,
    /// Whether it is worth trying again what had nothing or no room.
    is_ready: Cell<bool>,
}

impl Socket {
    /// Binds `port` of every address of this machine, or a free one if it is 0,
    /// through `channel`, which speaks `internet`. Returns which port it is too.
    pub fn bind(channel: u64, port: u16) -> Result<(Self, u16), NotBound> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let at = internet::Place::default().with_port(port);
        let request = internet::Request::Bind(BindRequest::default().with_at(at));
        let bound: BindResponse = protocol::ask(
            channel,
            patience::NET,
            |call, bytes, handles| request.encode(call, internet::SINCE, bytes, handles),
            (&mut buffer, &mut slot),
            internet::SINCE,
            internet::Failure::from_value,
        )?;
        let socket = Self {
            channel: bound.socket.raw(),
            is_ready: Cell::new(false),
        };
        Ok((socket, bound.port))
    }

    /// Sends `data` as `burst` says: to whom, and whether it is one message or
    /// several. With [`Failure::Full`], [`Self::wait`] tells when to try again.
    pub fn send(&self, burst: Burst<'_>, data: &[u8]) -> Result<(), Fault> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = SendRequest::default()
            .with_burst(burst)
            .with_data(Bytes(data));
        let sent = self.ask(&Request::Send(request), (&mut buffer, &mut slot));
        sent.map(|SendResponse { .. }| ())
    }

    /// Takes the next message, whose data stay in `buffer`; `None` when none
    /// waits, and [`Self::wait`] tells when one does.
    pub fn receive<'b>(
        &self,
        buffer: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<Option<ReceiveResponse<'b>>, Fault> {
        let request = Request::Receive(ReceiveRequest::default());
        match self.ask(&request, (buffer, slot)) {
            Ok(message) => Ok(Some(message)),
            Err(Fault::Failed(Failure::None)) => Ok(None),
            Err(fault) => Err(fault),
        }
    }

    /// Waits until it is worth trying again, or until `deadline`, which is
    /// [`Error::TimedOut`].
    pub fn wait(&self, deadline: u64) -> Result<(), Error> {
        let mut buffer = [0; MAX_MESSAGE];
        while !self.is_ready.take() {
            wait_any(&[self.channel], deadline)?;
            match protocol::receive_message(self.channel, &mut buffer) {
                Ok((header, _, handle)) => {
                    handle.into_iter().for_each(release);
                    hears(&self.is_ready, &header);
                }
                Err(Error::WouldBlock) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn ask<'b, T: Wire<'b>>(
        &self,
        request: &Request<'_>,
        answer: (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    ) -> Result<T, Fault> {
        protocol::ask_hearing(
            self.channel,
            patience::NET,
            |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
            answer,
            SINCE,
            Failure::from_value,
            |header| hears(&self.is_ready, header),
        )
    }
}

/// Whether `header` is of `ready`, which `is_ready` remembers.
fn hears(is_ready: &Cell<bool>, header: &Header) -> bool {
    let is_it = (header.kind, header.protocol, header.method) == (Kind::Event, PROTOCOL, READY);
    is_ready.set(is_ready.get() || is_it);
    is_it
}

impl Drop for Socket {
    fn drop(&mut self) {
        release(self.channel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ready_is_remembered_and_nothing_else_forgets_it() {
        let is_ready = Cell::new(false);
        let header = |kind, protocol, method| Header {
            kind,
            protocol,
            method,
            transaction: 0,
        };
        let others = [
            header(Kind::Response, PROTOCOL, READY),
            header(Kind::Event, internet::PROTOCOL, READY),
            header(Kind::Event, PROTOCOL, READY + 1),
        ];
        assert!(others.iter().all(|other| !hears(&is_ready, other)));
        assert!(!is_ready.get());
        assert!(hears(&is_ready, &header(Kind::Event, PROTOCOL, READY)));
        assert!(!hears(&is_ready, &others[0]) && is_ready.get());
    }
}
