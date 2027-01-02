//! A socket for UDP of this program, over the `internet` and `udp` protocols.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

use adkos_protocols::internet::{self, BindRequest, BindResponse};
pub use adkos_protocols::udp::{Address, Burst, Failure, MAX_DATA, Place, ReceiveResponse};
use adkos_protocols::udp::{
    PROTOCOL, READY, ReceiveRequest, Request, SINCE, SendRequest, SendResponse,
};
use adkos_wire::{Bytes, Wire};

use super::protocol::{self, patience};
use super::ready::{self, Ready, TAKE};
use super::{Error, MAX_MESSAGE};

/// Why a call did not succeed.
pub type Fault = protocol::Fault<Failure>;

/// Why no socket was opened.
pub type NotOpened = protocol::Fault<internet::Failure>;

/// A socket, which closes when dropped.
#[derive(Debug)]
pub struct Socket(Ready);

impl Socket {
    /// Binds `port` of every address of this machine, or a free one if it is 0,
    /// through `channel`, which speaks `internet`. Returns which port it is too.
    pub fn bind(channel: u64, port: u16) -> Result<(Self, u16), NotOpened> {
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
        let ready = Ready::new(bound.socket.raw(), (PROTOCOL, SINCE, READY));
        Ok((Self(ready), bound.port))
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
        if self.0.is_dry(TAKE).map_err(Fault::Channel)? {
            return Ok(None);
        }
        let request = Request::Receive(ReceiveRequest::default());
        match self.ask(&request, (buffer, slot)) {
            Ok(message) => Ok(Some(message)),
            Err(Fault::Failed(Failure::None)) => {
                self.0.dries(TAKE);
                Ok(None)
            }
            Err(fault) => Err(fault),
        }
    }

    /// Waits until it is worth trying again, or until `deadline`, which is
    /// [`Error::TimedOut`].
    pub fn wait(&self, deadline: u64) -> Result<(), Error> {
        ready::wait(&[&self.0], deadline)
    }

    fn ask<'b, T: Wire<'b>>(
        &self,
        request: &Request<'_>,
        answer: (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    ) -> Result<T, Fault> {
        let encode = |call, level, bytes: &mut [u8], handles: &mut [u64]| {
            request.encode(call, level, bytes, handles)
        };
        self.0.ask(encode, answer, Failure::from_value)
    }
}

/// To wait for it along with others, in [`ready::wait`].
impl AsRef<Ready> for Socket {
    fn as_ref(&self) -> &Ready {
        &self.0
    }
}
