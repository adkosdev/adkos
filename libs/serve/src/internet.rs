//! The `internet` protocol, which opens sockets that are each a channel of its
//! own, served by `net` over its TCP/IP stack. Only `bind` is served yet.
//!
//! Attack: `fuzz serve_internet`

use alloc::collections::BTreeMap;

use adkos_net::{Address, Limit, Owner, Stack};
use adkos_protocols::internet::{BindResponse, Failure, Place, Request};
use adkos_wire::{self as wire, Handle, Header, status};

use crate::directory::Pairs;
use crate::udp::Socket;

/// The first of the ports that a program gets when it asks for any.
pub const EPHEMERAL: u16 = 49152;

/// Where frames for the network go.
pub trait Link {
    fn send(&mut self, frame: &[u8]);
}

/// Who asks for a socket, and who the socket is going to be for the stack: what
/// it holds is lent by the first one, so it may outlive it.
#[derive(Debug, Clone, Copy)]
pub struct Opener {
    pub owner: Owner,
    pub socket: Owner,
    /// A number that nobody can guess, other each time.
    pub seed: u32,
}

/// The UDP sockets that are open, by their channel.
pub type Sockets = BTreeMap<u64, Socket>;

/// What answers a request: the stack, the sockets, and what goes out.
#[derive(Debug)]
pub struct Service<'s, P> {
    pub stack: &'s mut Stack,
    pub sockets: &'s mut Sockets,
    pub pairs: &'s mut P,
    /// Now, in milliseconds.
    pub now: u64,
}

/// What the bytes of an address are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ip {
    Any,
    V4(Address),
    V6,
}

impl Ip {
    /// `None` when they are not an address.
    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            0 => Some(Self::Any),
            4 => bytes.try_into().ok().map(Self::V4),
            16 => Some(Self::V6),
            _ => None,
        }
    }
}

impl<P: Pairs + Link> Service<'_, P> {
    /// Answers `request`, which came with `header` from `opener`, into `bytes`
    /// and `handles`, and returns how many of each it used.
    ///
    /// # Errors
    ///
    /// When there is no room for the answer.
    pub fn answer(
        &mut self,
        opener: Opener,
        (header, request): (&Header, &Request<'_>),
        (level, bytes, handles): (u32, &mut [u8], &mut [u64]),
    ) -> Result<(usize, usize), wire::Error> {
        let bound = match request {
            Request::Bind(bind) => self.bind(opener, &bind.at).map_err(Failure::value),
            _ => Err(status::UNKNOWN_METHOD),
        };
        let response = bound.map(|(channel, port)| {
            BindResponse::default()
                .with_socket(Handle::new(channel))
                .with_port(port)
        });
        let response = response.as_ref().map_err(|code| *code);
        wire::answer(header, response, level, bytes, handles)
    }

    /// Opens a socket at `at`, a port of the share of the client: the end of its channel for the client, and its
    /// port.
    fn bind(&mut self, opener: Opener, at: &Place<'_>) -> Result<(u64, u16), Failure> {
        self.is_here(at)?;
        if self.stack.is_bound(at.port) {
            return Err(Failure::InUse);
        }
        let port = if at.port == 0 {
            self.any_port(opener.seed).ok_or(Failure::Full)?
        } else {
            at.port
        };
        self.stack
            .lend(opener.owner, opener.socket, Limit::new(0, 1));
        let pair = if self.stack.bind(opener.socket, port) {
            self.pairs.pair()
        } else {
            None
        };
        let Some([own, given]) = pair else {
            self.release(opener.socket, port);
            return Err(Failure::Full);
        };
        self.sockets.insert(own, Socket::new(opener.socket, port));
        Ok((given, port))
    }

    /// Whether a socket can be at `at`, an address of this machine or any.
    fn is_here(&self, at: &Place<'_>) -> Result<(), Failure> {
        let own = self.stack.lease().map(|lease| lease.address);
        let is_own = match Ip::read(at.address.ip.0).ok_or(Failure::Refused)? {
            Ip::Any => true,
            Ip::V4(address) => address == [0; 4] || Some(address) == own,
            Ip::V6 => false,
        };
        if is_own && at.address.network == 0 {
            Ok(())
        } else {
            Err(Failure::NotHere)
        }
    }

    /// A port that nobody has, which others cannot guess.
    fn any_port(&self, seed: u32) -> Option<u16> {
        let first = u16::try_from(seed >> 16).unwrap_or_default() | EPHEMERAL;
        (first..=u16::MAX)
            .chain(EPHEMERAL..first)
            .find(|port| !self.stack.is_bound(*port))
    }

    /// Forgets a socket whose client closed its channel.
    pub fn close(&mut self, channel: u64) {
        if let Some(socket) = self.sockets.remove(&channel) {
            self.release(socket.owner, socket.port);
        }
        self.pairs.close(channel);
    }

    fn release(&mut self, socket: Owner, port: u16) {
        self.stack.unbind(socket, port);
        self.stack.release(socket);
    }
}
