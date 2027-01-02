//! The `udp` protocol of a socket that `internet` opened. `send`, `receive` and
//! `ready` are served yet, without a time, a congestion or pieces.
//!
//! Attack: `fuzz serve_internet`

use adkos_bytes::be;
use adkos_net::{Address, DATAGRAM, FRAME, Lease, Owner, Stack};
use adkos_protocols::udp::{
    Burst, Congestion, Failure, Place, ReceiveRequest, ReceiveResponse, Request, SendRequest,
    SendResponse,
};
use adkos_wire::{self as wire, Bytes, Header, status};

use crate::directory::Pairs;
use crate::internet::{Ip, Link, Service};

/// The most messages of a burst.
pub const MAX_BURST: usize = 64;

/// How many milliseconds a machine of this network has to tell where it is.
pub const ASKING: u64 = 1000;

/// A socket for UDP.
#[derive(Debug)]
pub struct Socket {
    pub(crate) owner: Owner,
    pub(crate) port: u16,
    /// The machine of this network that was asked where it is, for a message that
    /// waits for it, and since when.
    asked: Option<(Address, u64)>,
    told: Told,
}

/// What the client was told that it has to be told the end of, with `ready`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Told {
    /// Nothing at all yet.
    is_new: bool,
    /// That no message waits.
    none: bool,
    /// That there is no room to send.
    full: bool,
}

impl Socket {
    pub(crate) fn new(owner: Owner, port: u16) -> Self {
        let told = Told {
            is_new: true,
            ..Told::default()
        };
        Self {
            owner,
            port,
            asked: None,
            told,
        }
    }

    #[must_use]
    pub const fn owner(&self) -> Owner {
        self.owner
    }

    /// Whether what the client was told is no longer so.
    fn is_ready(&self, stack: &Stack, now: u64) -> bool {
        let has_room = || {
            self.asked.is_none_or(|(address, since)| {
                stack.reaches(address) != Some(false) || now.saturating_sub(since) >= ASKING
            })
        };
        self.told.is_new
            || (self.told.none && stack.waiting(self.owner, self.port).is_some())
            || (self.told.full && has_room())
    }

    /// Tells the client through `send` that it is worth trying again, if it is.
    /// What could not be sent is told the next time.
    pub fn tell(&mut self, stack: &Stack, now: u64, send: impl FnOnce() -> bool) {
        if self.is_ready(stack, now) && send() {
            self.told = Told::default();
        }
    }
}

impl<P: Pairs + Link> Service<'_, P> {
    /// Answers `request`, which came with `header` on `channel`, into `bytes`,
    /// and returns how many bytes and handles it used.
    ///
    /// # Errors
    ///
    /// When there is no room for the answer.
    pub fn answer_udp(
        &mut self,
        channel: u64,
        (header, request): (&Header, &Request<'_>),
        (level, bytes): (u32, &mut [u8]),
    ) -> Result<(usize, usize), wire::Error> {
        let Some(mut socket) = self.sockets.remove(&channel) else {
            let gone = Err::<&u32, _>(Failure::Refused.value());
            return wire::answer(header, gone, level, bytes, &mut []);
        };
        let answered = match request {
            Request::Send(asked) => {
                let sent = self.send(&mut socket, asked).map_err(Failure::value);
                let sent = sent.as_ref().map_err(|code| *code);
                wire::answer(header, sent, level, bytes, &mut [])
            }
            Request::Receive(asked) => {
                let mut data = [0; DATAGRAM];
                let from = self.receive(&mut socket, *asked, &mut data);
                let taken = from.as_ref().map(Taken::response);
                let taken = taken.as_ref().map_err(|failure| failure.value());
                wire::answer(header, taken, level, bytes, &mut [])
            }
            _ => {
                let unknown = Err::<&u32, _>(status::UNKNOWN_METHOD);
                wire::answer(header, unknown, level, bytes, &mut [])
            }
        };
        self.sockets.insert(channel, socket);
        answered
    }

    fn receive<'d>(
        &mut self,
        socket: &mut Socket,
        asked: ReceiveRequest,
        data: &'d mut [u8; DATAGRAM],
    ) -> Result<Taken<'d>, Failure> {
        let (owner, port) = (socket.owner, socket.port);
        let (Some(lease), Some(((address, remote), waiting))) =
            (self.stack.lease(), self.stack.waiting(owner, port))
        else {
            socket.told.none = true;
            return Err(Failure::None);
        };
        let data = data.get_mut(..waiting.len()).ok_or(Failure::TooLong)?;
        data.copy_from_slice(waiting);
        if !asked.keep {
            self.stack.drop_first(owner, port);
        }
        Ok(Taken {
            peer: (address, remote),
            here: lease.address,
            dropped: self.stack.take_dropped(owner, port),
            data,
        })
    }

    /// Sends the messages of a burst, all or none.
    fn send(
        &mut self,
        socket: &mut Socket,
        asked: &SendRequest<'_>,
    ) -> Result<SendResponse, Failure> {
        let burst = &asked.burst;
        if asked.at.is_some() || burst.congestion != Congestion::Untold {
            return Err(Failure::Refused);
        }
        let lease = self.stack.lease().ok_or(Failure::Unreachable)?;
        let peer = peer(&burst.peer, lease)?;
        match Ip::read(burst.here.ip.0) {
            Some(Ip::Any) => {}
            Some(Ip::V4(address)) if address == lease.address => {}
            _ => return Err(Failure::Refused),
        }
        let data = asked.data.0;
        let each = if burst.each == 0 {
            data.len()
        } else {
            usize::from(burst.each)
        };
        if each.min(data.len()) > DATAGRAM || data.len().div_ceil(each.max(1)) > MAX_BURST {
            return Err(Failure::TooLong);
        }
        self.find(socket, peer.0)?;
        let (first, rest) = data.split_at(each.min(data.len()));
        for message in [first].into_iter().chain(rest.chunks(each.max(1))) {
            self.put(socket, peer, message);
        }
        Ok(SendResponse::default())
    }

    /// Looks for the way to `address`, and asks for it when it is not known.
    fn find(&mut self, socket: &mut Socket, address: Address) -> Result<(), Failure> {
        if self.stack.reaches(address).ok_or(Failure::Unreachable)? {
            socket.asked = None;
            return Ok(());
        }
        let known = socket.asked.filter(|(asked, _)| *asked == address);
        let (_, since) = *socket.asked.insert(known.unwrap_or((address, self.now)));
        if self.now.saturating_sub(since) >= ASKING {
            socket.asked = None;
            return Err(Failure::Unreachable);
        }
        self.put(socket, (address, 0), &[]);
        socket.told.full = true;
        Err(Failure::Full)
    }

    /// Sends one message, or asks where its peer is.
    fn put(&mut self, socket: &Socket, peer: (Address, u16), message: &[u8]) {
        let mut frame = [0; FRAME];
        let (owner, port) = (socket.owner, socket.port);
        let (_, len) = self.stack.send_to(owner, port, peer, message, &mut frame);
        if let Some(frame) = frame.get(..len).filter(|frame| !frame.is_empty()) {
            self.pairs.send(frame);
        }
    }
}

/// A message that came, who sent it and to which address.
struct Taken<'d> {
    peer: (Address, u16),
    here: Address,
    dropped: u32,
    data: &'d [u8],
}

impl Taken<'_> {
    fn response(&self) -> ReceiveResponse<'_> {
        let address = |ip| adkos_protocols::udp::Address::default().with_ip(Bytes(ip));
        let peer = Place::default()
            .with_address(address(&self.peer.0))
            .with_port(self.peer.1);
        let burst = Burst::default()
            .with_peer(peer)
            .with_here(address(&self.here));
        ReceiveResponse::default()
            .with_burst(burst)
            .with_dropped(self.dropped)
            .with_data(Bytes(self.data))
    }
}

/// The one machine that a message goes to. What is for several is not served
/// yet, and what is for this machine itself never leaves it.
fn peer(place: &Place<'_>, lease: Lease) -> Result<(Address, u16), Failure> {
    let address = match Ip::read(place.address.ip.0) {
        Some(Ip::V4(address)) if place.address.network == 0 => address,
        Some(Ip::V4(_) | Ip::V6) => return Err(Failure::Unreachable),
        _ => return Err(Failure::Refused),
    };
    let [ip, own, mask] = [address, lease.address, lease.mask].map(be::u32);
    let is_everyone_here = mask != u32::MAX && ip == own | !mask;
    match address {
        [0 | 224..=255, ..] => Err(Failure::Refused),
        _ if place.port == 0 || is_everyone_here => Err(Failure::Refused),
        [127, ..] => Err(Failure::Unreachable),
        _ if address == lease.address => Err(Failure::Unreachable),
        _ => Ok((address, place.port)),
    }
}
