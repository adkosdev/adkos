//! The `udp` protocol of a socket that `internet` opened. `send`, `receive` and
//! `ready` are served yet, without a time, a congestion or pieces.
//!
//! Attack: `fuzz serve_internet`

use alloc::collections::VecDeque;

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

/// How many milliseconds after it was asked what it did not tell counts no more.
const FORGOTTEN: u64 = 2 * ASKING;

/// How many machines that were asked a socket remembers; past it, the one that
/// was tried the longest ago is asked anew.
pub const MAX_ASKED: usize = 8;

/// A socket for UDP.
#[derive(Debug)]
pub struct Socket {
    pub(crate) owner: Owner,
    pub(crate) port: u16,
    /// The machines that were asked where they are, the last one at the end.
    asked: VecDeque<Asked>,
    /// Whether the client was told nothing at all yet.
    is_new: bool,
    /// Whether it was told that no message waits, and not yet that one does.
    found_none: bool,
}

/// A machine of this network that a message could not be sent to, as it has to
/// tell first where it is.
#[derive(Debug, Clone, Copy)]
struct Asked {
    address: Address,
    since: u64,
    /// Whether the client was told since that it is worth trying again.
    is_told: bool,
}

impl Asked {
    /// For how long it was asked.
    const fn age(&self, now: u64) -> u64 {
        now.saturating_sub(self.since)
    }
}

impl Socket {
    pub(crate) const fn new(owner: Owner, port: u16) -> Self {
        Self {
            owner,
            port,
            asked: VecDeque::new(),
            is_new: true,
            found_none: false,
        }
    }

    /// Whether what the client was told is no longer so.
    fn is_ready(&self, stack: &Stack, now: u64) -> bool {
        self.is_new
            || (self.found_none && stack.waiting(self.owner, self.port).is_some())
            || self.asked.iter().any(|asked| {
                let is_known = || stack.reaches(asked.address) != Some(false);
                !asked.is_told && (asked.age(now) >= ASKING || is_known())
            })
    }

    /// When it is worth telling the client to try again, if no frame comes before;
    /// in the past if it was not told yet.
    pub(crate) fn due(&self, stack: &Stack, now: u64) -> Option<u64> {
        if self.is_ready(stack, now) {
            return Some(now);
        }
        let asked = self.asked.iter().filter(|asked| !asked.is_told);
        asked.map(|asked| asked.since.saturating_add(ASKING)).min()
    }

    /// Tells the client through `send` that it is worth trying again, if it is.
    /// What could not be sent is told the next time.
    pub(crate) fn tell(&mut self, stack: &Stack, now: u64, send: impl FnOnce() -> bool) {
        if self.is_ready(stack, now) && send() {
            (self.is_new, self.found_none) = (false, false);
            for asked in &mut self.asked {
                asked.is_told = true;
            }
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
        let Some(mut socket) = self.sockets.udp.remove(&channel) else {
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
        self.sockets.udp.insert(channel, socket);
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
            socket.found_none = true;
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
        let is_known = self.stack.reaches(address).ok_or(Failure::Unreachable)?;
        let position = socket.asked.iter().position(|it| it.address == address);
        let before = position.and_then(|at| socket.asked.remove(at));
        if is_known {
            return Ok(());
        }
        let since = match before.map(|asked| (asked.since, asked.age(self.now))) {
            Some((since, ..ASKING)) => since,
            Some((_, ..FORGOTTEN)) => return Err(Failure::Unreachable),
            _ => self.now,
        };
        if socket.asked.len() >= MAX_ASKED {
            socket.asked.pop_front();
        }
        socket.asked.push_back(Asked {
            address,
            since,
            is_told: false,
        });
        self.put(socket, (address, 0), &[]);
        Err(Failure::Full)
    }

    /// Sends one message, or asks where its peer is.
    fn put(&mut self, socket: &Socket, peer: (Address, u16), message: &[u8]) {
        let mut frame = [0; FRAME];
        let (owner, port) = (socket.owner, socket.port);
        let (_, len) = self.stack.send_to(owner, port, peer, message, &mut frame);
        self.send_frame(&frame, len);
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
pub(crate) fn peer(place: &Place<'_>, lease: Lease) -> Result<(Address, u16), Failure> {
    let address = match Ip::read(place.address.ip.0) {
        Some(Ip::V4(address)) if place.address.network == 0 => address,
        Some(Ip::V4(_) | Ip::V6) => return Err(Failure::Unreachable),
        _ => return Err(Failure::Refused),
    };
    match is_elsewhere(address, lease) {
        Some(true) if place.port != 0 => Ok((address, place.port)),
        Some(false) if place.port != 0 => Err(Failure::Unreachable),
        _ => Err(Failure::Refused),
    }
}

/// Whether `address` is that of a machine other than this one, which has
/// `lease`; `None` if it is not that of one machine.
pub(crate) fn is_elsewhere(address: Address, lease: Lease) -> Option<bool> {
    let [ip, own, mask] = [address, lease.address, lease.mask].map(be::u32);
    let is_everyone_here = !mask > 1 && ip == own | !mask;
    match address {
        [0 | 224..=255, ..] => None,
        _ if is_everyone_here => None,
        _ => Some(address[0] != 127 && address != lease.address),
    }
}
