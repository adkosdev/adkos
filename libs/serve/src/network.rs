//! A network card, served by its driver: what it says of itself, whether the
//! link is up and which packets its client wants.
//!
//! Attack: `fuzz serve_network`

use alloc::vec::Vec;

use adkos_protocols::network::{
    ADDRESS, Description, Failure, Kind, Link, Offloads, OpenRequest, Request,
};
use adkos_wire::Bytes;

use crate::network_queue::{HEADER, MAX_DEPTH, MOST, PACKET, STEP};

type Address = [u8; ADDRESS];

/// A card that only its own address works on, and that leaves all work on
/// packets to its client.
#[derive(Debug)]
pub struct Card {
    maker: Address,
    up: bool,
    groups: Vec<Address>,
    every: bool,
    all: bool,
}

/// The answer to a request.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Answer {
    /// What [`Card::describe`] says.
    Described,
    Link(Link),
    /// The link came up or went down, as [`Card::up`] says, which the client
    /// is also told with `changed`.
    Changed,
    Done,
    /// The driver opens a queue with [`OpenRequest::kind`], if it has room.
    Open(OpenRequest),
    Failed(Failure),
    /// A method of a later level that this code does not serve.
    Unknown,
}

impl Card {
    #[must_use]
    pub const fn new(maker: Address) -> Self {
        Self {
            maker,
            up: false,
            groups: Vec::new(),
            every: false,
            all: false,
        }
    }

    /// Whether packets may come and go.
    #[must_use]
    pub const fn up(&self) -> bool {
        self.up
    }

    #[must_use]
    pub fn link(&self) -> Link {
        Link::default().with_up(self.up)
    }

    /// Answers `request`.
    pub fn answer(&mut self, request: &Request<'_>) -> Answer {
        match request {
            Request::Describe(_) => Answer::Described,
            Request::Link(_) => Answer::Link(self.link()),
            Request::Up(up) if up.address.0 == self.maker => self.turn(true),
            Request::Up(up) => Answer::Failed(refusal(up.address.0)),
            Request::Down(_) => self.turn(false),
            Request::Groups(asked) => {
                let (groups, rest) = asked.groups.0.as_chunks::<ADDRESS>();
                if !rest.is_empty() || groups.iter().any(|&group| !is_group(group)) {
                    return Answer::Failed(Failure::Refused);
                }
                self.groups = groups.to_vec();
                self.every = asked.every;
                Answer::Done
            }
            Request::All(all) => {
                self.all = all.on;
                Answer::Done
            }
            Request::Open(open) => check(*open),
            Request::Spread(_) | Request::Steer(_) | Request::Forget(_) => {
                Answer::Failed(Failure::Unsupported)
            }
            _ => Answer::Unknown,
        }
    }

    fn turn(&mut self, up: bool) -> Answer {
        if core::mem::replace(&mut self.up, up) == up {
            Answer::Done
        } else {
            Answer::Changed
        }
    }

    /// What the card says of itself.
    #[must_use]
    pub fn describe(&self) -> Description<'_> {
        Description::default()
            .with_maker(Bytes(&self.maker))
            .with_most(MOST)
            .with_largest(MOST)
            .with_step(STEP)
            .with_align(STEP)
            .with_senders(1)
            .with_receivers(1)
            .with_depth(MAX_DEPTH)
    }

    /// Whether the client wants `packet`, which the card received.
    #[must_use]
    pub fn wants(&self, packet: &[u8]) -> bool {
        let Some((&to, _)) = packet.split_first_chunk::<ADDRESS>() else {
            return false;
        };
        let known = || to == [0xff; ADDRESS] || self.groups.contains(&to);
        let chosen = self.all || to == self.maker || is_group(to) && (self.every || known());
        self.up && (HEADER..=PACKET).contains(&packet.len()) && chosen
    }
}

/// Whether `address` is of a group: the lowest bit of its first byte.
const fn is_group(address: Address) -> bool {
    address[0] & 1 == 1
}

/// Why the card does not come up with `address`, which is not its own.
fn refusal(address: &[u8]) -> Failure {
    match <Address>::try_from(address) {
        Ok(address) if !is_group(address) && address != [0; ADDRESS] => Failure::Unsupported,
        _ => Failure::Refused,
    }
}

/// Whether a queue can be opened as `open` asks.
fn check(open: OpenRequest) -> Answer {
    let sized = match open.kind {
        Kind::Send => open.size == 0,
        _ => open.size > 0,
    };
    if open.offloads != Offloads::default() {
        Answer::Failed(Failure::Unsupported)
    } else if open.headers != 0 || !sized || !(1..=MAX_DEPTH).contains(&open.depth) {
        Answer::Failed(Failure::Refused)
    } else {
        Answer::Open(open)
    }
}
