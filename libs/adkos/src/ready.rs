//! Waiting for sockets: the service of each tells when it is worth trying again
//! what had nothing or no room.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

use alloc::vec::Vec;
use core::cell::Cell;

use adkos_wire::{Error as WireError, Header, Kind, Wire};

use super::protocol::{self, Fault, patience};
use super::{Error, MAX_MESSAGE, release, wait_any};

/// The channel of a socket, and whether its service told to try again. It closes
/// when dropped.
#[derive(Debug)]
pub struct Ready {
    channel: u64,
    /// The protocol, its level and its `ready` event.
    speaks: (u32, u32, u32),
    told: Cell<bool>,
    /// What had nothing or no room since then, so that asking again would tell
    /// the same.
    dry: Cell<u8>,
    /// Whether a call got no answer, so that nobody knows what it did.
    lost: Cell<bool>,
}

/// Something to take, for [`Ready::dries`].
pub(crate) const TAKE: u8 = 1;
/// Room to give.
pub(crate) const GIVE: u8 = 2;
/// A connection that opened.
pub(crate) const OPEN: u8 = 4;

impl Ready {
    pub(crate) const fn new(channel: u64, speaks: (u32, u32, u32)) -> Self {
        Self {
            channel,
            speaks,
            told: Cell::new(false),
            dry: Cell::new(0),
            lost: Cell::new(false),
        }
    }

    /// Calls the service with the request that `encode` writes. Once one got no
    /// answer in time, the socket serves no more: its bytes could be lost or go
    /// twice.
    pub(crate) fn ask<'b, T: Wire<'b>, F>(
        &self,
        encode: impl FnOnce(u32, u32, &mut [u8], &mut [u64]) -> Result<(usize, usize), WireError>,
        answer: (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
        failure: fn(u32) -> Option<F>,
    ) -> Result<T, Fault<F>> {
        if self.lost.get() {
            return Err(Fault::Channel(Error::PeerClosed));
        }
        let (_, level, _) = self.speaks;
        let answer = protocol::ask_hearing(
            self.channel,
            patience::NET,
            |call, bytes, handles| encode(call, level, bytes, handles),
            answer,
            level,
            failure,
            |header| self.hears(header),
        );
        let timed_out = matches!(answer, Err(Fault::Channel(Error::TimedOut)));
        self.lost.set(timed_out);
        answer
    }

    /// Remembers that there was no `what`, until the service tells `ready`.
    pub(crate) fn dries(&self, what: u8) {
        self.dry.set(self.dry.get() | what);
    }

    /// Forgets that there was no `what`, which will not come.
    pub(crate) fn asks_again(&self, what: u8) {
        self.dry.set(self.dry.get() & !what);
    }

    /// Whether there is still no `what`, without asking the service.
    pub(crate) fn is_dry(&self, what: u8) -> Result<bool, Error> {
        if self.lacks(what) {
            self.hear()?;
        }
        Ok(self.lacks(what))
    }

    const fn lacks(&self, what: u8) -> bool {
        self.dry.get() & what != 0
    }

    /// Whether `header` is of `ready`, which is remembered.
    fn hears(&self, header: &Header) -> bool {
        let (protocol, _, ready) = self.speaks;
        let is_it = (header.kind, header.protocol, header.method) == (Kind::Event, protocol, ready);
        if is_it {
            self.told.set(true);
            self.dry.set(0);
        }
        is_it
    }

    /// Takes the next message, if there is one.
    fn hear(&self) -> Result<(), Error> {
        let mut buffer = [0; MAX_MESSAGE];
        match protocol::receive_message(self.channel, &mut buffer) {
            Ok((header, _, handle)) => {
                handle.into_iter().for_each(release);
                self.hears(&header);
                Ok(())
            }
            Err(Error::WouldBlock) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

impl Drop for Ready {
    fn drop(&mut self) {
        release(self.channel);
    }
}

/// Waits until it is worth trying again with any of `sockets`, which are then
/// all tried, or until `deadline`, which is [`Error::TimedOut`].
pub fn wait(sockets: &[&Ready], deadline: u64) -> Result<(), Error> {
    let channels: Vec<u64> = sockets.iter().map(|socket| socket.channel).collect();
    loop {
        let told = sockets.iter().filter(|socket| socket.told.take());
        if told.count() > 0 {
            return Ok(());
        }
        let first = wait_any(&channels, deadline)?;
        sockets
            .iter()
            .skip(first)
            .try_for_each(|socket| socket.hear())?;
    }
}

#[cfg(test)]
mod tests {
    use core::mem::ManuallyDrop;

    use super::*;

    #[test]
    fn a_socket_that_lost_an_answer_calls_no_more() {
        let socket = ManuallyDrop::new(Ready::new(0, (7, 0, 4)));
        socket.lost.set(true);
        let encode = |_, _, _: &mut [u8], _: &mut [u64]| panic!("it must not ask");
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let answer: Result<u32, Fault<u32>> = socket.ask(encode, (&mut buffer, &mut slot), Some);
        assert!(matches!(answer, Err(Fault::Channel(Error::PeerClosed))));
    }

    #[test]
    fn only_ready_is_remembered_and_nothing_else_forgets_it() {
        let socket = ManuallyDrop::new(Ready::new(0, (7, 0, 4)));
        let header = |kind, protocol, method| Header {
            kind,
            protocol,
            method,
            transaction: 0,
        };
        let others = [
            header(Kind::Response, 7, 4),
            header(Kind::Event, 8, 4),
            header(Kind::Event, 7, 5),
        ];
        assert!(others.iter().all(|other| !socket.hears(other)));
        assert!(!socket.told.get());
        socket.dries(TAKE);
        socket.dries(TAKE);
        assert!(!socket.hears(&others[0]));
        assert!(socket.lacks(TAKE) && !socket.lacks(GIVE));
        assert_eq!(socket.is_dry(GIVE), Ok(false));
        socket.dries(GIVE);
        socket.asks_again(TAKE);
        assert_eq!(socket.dry.get(), GIVE);
        socket.dries(TAKE);
        assert!(socket.hears(&header(Kind::Event, 7, 4)));
        assert!(!socket.hears(&others[0]) && socket.told.get());
        assert_eq!(socket.is_dry(TAKE), Ok(false));
    }
}
