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
}

impl Ready {
    pub(crate) const fn new(channel: u64, speaks: (u32, u32, u32)) -> Self {
        Self {
            channel,
            speaks,
            told: Cell::new(false),
        }
    }

    /// Calls the service with the request that `encode` writes.
    pub(crate) fn ask<'b, T: Wire<'b>, F>(
        &self,
        encode: impl FnOnce(u32, u32, &mut [u8], &mut [u64]) -> Result<(usize, usize), WireError>,
        answer: (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
        failure: fn(u32) -> Option<F>,
    ) -> Result<T, Fault<F>> {
        let (_, level, _) = self.speaks;
        protocol::ask_hearing(
            self.channel,
            patience::NET,
            |call, bytes, handles| encode(call, level, bytes, handles),
            answer,
            level,
            failure,
            |header| self.hears(header),
        )
    }

    /// Whether `header` is of `ready`, which is remembered.
    fn hears(&self, header: &Header) -> bool {
        let (protocol, _, ready) = self.speaks;
        let is_it = (header.kind, header.protocol, header.method) == (Kind::Event, protocol, ready);
        self.told.set(self.told.get() || is_it);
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
    use super::*;

    #[test]
    fn only_ready_is_remembered_and_nothing_else_forgets_it() {
        let socket = Ready::new(0, (7, 0, 4));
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
        assert!(socket.hears(&header(Kind::Event, 7, 4)));
        assert!(!socket.hears(&others[0]) && socket.told.get());
    }
}
