//! The time of day for a program the shell runs, which the shell answers as
//! the time service told it.
//!
//! Attack: `mutants user/src/lent_time.rs`, `fuzz serve_program`

use adkos_protocols::time::{self, Reading};
use adkos_serve::time::{LEVELS, answer};
use adkos_wire::control::{Accepted, Session};
use adkos_wire::{Header, Kind};

use crate::MAX_MESSAGE;
use crate::client;
use crate::lending::Lender;
use crate::lent_item::Reply;

/// The shell's end of the channel on which a program asks for the time.
#[derive(Debug)]
pub struct LentTime {
    channel: u64,
    reading: Reading,
    session: Session,
}

impl LentTime {
    /// A new channel to the time, and the program's end of it, if the time
    /// service answers.
    pub fn open(lender: &impl Lender) -> Option<(Self, u64)> {
        let reading = lender.time()?;
        let (channel, given) = lender.channel()?;
        let lent = Self {
            channel,
            reading,
            session: Session::default(),
        };
        Some((lent, given))
    }

    #[must_use]
    pub const fn channel(&self) -> u64 {
        self.channel
    }

    /// Answers a message that came on its channel.
    pub fn serve(&mut self, lender: &impl Lender, message: &[u8]) {
        let Ok((header, body)) = Header::decode(message) else {
            return;
        };
        if (header.kind, header.protocol) != (Kind::Request, time::PROTOCOL) {
            return;
        }
        let reply = Reply {
            lender,
            channel: self.channel,
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a program that stops draining its channel only loses its own answers"
        )]
        let _ = match self.session.accept(header.method, body, LEVELS) {
            Accepted::Hello(agreed) => {
                client::answer(&reply, &header, agreed.as_ref().map_err(|code| *code), 0)
            }
            Accepted::Serve(_) if header.transaction == 0 => Ok(()),
            Accepted::Serve(level) => {
                let mut bytes = [0; MAX_MESSAGE];
                let len = answer(self.reading, (&header, body), (level, &mut bytes)).unwrap_or(0);
                lender.answer_on(self.channel, bytes.get(..len).unwrap_or_default(), None)
            }
        };
    }
}

#[cfg(test)]
mod tests;
