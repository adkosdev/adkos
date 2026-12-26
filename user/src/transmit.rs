//! The one frame `net` has on its way out, in memory the card reads by itself
//! until it reports the frame sent.
//!
//! Attack: `mutants user/src/transmit.rs`

use crate::Error;

/// The memory a frame leaves from and the queue that hands it to the card.
pub trait Outgoing {
    /// Writes `frame` to that memory and offers it to the card. On an error
    /// the card was offered nothing.
    fn offer(&mut self, frame: &[u8]) -> Result<(), Error>;
    /// Waits for the card's report that it sent the frame offered and takes
    /// it; false when the waits of one send take too long together.
    fn sent(&mut self) -> bool;
}

/// Whether the card may still read the frame offered last.
#[derive(Debug, Default)]
pub struct Transmitter {
    in_flight: bool,
}

impl Transmitter {
    /// Sends `frame` and waits until the card has sent it, or fails with
    /// [`Error::WouldBlock`] or the error of [`Outgoing::offer`]. A frame that
    /// took too long stays with the card, so the next waits for it first and
    /// is not offered before.
    pub fn send(&mut self, outgoing: &mut impl Outgoing, frame: &[u8]) -> Result<(), Error> {
        self.settle(outgoing)?;
        outgoing.offer(frame)?;
        self.in_flight = true;
        self.settle(outgoing)
    }

    fn settle(&mut self, outgoing: &mut impl Outgoing) -> Result<(), Error> {
        self.in_flight = self.in_flight && !outgoing.sent();
        if self.in_flight {
            Err(Error::WouldBlock)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
