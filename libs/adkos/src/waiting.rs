//! Waiting for a message with a limit, so that no service that stops
//! answering, or that keeps sending what is not the answer, holds its caller
//! for ever.
//!
//! Attack: `mutants libs/adkos/src/waiting.rs`

use core::cell::Cell;

use super::{Error, FOREVER, LONGEST_STEP, Patience};

/// The channel a program waits on, and its clock.
pub(crate) trait Line {
    /// Waits until a message is there, the channel closed, or the clock
    /// reads `until`, which is [`Error::TimedOut`].
    fn wait(&mut self, until: u64) -> Result<(), Error>;
    fn receive(&mut self, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error>;
    fn release(&mut self, handle: u64);
    fn clock(&self) -> u64;
}

/// The next message on `line` that `skips` does not pass over, within
/// `limit` milliseconds and what is left of the `operation` it is part of:
/// its length in `buffer` and its handle. The handle of a message passed
/// over is closed. A clock that jumps costs the wait one step
/// ([`Patience`]); with [`FOREVER`] only the peer ends it.
pub(crate) fn next(
    line: &mut impl Line,
    limit: u64,
    operation: &mut Patience,
    buffer: &mut [u8],
    skips: impl Fn(&[u8]) -> bool,
) -> Result<(usize, Option<u64>), Error> {
    let bounded = limit != FOREVER;
    let mut now = if bounded { line.clock() } else { 0 };
    let mut patience = Patience::starting(limit, now);
    if bounded && operation.ran_out_at(now) {
        return Err(Error::TimedOut);
    }
    loop {
        let until = if bounded {
            now.saturating_add(LONGEST_STEP)
        } else {
            FOREVER
        };
        match line.wait(until) {
            Ok(()) | Err(Error::TimedOut) => {}
            Err(error) => return Err(error),
        }
        match line.receive(buffer) {
            Ok((len, handle)) => {
                if !skips(buffer.get(..len).ok_or(Error::BadAddress)?) {
                    return Ok((len, handle));
                }
                if let Some(handle) = handle {
                    line.release(handle);
                }
            }
            Err(Error::WouldBlock) => {}
            Err(error) => return Err(error),
        }
        if bounded {
            now = line.clock();
            let call_over = patience.ran_out_at(now);
            let operation_over = operation.ran_out_at(now);
            if call_over || operation_over {
                return Err(Error::TimedOut);
            }
        }
    }
}

/// Makes `call` unless an earlier one was `abandoned`, which one that runs
/// out of time is: its peer may still answer it, or be using memory lent for
/// it, so the next would meet what is left of it.
pub(crate) fn unless_abandoned<T>(
    abandoned: &Cell<bool>,
    call: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if abandoned.get() {
        return Err(Error::TimedOut);
    }
    let result = call();
    abandoned.set(matches!(result, Err(Error::TimedOut)));
    result
}

#[cfg(test)]
mod tests;
