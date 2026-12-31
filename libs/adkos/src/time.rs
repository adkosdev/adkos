//! The time of day (`docs/time.md`), which a program asks for once and then
//! reckons itself.
//!
//! Attack: `fuzz serve_time`

use adkos_protocols::clock::{self, SetRequest, SetResponse};
use adkos_protocols::time::{Failure, NowRequest, NowResponse, Reading, Request, SINCE};

use crate::protocol::{self, Fault, patience};
use crate::{Error, MAX_MESSAGE};

const PER_MILLISECOND: u64 = 1_000_000;

/// Why the time was not set.
pub type NotSet = Fault<clock::Failure>;

/// Sets the time that `channel` tells, which speaks `clock`: it was so many
/// nanoseconds since 1970-01-01 in UTC when the `boot` clock was `at` its own.
pub fn set(channel: u64, nanoseconds: u64, at: u64) -> Result<(), NotSet> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = SetRequest::default()
        .with_nanoseconds(nanoseconds)
        .with_at(at);
    let answer: Result<SetResponse, _> = protocol::ask(
        channel,
        patience::TIME,
        |call, bytes, handles| {
            clock::Request::Set(request).encode(call, clock::SINCE, bytes, handles)
        },
        (&mut buffer, &mut slot),
        clock::SINCE,
        clock::Failure::from_value,
    );
    answer.map(|_| ())
}

/// The best reading that `channel`, which speaks `time`, has now.
pub fn read(channel: u64) -> Result<Reading, Error> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let answer: Result<NowResponse, Fault<Failure>> = protocol::ask(
        channel,
        patience::TIME,
        |call, bytes, handles| {
            Request::Now(NowRequest::default()).encode(call, SINCE, bytes, handles)
        },
        (&mut buffer, &mut slot),
        SINCE,
        Failure::from_value,
    );
    match answer {
        Ok(now) => Ok(now.reading),
        Err(Fault::Channel(error)) => Err(error),
        Err(_) => Err(Error::NotFound),
    }
}

/// The dates by one reading, in nanoseconds since 1970-01-01 in UTC. They are
/// for people: the firmware clock may be wrong, so none proves what ran out.
#[derive(Debug, Clone, Copy)]
pub struct Dates(pub Reading);

impl Dates {
    #[must_use]
    pub fn now(self) -> u64 {
        self.at(crate::clock())
    }

    /// The date when the clock of the kernel is at `clock` milliseconds, as
    /// [`Reading`] says to reckon it.
    #[must_use]
    pub fn at(self, clock: u64) -> u64 {
        let Self(reading) = self;
        let boot = i128::from(clock.saturating_mul(PER_MILLISECOND));
        let since = boot.saturating_sub(reading.at.into());
        let gained = since.saturating_mul(reading.rate.into()) / 1_000_000_000;
        let time = i128::from(reading.nanoseconds)
            .saturating_add(since)
            .saturating_add(gained);
        u64::try_from(time.max(0)).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000_000;

    #[test]
    fn dates_go_on_from_the_reading_with_the_clock() {
        let reading = Reading::default()
            .with_nanoseconds(100 * SECOND)
            .with_at(10 * SECOND);
        let at = |reading, clock| Dates(reading).at(clock);
        assert_eq!(at(reading, 10_000), 100 * SECOND);
        assert_eq!(at(reading, 12_345), 102_345 * SECOND / 1000);
        assert_eq!(at(reading, 9_000), 99 * SECOND);
        let fast = reading.with_rate(100_000);
        assert_eq!(at(fast, 20_000), 110 * SECOND + 1_000_000);
        let slow = reading.with_rate(-100_000);
        assert_eq!(at(slow, 20_000), 110 * SECOND - 1_000_000);
    }

    #[test]
    fn dates_stop_at_the_first_and_the_last() {
        let last = Reading::default()
            .with_nanoseconds(u64::MAX)
            .with_rate(i32::MAX);
        assert_eq!(Dates(last).at(u64::MAX), u64::MAX);
        let first = Reading::default()
            .with_nanoseconds(SECOND)
            .with_at(u64::MAX)
            .with_rate(i32::MAX);
        assert_eq!(Dates(first).at(0), 0);
    }
}
