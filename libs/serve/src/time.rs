//! The time of day (`docs/time.md`): what the time service answers, from the
//! firmware clock at the start of the machine, and the dates that a client
//! reckons from it.
//!
//! Attack: `fuzz serve_time`

use adkos_protocols::time::{self, Failure, NowResponse, Reading, Request};
use adkos_wire::{self as wire, Header, status};

use crate::NO_DATE;

const PER_MILLISECOND: u64 = 1_000_000;
/// 2026-01-01, in nanoseconds since 1970: no release is older, so a clock that
/// tells an earlier date was reset.
const EARLIEST: u64 = 1_767_225_600 * 1_000 * PER_MILLISECOND;

/// The time by the firmware clock, which told so many nanoseconds since 1970
/// when the clocks of the kernel began. Nobody vouches for it.
#[must_use]
pub fn kept(started: Option<u64>) -> Reading {
    let nanoseconds = started.map_or(EARLIEST, |started| started.max(EARLIEST));
    Reading::default().with_nanoseconds(nanoseconds)
}

/// Answers the request with this `header` and `body` into `bytes`, with the
/// `reading` there is, and returns the length of the answer.
///
/// # Errors
///
/// When `bytes` has no room for the answer.
pub fn answer(
    reading: Reading,
    (header, body): (&Header, &[u8]),
    (level, bytes): (u32, &mut [u8]),
) -> Result<usize, wire::Error> {
    let now = NowResponse::default().with_reading(reading);
    let result = match Request::decode(header, body, &[], level) {
        Ok(Request::Now(_)) => Ok(&now),
        Ok(Request::Zones(_)) => Err(Failure::NoZones.value()),
        Ok(_) | Err(wire::Error::Method) => Err(status::UNKNOWN_METHOD),
        Err(_) => Err(status::BAD_MESSAGE),
    };
    wire::answer(header, result, level, bytes, &mut []).map(|(len, _)| len)
}

/// The dates of what a client does, which are [`NO_DATE`] without a reading.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dates(pub Option<Reading>);

impl Dates {
    /// The nanoseconds since 1970 when the clock of the kernel is at `clock`
    /// milliseconds.
    #[must_use]
    pub fn at(self, clock: u64) -> u64 {
        self.0.map_or(NO_DATE, |reading| {
            time_at(reading, clock.saturating_mul(PER_MILLISECOND))
        })
    }
}

/// The time when the `boot` clock is at `boot`, as [`Reading`] says to reckon
/// it.
fn time_at(reading: Reading, boot: u64) -> u64 {
    let since = i128::from(boot).saturating_sub(reading.at.into());
    let gained = since.saturating_mul(reading.rate.into()) / 1_000_000_000;
    let time = i128::from(reading.nanoseconds)
        .saturating_add(since)
        .saturating_add(gained);
    u64::try_from(time.max(0)).unwrap_or(u64::MAX)
}

/// The levels of `time` that the service speaks.
pub const LEVELS: wire::control::Speaks<'static> = time::speaks::<{ time::SINCE }>();
