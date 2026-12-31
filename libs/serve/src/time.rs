//! The time of day (`docs/time.md`): what the time service answers, from the
//! firmware clock at the start of the machine.
//!
//! Attack: `fuzz serve_time`

use adkos_protocols::time::{self, Failure, NowResponse, Reading, Request};
use adkos_wire::{self as wire, Header, status};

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

/// The levels of `time` that the service speaks.
pub const LEVELS: wire::control::Speaks<'static> = time::speaks::<{ time::SINCE }>();
