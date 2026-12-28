//! Timelines: counters that only go up, with which one program tells others
//! how far its work got. Whoever waits registers the point it needs in a
//! wait set, with [`WaitSet::register_point`](crate::wait_set::WaitSet::register_point).
//!
//! Attack: none, passes on what the kernel answers; the scenario `selftest`
//! runs it

use adkos_abi::call;
pub use adkos_abi::timeline::MAX_VALUE;
use adkos_abi::timeline::{ADVANCE, FAIL, FAILED};

use super::{Error, checked};

/// How far a timeline got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reached {
    pub value: u64,
    /// No higher value will ever come.
    pub failed: bool,
}

impl Reached {
    /// Reads the value of an event of a timeline.
    #[must_use]
    pub const fn decode(state: u64) -> Self {
        Self {
            value: state & MAX_VALUE,
            failed: state & FAILED != 0,
        }
    }
}

/// Makes a timeline at zero and returns the handle that signals it and the
/// one that waits for it. It fails once no handle is left that signals it.
pub fn timeline() -> Result<(u64, u64), Error> {
    let pair = checked(call::TIMELINE, [0; 4])?;
    Ok((pair & u64::from(u32::MAX), pair >> 32))
}

/// Raises the timeline to `value`, which must be higher than its own.
pub fn advance(signals: u64, value: u64) -> Result<(), Error> {
    checked(call::SIGNAL, [signals, value, ADVANCE, 0]).map(drop)
}

/// Makes the timeline fail for good: the work behind the points it did not
/// reach will never be done.
pub fn fail(signals: u64) -> Result<(), Error> {
    checked(call::SIGNAL, [signals, 0, FAIL, 0]).map(drop)
}

pub fn reached(waits: u64) -> Result<Reached, Error> {
    checked(call::REACHED, [waits, 0, 0, 0]).map(Reached::decode)
}
