//! Short measurements for test mode's report: how long an operation takes,
//! as the fastest, mean, 99th percentile and slowest of many tries and how
//! often a try was slow ([`Spread`]), timed with the CPU's cycle counter and
//! converted to nanoseconds with its rate against the system clock. The
//! figures compare versions on one machine; test mode relaxes some rules,
//! so they are never published.
//!
//! Attack: none, reads the processor's clock

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub use adkos_report::{MOST_SHOWN, NEAR_PERCENT, REPETITIONS, SLOW_TIMES, Spread};

use crate::timeline::{advance, timeline};
use crate::wait_set::{Events, READABLE, WaitSet};
use crate::{channel, clock, cycles, receive, release, send, wait_any, yield_now};

/// How long, in milliseconds of the system clock, the counter's rate is
/// measured over.
pub const CALIBRATION_MS: u64 = 100;

/// How many cycles the CPU's counter counts a microsecond, measured over
/// [`CALIBRATION_MS`] of the system clock from one of its ticks to another;
/// `None` without a counter or with one slower than a cycle a microsecond.
#[must_use]
pub fn cycles_per_microsecond() -> Option<u64> {
    let first = next_tick(clock());
    let start = cycles()?;
    let last = next_tick(first.saturating_add(CALIBRATION_MS).saturating_sub(1));
    let counted = cycles()?.saturating_sub(start);
    let microseconds = last.saturating_sub(first).saturating_mul(1000);
    counted.checked_div(microseconds).filter(|&rate| rate > 0)
}

/// The first system clock reading after `after`.
fn next_tick(after: u64) -> u64 {
    loop {
        let now = clock();
        if now > after {
            return now;
        }
        yield_now();
    }
}

/// Runs `operation` `tries` times and gives the spread of how many
/// counter cycles each took, keeping `tries` samples on the heap; `None`
/// without a counter or with no tries.
pub fn cycles_of(tries: usize, mut operation: impl FnMut()) -> Option<Spread> {
    let mut samples = Vec::with_capacity(tries);
    for _ in 0..tries {
        let start = cycles()?;
        operation();
        samples.push(cycles()?.saturating_sub(start));
    }
    Spread::of(&mut samples)
}

/// How long a message takes to send, wait for and receive while `sources`
/// channels are watched, the last of which gets it: with every handle listed
/// at each wait, then with a wait set that knows them. `None` when the
/// kernel refuses a call.
#[must_use]
pub fn waits(tries: usize, sources: usize) -> Option<[Spread; 2]> {
    let ends: Vec<(u64, u64)> = (0..sources).map_while(|_| channel().ok()).collect();
    let spreads = (ends.len() == sources).then(|| time_waits(tries, &ends));
    for (near, far) in ends {
        release(near);
        release(far);
    }
    spreads.flatten()
}

fn time_waits(tries: usize, ends: &[(u64, u64)]) -> Option<[Spread; 2]> {
    let &(near, far) = ends.last()?;
    let watched: Vec<u64> = ends.iter().map(|&(_, far)| far).collect();
    let (mut buffer, mut answered) = ([0; 8], true);
    let mut pass = |wait: &mut dyn FnMut() -> bool| {
        cycles_of(tries, || {
            answered &=
                send(near, b"message", None).is_ok() && wait() && receive(far, &mut buffer).is_ok();
        })
    };
    let listed = pass(&mut || wait_any(&watched, 0).is_ok())?;
    let (set, mut events) = (WaitSet::new().ok()?, Events::new());
    for &handle in &watched {
        set.register(handle, handle, READABLE).ok()?;
    }
    let known = pass(&mut || {
        let came = set.collect(&mut events, 0);
        came.is_ok_and(|mut came| came.next().is_some_and(|event| event.key == far))
    })?;
    answered.then_some([listed, known])
}

/// How long raising a timeline takes, with hearing of it through a wait set
/// and registering its next point. `None` when the kernel refuses a call.
#[must_use]
pub fn points(tries: usize) -> Option<Spread> {
    let set = WaitSet::new().ok()?;
    let (signals, waits) = timeline().ok()?;
    let (mut events, mut point) = (Events::new(), 1);
    let mut answered = set.register_point(waits, 0, point).is_ok();
    let spread = cycles_of(tries, || {
        answered &= advance(signals, point).is_ok() && set.collect(&mut events, 0).is_ok();
        point = point.saturating_add(1);
        answered &= set.register_point(waits, 0, point).is_ok();
    });
    release(signals);
    release(waits);
    spread.filter(|_| answered)
}

/// `total` over `count`, with two decimals, as a report shows an average
/// count such as kernel entries a round trip; `0.00` without a count.
#[must_use]
pub fn average(total: u64, count: u64) -> String {
    let hundredths = total.saturating_mul(100).checked_div(count).unwrap_or(0);
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}
