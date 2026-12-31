//! Makes system calls in a tight loop for half a second while the timer
//! preempts it and moves it between CPUs, and checks after every round that
//! the results are right and that a value it carries across the calls, kept
//! wherever the compiler places it, still matches a copy it wrote to memory.
//! The kernel runs it at boot with the `stress` boot option. In the long
//! test it first takes shared memory until the kernel refuses more, gives it
//! all back and takes one piece again. In test mode, while others of it keep
//! every CPU busy without ever giving it up, one sleeps for a few milliseconds
//! over and over instead, and says how late it woke.
//!
//! Exits with 0; 1 if it cannot open its channel; 2 to 7 for the first check
//! of a round that failed, in the order they are listed; 8 if its channel
//! does not close; 9 if memory it gave back was not there again; 10 if it
//! could not say how late it woke, which it leaves out without a counter.
//!
//! Attack: pending LF-9, test programs leave the release image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::hint::black_box;
use core::num::NonZeroU64;

use adkos_bytes::le;
use adkos_user::measure::Spread;
use adkos_user::{
    MAX_SHARED_PAGES, Text, VERSION, channel, clock, close, cycles, receive, send, share, sleep,
    version, wait_any, write, yield_now,
};

adkos_user::entry!(main);

const MILLISECONDS: u64 = 500;
/// Set in the argument, above the seed, in the long test.
const GREEDY: u64 = 1 << 32;
/// Set in the argument for the program that sleeps, whose only handle is the
/// console.
const SLEEPS: u64 = 1 << 33;
const CONSOLE: u64 = 0;
/// Where the milliseconds to run for start in the argument; without any it
/// runs for [`MILLISECONDS`].
const RUN_FOR: u32 = 40;
/// How long a program with such a time waits before it starts, in
/// milliseconds, so that the kernel can start all of them before the first
/// keeps the CPU it starts them from.
const HEAD_START: u64 = 250;
/// The program that sleeps does so for 1 to this many milliseconds, in turn,
/// as many as a tick of the kernel's timer has, so that its sleeps end
/// at every point between two ticks.
const NAPS: u64 = 10;
/// How many times the clock is watched to turn, to learn its step.
const TURNS: usize = 5;
/// The handles the kernel lets a program hold. Their list has its room
/// before the memory is gone.
const HANDLES: usize = 1024;

fn main(argument: u64) -> u64 {
    if argument & GREEDY != 0 && !takes_memory_again() {
        return 9;
    }
    let (milliseconds, yields) = match argument >> RUN_FOR {
        0 => (MILLISECONDS, true),
        asked => {
            sleep(HEAD_START);
            (asked, false)
        }
    };
    if argument & SLEEPS != 0 {
        let timed = cycles().is_some();
        return if timed && !say_wakes(milliseconds) {
            10
        } else {
            0
        };
    }
    let Ok((left, right)) = channel() else {
        return 1;
    };
    let end = clock().saturating_add(milliseconds);
    let (mut kept, mut last) = (argument, 0);
    loop {
        let mut stored = kept;
        black_box(&mut stored);
        let now = clock();
        let mut echoed = [0; 8];
        let checks = [
            now >= last,
            version() == VERSION,
            send(left, &kept.to_le_bytes(), None) == Ok(8),
            receive(right, &mut echoed) == Ok((8, None)),
            le::u64(echoed) == kept,
            stored == kept,
        ];
        if let Some(failed) = checks.iter().position(|passed| !passed) {
            return (failed as u64).saturating_add(2);
        }
        if yields {
            yield_now();
        }
        if now >= end {
            break;
        }
        kept = kept.rotate_left(7) ^ now;
        last = now;
    }
    if close(left) == Ok(0) && close(right) == Ok(0) {
        0
    } else {
        8
    }
}

/// The cycle counter just before the clock was seen to turn, the clock then
/// and how far it had moved since the look before; `None` without a counter.
fn turn() -> Option<(u64, u64, u64)> {
    let before = clock();
    loop {
        let counted = cycles()?;
        let now = clock();
        if now != before {
            return Some((counted, now, now.saturating_sub(before)));
        }
    }
}

/// The cycle counter and the clock as it turned by one `step`. When it moved
/// further, another program ran between two looks, and the counter may be
/// from before that one.
fn turn_by(step: u64) -> Option<(u64, u64)> {
    loop {
        let (counted, now, moved) = turn()?;
        if moved <= step {
            return Some((counted, now));
        }
    }
}

/// Sleeps for 1 to [`NAPS`] milliseconds in turn, for `milliseconds`: how
/// long each sleep was to take, in milliseconds, and how many cycles it took,
/// and the counter's cycles in a microsecond over the whole run. Each
/// sleep starts as the clock turns, so that all of the wait is the kernel's.
fn sleeps(milliseconds: u64) -> Option<(Vec<(u64, u64)>, NonZeroU64)> {
    let mut step = u64::MAX;
    for _ in 0..TURNS {
        step = step.min(turn()?.2);
    }
    let first = turn_by(step)?;
    let mut last = first;
    let mut slept = Vec::new();
    for nap in (1..=NAPS).cycle() {
        let (start, now) = turn_by(step)?;
        last = (start, now);
        if now.saturating_sub(first.1) >= milliseconds {
            break;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "waiting on no handle ends only at the deadline"
        )]
        let _ = wait_any(&[], now.saturating_add(nap));
        slept.push((nap, cycles()?.saturating_sub(start)));
    }
    let microseconds = last.1.saturating_sub(first.1).saturating_mul(1000);
    let counted = last.0.saturating_sub(first.0);
    let rate = NonZeroU64::new(counted.checked_div(microseconds)?)?;
    Some((slept, rate))
}

/// Says how much longer than asked each of the [`sleeps`] took, in
/// nanoseconds, as `stress wakes tries=<n> slowest-ns=<n> late-ns=<spread>`;
/// `false` when it cannot.
fn say_wakes(milliseconds: u64) -> bool {
    let Some((slept, rate)) = sleeps(milliseconds) else {
        return false;
    };
    let mut late: Vec<u64> = slept
        .iter()
        .map(|&(nap, taken)| {
            let nanoseconds = taken.saturating_mul(1000) / rate;
            nanoseconds.saturating_sub(nap.saturating_mul(1_000_000))
        })
        .collect();
    let slowest = late.iter().copied().max().unwrap_or(0);
    let tries = late.len();
    let Some(late) = Spread::of(&mut late) else {
        return false;
    };
    let mut line = Text::<256>::new();
    line.add(format_args!(
        "stress wakes tries={tries} slowest-ns={slowest} late-ns={late}"
    ));
    write(CONSOLE, line.as_bytes()).is_ok()
}

/// Takes all the shared memory the kernel lets it have, in the largest
/// pieces and then in single pages, closes it and says whether a piece can
/// be had again.
fn takes_memory_again() -> bool {
    let mut taken = Vec::with_capacity(HANDLES);
    for pages in [MAX_SHARED_PAGES, 1] {
        while let Ok(handle) = share(pages) {
            taken.push((handle, pages));
        }
    }
    let Some(&(_, largest)) = taken.first() else {
        return false;
    };
    let closed = taken.iter().all(|&(handle, _)| close(handle).is_ok());
    closed && share(largest).is_ok_and(|handle| close(handle).is_ok())
}
