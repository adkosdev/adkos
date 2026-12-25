//! Makes system calls in a tight loop for half a second while the timer
//! preempts it and moves it between CPUs, and checks after every round that
//! the results are right and that a value it carries across the calls, kept
//! wherever the compiler places it, still matches a copy it wrote to memory.
//! The kernel runs it at boot with the `stress` boot option. In the long
//! test it first takes shared memory until the kernel refuses more, gives it
//! all back and takes one piece again.
//!
//! Exits with 0; 1 if it cannot open its channel; 2 to 7 for the first check
//! of a round that failed, in the order they are listed; 8 if its channel
//! does not close; 9 if memory it gave back was not there again.
//!
//! Attack: pending LF-9, test programs leave the release image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::hint::black_box;

use adkos_bytes::le;
use adkos_user::{
    MAX_SHARED_PAGES, VERSION, channel, clock, close, receive, send, share, version, yield_now,
};

adkos_user::entry!(main);

const MILLISECONDS: u64 = 500;
/// Set in the argument, above the seed, in the long test.
const GREEDY: u64 = 1 << 32;
/// The handles the kernel lets a program hold. Their list has its room
/// before the memory is gone.
const HANDLES: usize = 1024;

fn main(argument: u64) -> u64 {
    if argument & GREEDY != 0 && !takes_memory_again() {
        return 9;
    }
    let Ok((left, right)) = channel() else {
        return 1;
    };
    let end = clock().saturating_add(MILLISECONDS);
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
        yield_now();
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
