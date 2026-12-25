//! Raises the fault its argument names, or with [`SPIN`] keeps its CPU in user
//! mode until it is killed, or with [`FILL`] fills its memory with
//! [`FILLED`] times that number, gives half back and ends, for the boot
//! scenarios.
//!
//! Attack: pending LF-9, test programs leave the release image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;

use adkos_user::Fault;

adkos_user::entry!(main);

const SPIN: u64 = 5;
const FILL: u64 = 6;
/// How many words each half of [`FILL`] has.
const WORDS: usize = 1 << 15;
/// Odd, so that no other number gives the same words.
const FILLED: u64 = 0x9e37_79b9_7f4a_7c15;

fn main(start: u64) -> u64 {
    let number = adkos_user::number(start).unwrap_or(start);
    let kind = match number {
        1 => Fault::ReadKernel,
        2 => Fault::Privileged,
        3 => Fault::WriteCode,
        4 => Fault::ReadCounter,
        7 => Fault::Vector,
        8 => Fault::FloatingPoint,
        SPIN => loop {
            core::hint::spin_loop();
        },
        FILL => {
            let word = core::hint::black_box(number).wrapping_mul(FILLED);
            let [freed, kept] = [(); 2].map(|()| vec![word; WORDS]);
            drop(core::hint::black_box(freed));
            core::mem::forget(core::hint::black_box(kept));
            return 0;
        }
        _ => return 1,
    };
    adkos_user::fault(kind);
    number
}
