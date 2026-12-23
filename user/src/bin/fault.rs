//! Raises the fault its argument names, or with [`SPIN`] keeps its CPU in user
//! mode until it is killed, or with [`FILL`] ends with its memory full of
//! [`FILLED`] times that number, for the boot scenarios.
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
/// How many words [`FILL`] fills.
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
        SPIN => loop {
            core::hint::spin_loop();
        },
        FILL => {
            core::hint::black_box(vec![number.wrapping_mul(FILLED); WORDS]);
            return 0;
        }
        _ => return 1,
    };
    adkos_user::fault(kind);
    number
}
