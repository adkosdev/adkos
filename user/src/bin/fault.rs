//! Attack: pending LF-9, test programs leave the release image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::Fault;

adkos_user::entry!(main);

fn main(start: u64) -> u64 {
    let number = adkos_user::number(start).unwrap_or(start);
    let kind = match number {
        1 => Fault::ReadKernel,
        2 => Fault::Privileged,
        3 => Fault::WriteCode,
        4 => Fault::ReadCounter,
        _ => return 1,
    };
    adkos_user::fault(kind);
    number
}
