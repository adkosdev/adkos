//! Measures the CPU's free-running counter across the firmware's `Stall` service, so that the
//! kernel can time itself on a machine without an ACPI timer and without the legacy PIT.
//!
//! The firmware's own timer sets the accuracy. `Stall` may wait longer than asked but never
//! shorter, so the shortest of a few waits counts, which also drops a wait a hypervisor
//! stretched; a fixed overshoot, such as the call itself, stays in the result.
//!
//! Attack: none, times the firmware's own service against the CPU's counter before the kernel runs

use core::fmt::Write;

use crate::uefi::Firmware;
use crate::{Console, arch};

/// Each wait, long enough that a counter of 1 MHz still gives five thousand ticks.
const WAIT_MICROSECONDS: usize = 5_000;
const WAITS_PER_SECOND: u64 = 200;
const ROUNDS: usize = 3;

/// Ticks per second of the counter, which it logs, or 0 when the firmware refused a wait or the
/// counter did not move.
pub fn counter_hz(firmware: &Firmware) -> u64 {
    let hz = measure(firmware);
    let _ = writeln!(Console(firmware), "adkos-boot: counter hz={hz}");
    hz
}

fn measure(firmware: &Firmware) -> u64 {
    let mut shortest = u64::MAX;
    for _ in 0..ROUNDS {
        let start = arch::counter();
        if !firmware.stall(WAIT_MICROSECONDS) {
            return 0;
        }
        shortest = shortest.min(arch::counter().wrapping_sub(start));
    }
    shortest.saturating_mul(WAITS_PER_SECOND)
}
