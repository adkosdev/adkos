//! Measures the CPU's free-running counter across the firmware's `Stall` service, so that the
//! kernel can time itself on a machine without an ACPI timer and without the legacy PIT.

use crate::arch;
use crate::uefi::Firmware;

/// Each wait, long enough that a counter of 1 MHz still gives ten thousand ticks.
const WAIT_MICROSECONDS: usize = 10_000;
const WAITS_PER_SECOND: u64 = 100;
/// The waits measured; the shortest counts, as `Stall` may wait longer but never shorter.
const ROUNDS: usize = 3;

/// Ticks per second of the counter, or 0 when every wait ended without it moving.
pub fn counter_hz(firmware: &Firmware) -> u64 {
    let shortest = (0..ROUNDS)
        .map(|_| {
            let start = arch::counter();
            firmware.stall(WAIT_MICROSECONDS);
            arch::counter().wrapping_sub(start)
        })
        .min()
        .unwrap_or(0);
    shortest.saturating_mul(WAITS_PER_SECOND)
}
