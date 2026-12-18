//! Measures the CPU's free-running counter, so that the kernel can time itself on a machine
//! without an ACPI timer and without the legacy PIT.
//!
//! With an ACPI PM timer it counts against it in the architecture's layer, from readings taken
//! in pairs ([`adkos_bootinfo::rate`]), so a virtual CPU its host pauses measures the same as
//! one that runs. Without one it times three 5 ms waits of the firmware's `Stall` service and keeps the
//! shortest: `Stall` may wait longer than asked but never shorter, yet a pause at either end of
//! every wait still makes the rate too high (see Known debt).
//!
//! Clocks: unpaired, `Stall` has no reading to pair with the counter (Known debt)
//!
//! Attack: none, times the firmware's own timers against the CPU's counter before the kernel runs

use core::fmt::Write;

use crate::iommu::Tables;
use crate::uefi::Firmware;
use crate::{Console, arch};

/// Each wait, long enough that a counter of 1 MHz still gives five thousand ticks.
const WAIT_MICROSECONDS: usize = 5_000;
const WAITS_PER_SECOND: u64 = 200;
const ROUNDS: usize = 3;
/// Ticks per second of the counter, which it logs with what it was counted against, or 0 when
/// neither timer gave a rate.
pub fn counter_hz(firmware: &Firmware) -> u64 {
    let timer = adkos_acpi::pm_timer(&Tables, firmware.acpi_rsdp())
        .ok()
        .flatten();
    let (hz, against) = match timer.and_then(arch::counter_hz_against_pm_timer) {
        Some(hz) => (hz, "pm-timer"),
        None => (against_stall(firmware), "stall"),
    };
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: counter hz={hz} against={against}"
    );
    hz
}

fn against_stall(firmware: &Firmware) -> u64 {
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
